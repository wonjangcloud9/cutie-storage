//! An encrypted source catalog carries undelivered notifications. Deterministic
//! target keys make concurrent delivery attempts idempotent while a receipt
//! still exists. Access logging is a separate bounded best-effort queue.
use super::*;
use crate::store::access_log::{Probe, Record};
use ::time::OffsetDateTime;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
#[derive(Serialize, Deserialize, Clone)]
struct Target {
    bucket: String,
    generation: String,
}
#[derive(Serialize, Deserialize, Clone)]
struct Logging {
    target: Target,
    prefix: String,
    simple: bool,
    activated: i64,
}
#[derive(Serialize, Deserialize, Clone)]
struct Message {
    target: Target,
    record: serde_json::Value,
}
#[derive(Clone, Serialize, Deserialize, Default)]
pub(super) struct Delivery {
    log: Option<Logging>,
    route: Option<(Target, notifications::Rule)>,
    counter: u64,
    pending: BTreeMap<String, Message>,
}
/// Which buckets have a log to write or notifications to hand over, as far as
/// this gateway knows from its own reads and commits.
#[derive(Default)]
pub(in crate::store::stripe) struct Watch(Mutex<HashMap<String, (i64, bool, Instant)>>);
impl Watch {
    // Another gateway may have changed the bucket since.
    const FRESH: Duration = Duration::from_secs(30);

    /// Take in a catalog unless a newer one was seen. `then` runs in the same order.
    pub(in crate::store::stripe) fn note(
        &self,
        b: &str,
        revision: i64,
        busy: bool,
        then: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if seen.get(b).is_some_and(|known| known.0 > revision) {
            return Ok(());
        }
        seen.insert(b.to_owned(), (revision, busy, Instant::now()));
        then()
    }
    fn quiet(&self, b: &str) -> bool {
        let seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        seen.get(b)
            .is_some_and(|(_, busy, at)| !busy && at.elapsed() < Self::FRESH)
    }
    pub(in crate::store::stripe) fn forget(&self, b: &str) {
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        seen.remove(b);
    }
}
impl Features {
    pub(in crate::store::stripe) fn needs_delivery(&self) -> bool {
        self.delivery.log.is_some() || self.has_pending_events()
    }
    pub(in crate::store::stripe) fn has_pending_events(&self) -> bool {
        !self.delivery.pending.is_empty()
    }
}
fn timestamp() -> String {
    let now = OffsetDateTime::now_utc();
    let (year, month, day) = now.to_calendar_date();
    let (hour, min, sec, ms) = now.to_hms_milli();
    format!(
        "{year:04}-{:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z",
        month as u8
    )
}
impl Delivery {
    pub(super) fn notifications(&self) -> GetBucketNotificationConfigurationOutput {
        GetBucketNotificationConfigurationOutput {
            queue_configurations: self
                .route
                .as_ref()
                .map(|(target, rule)| vec![rule.clone().output(target.bucket.clone())]),
            ..Default::default()
        }
    }
    pub(super) fn logging(&self) -> Option<LoggingEnabled> {
        self.log.as_ref().map(|l| LoggingEnabled {
            target_bucket: l.target.bucket.clone(),
            target_prefix: l.prefix.clone(),
            target_grants: None,
            target_object_key_format: l.simple.then_some(TargetObjectKeyFormat {
                simple_prefix: Some(SimplePrefix {}),
                partitioned_prefix: None,
            }),
        })
    }
    pub(super) fn queue(
        &mut self,
        key: &str,
        name: &str,
        version: Option<&str>,
        entry: Option<&Entry>,
    ) -> S3Result<()> {
        let Some((target, rule)) = &self.route else {
            return Ok(());
        };
        if !rule.matches(key, name)? {
            return Ok(());
        }
        if self.pending.len() >= 256 {
            return Err(s3_error!(ServiceUnavailable));
        }
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| s3_error!(ServiceUnavailable))?;
        let seq = format!("{:016X}", self.counter);
        let message = format!("events/{seq}-{}.json", id().map_err(internal)?);
        let encoded =
            percent_encoding::utf8_percent_encode(key, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
                .replace("%20", "+");
        let mut object = json!({"key":encoded,"sequencer":seq});
        if let Some(v) = version {
            object["versionId"] = json!(v)
        }
        if let Some(e) = entry {
            object["size"] = json!(e.len());
            object["eTag"] = json!(e.etag)
        }
        let record = json!({"eventVersion":"2.1","eventSource":"aws:s3","awsRegion":"local","eventTime":timestamp(),"eventName":name,"s3":{"s3SchemaVersion":"1.0","configurationId":rule.id(),"object":object}});
        self.pending.insert(
            message,
            Message {
                target: target.clone(),
                record,
            },
        );
        Ok(())
    }
}
impl Layout {
    fn destination(&self, source: &str, bucket: String) -> S3Result<Target> {
        if bucket == source {
            return Err(s3_error!(InvalidArgument));
        }
        let generation = self.bucket(&bucket, false, |c| {
            if c.features.locked || c.features.directory.is_some() {
                return Err(s3_error!(InvalidArgument));
            }
            Ok(c.generation.clone())
        })?;
        Ok(Target { bucket, generation })
    }
    pub(super) fn configure_logging(&self, i: PutBucketLoggingInput) -> S3Result<()> {
        let log = if let Some(cfg) = i.bucket_logging_status.logging_enabled {
            if cfg.target_grants.is_some()
                || cfg
                    .target_object_key_format
                    .as_ref()
                    .is_some_and(|f| f.partitioned_prefix.is_some() || f.simple_prefix.is_none())
            {
                return Err(s3_error!(NotImplemented));
            }
            if cfg.target_prefix.len() > 972 || cfg.target_prefix.chars().any(char::is_control) {
                return Err(s3_error!(InvalidArgument));
            }
            let target = self
                .destination(&i.bucket, cfg.target_bucket)
                .map_err(|_| s3_error!(InvalidTargetBucketForLogging))?;
            Some(Logging {
                target,
                prefix: cfg.target_prefix,
                simple: cfg.target_object_key_format.is_some(),
                activated: OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            })
        } else {
            None
        };
        self.update(&i.bucket, |c| {
            c.features.delivery.log = log.clone();
            Ok(())
        })
    }
    pub(super) fn configure_notifications(
        &self,
        i: PutBucketNotificationConfigurationInput,
    ) -> S3Result<()> {
        let config = i.notification_configuration;
        if i.skip_destination_validation == Some(true)
            || config.event_bridge_configuration.is_some()
            || config.lambda_function_configurations.is_some()
            || config.topic_configurations.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let generation = self.bucket(&i.bucket, false, |c| Ok(c.generation.clone()))?;
        let route = if let Some(mut queues) = config.queue_configurations {
            if queues.len() != 1 {
                return Err(s3_error!(NotImplemented));
            }
            let queue = queues.remove(0);
            let bucket = queue
                .queue_arn
                .strip_prefix(notifications::ARN)
                .ok_or_else(|| s3_error!(NotImplemented))?
                .to_owned();
            let target = self.destination(&i.bucket, bucket)?;
            let rule = notifications::Rule::parse(queue)?;
            let sample = json!({"Service":"Amazon S3","Event":"s3:TestEvent","Time":timestamp(),"Bucket":i.bucket});
            self.deliver(
                &target,
                format!("events/0000000000000000-{}.json", id().map_err(internal)?),
                sample.to_string().into_bytes(),
                "application/json",
            )?;
            Some((target, rule))
        } else {
            None
        };
        self.update(&i.bucket, |c| {
            if c.generation != generation {
                return Err(s3_error!(NoSuchBucket));
            }
            c.features.delivery.route = route.clone();
            Ok(())
        })
    }
    fn deliver(&self, target: &Target, key: String, data: Vec<u8>, mime: &str) -> S3Result<()> {
        let etag = format!("{:x}", Md5::digest(&data));
        let sha = STANDARD.encode(Sha256::digest(&data));
        let permitted = |c: &Catalog| -> S3Result<bool> {
            if c.generation != target.generation
                || c.features.locked
                || c.features.directory.is_some()
            {
                return Err(s3_error!(AccessDenied));
            }
            governance::check(c, &key, "s3:PutObject")?;
            if let Some(e) = c.objects.get(&key)? {
                if e.etag != etag || e.parts.len() != 1 || e.parts[0].sha.as_ref() != Some(&sha) {
                    return Err(s3_error!(PreconditionFailed));
                }
                return Ok(false);
            }
            Ok(true)
        };
        if !self.bucket(&target.bucket, false, |c| permitted(c))? {
            return Ok(());
        }
        let body_key = customer::body_key(self.default_wrap(&target.bucket)?)?;
        let part = self.stage(
            ingest::Body::memory(data),
            etag.clone(),
            None,
            Some(sha.clone()),
            body_key.as_ref(),
        )?;
        self.update(&target.bucket, |c| {
            if permitted(c)? {
                let entry = Entry {
                    info: Info::default(),
                    headers: Headers {
                        mime: Some(mime.to_owned()),
                        ..Default::default()
                    },
                    etag: etag.clone(),
                    updated: now(),
                    parts: vec![part.clone()],
                };
                publish(c, key.clone(), entry, None)?;
            }
            Ok(())
        })
    }
    // Requests that were waiting together become lines of one object, as in S3.
    fn write_log(&self, source: &str, log: &Logging, records: &[(&Record, u16)]) -> S3Result<()> {
        let mut lines = String::new();
        let mut name = None;
        for (record, status) in records {
            if record.timestamp.unix_timestamp_nanos() < i128::from(log.activated) {
                continue;
            }
            let id = id().map_err(internal)?;
            let (y, m, d) = record.timestamp.to_calendar_date();
            let (h, min, s) = record.timestamp.to_hms();
            let key = format!(
                "{}{y:04}-{:02}-{d:02}-{h:02}-{min:02}-{s:02}-{id}",
                log.prefix, m as u8
            );
            name.get_or_insert(key);
            let operation = match record.operation.as_str() {
                "GetObject" => "REST.GET.OBJECT",
                "PutObject" => "REST.PUT.OBJECT",
                "DeleteObject" => "REST.DELETE.OBJECT",
                "HeadObject" => "REST.HEAD.OBJECT",
                "CopyObject" => "REST.COPY.OBJECT",
                "ListObjects" | "ListObjectsV2" => "REST.GET.BUCKET",
                other => other,
            };
            let month = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ][m as usize - 1];
            lines += &format!(
                "{} {source} [{d:02}/{month}/{y:04}:{h:02}:{min:02}:{s:02} +0000] - {} {id} {operation} {} \"-\" {status} - - - - - \"-\" \"-\" - - SigV4 - - - - - - -\n",
                self.acl().0.id.unwrap_or_default(),
                record.actor,
                record.key
            );
        }
        let Some(key) = name else { return Ok(()) };
        if self
            .deliver(&log.target, key, lines.into_bytes(), "text/plain")
            .is_err()
        {
            eprintln!("stripe access log delivery failed")
        }
        Ok(())
    }
    /// Write the access log lines of a bucket and hand over its notifications.
    fn drain(&self, source: &str, records: &[(&Record, u16)]) -> S3Result<()> {
        let (generation, pending, log) = self.bucket(source, false, |c| {
            Ok((
                c.generation.clone(),
                std::mem::take(&mut c.features.delivery.pending),
                c.features.delivery.log.take(),
            ))
        })?;
        if let Some(log) = log {
            self.write_log(source, &log, records)?;
        }
        if pending.is_empty() {
            return Ok(());
        }
        let mut delivered = vec![];
        for (key, mut msg) in pending {
            msg.record["s3"]["bucket"] =
                json!({"name":source,"arn":format!("arn:aws:s3:::{source}")});
            let body = json!({"Records":[msg.record]}).to_string().into_bytes();
            if self
                .deliver(&msg.target, key.clone(), body, "application/json")
                .is_err()
            {
                break;
            }
            delivered.push(key);
        }
        if delivered.is_empty() {
            return Err(s3_error!(ServiceUnavailable));
        }
        self.update(source, |c| {
            if generation == c.generation {
                for k in delivered.clone() {
                    c.features.delivery.pending.remove(&k);
                }
            }
            Ok(())
        })
    }
}
impl Engine {
    pub(crate) fn start_access_logs(
        &self,
    ) -> (
        tokio::sync::mpsc::Sender<(Probe, u16)>,
        tokio::task::JoinHandle<()>,
    ) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(Probe, u16)>(1024);
        // Notifications that no request of this gateway delivered.
        let stopped = Arc::new(AtomicBool::new(false));
        let (engine, stop) = (self.clone(), stopped.clone());
        let retry = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            for round in 0u64.. {
                interval.tick().await;
                let stop = stop.clone();
                let _ = engine
                    .task(move |l| {
                        // One gateway looks for all. Now and then each looks by
                        // itself, to learn the metrics filters set elsewhere.
                        if !round.is_multiple_of(12)
                            && l.turn("delivery", 4).map_err(internal)?.is_none()
                        {
                            return Ok(());
                        }
                        let buckets: BTreeSet<String> = l.load("buckets").map_err(internal)?;
                        for b in buckets {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            if l.drain(&b, &[]).is_err() {
                                eprintln!("stripe notification retry pending")
                            }
                        }
                        Ok(())
                    })
                    .await;
            }
        });
        let engine = self.clone();
        let worker = tokio::spawn(async move {
            let mut batch = Vec::new();
            while rx.recv_many(&mut batch, 512).await > 0 {
                let mut sources = BTreeMap::<String, Vec<(Probe, u16)>>::new();
                for (probe, status) in batch.drain(..) {
                    // The request itself has just read the bucket. Most need nothing.
                    if let Some(record) = probe.record.get()
                        && !engine.layout.watch.quiet(&record.source)
                    {
                        let source = record.source.clone();
                        sources.entry(source).or_default().push((probe, status));
                    }
                }
                for (source, waiting) in sources {
                    let _ = engine
                        .task(move |l| {
                            let records: Vec<_> = waiting
                                .iter()
                                .filter_map(|(probe, status)| Some((probe.record.get()?, *status)))
                                .collect();
                            l.drain(&source, &records)
                        })
                        .await;
                }
            }
            stopped.store(true, Ordering::Relaxed);
            retry.abort();
        });
        (tx, worker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_catalog_never_hides_a_newer_one() {
        let watch = Watch::default();
        let note = |revision, busy| {
            let mut ran = false;
            let then = || {
                ran = true;
                Ok(())
            };
            watch.note("b", revision, busy, then).unwrap();
            ran
        };
        assert!(!watch.quiet("b"));
        assert!(note(5, false) && watch.quiet("b"));
        assert!(note(8, true) && !watch.quiet("b"));
        // A read that began before the change and ended after it.
        assert!(!note(5, false) && !watch.quiet("b"));
        assert!(note(9, false) && watch.quiet("b"));
        watch.forget("b");
        assert!(!watch.quiet("b"));
    }
}
