//! S3 server access logging, separate from the external audit journal.
//! Capture only signed requests. Never copy a raw URI or credential to a bucket.
use super::*;
pub(crate) mod ceph;
use s3s::access::S3AccessContext;
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::{OnceLock, RwLock},
};

const LOG_KEY: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'.')
    .remove(b'-')
    .remove(b'_')
    .remove(b'~');
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS bucket_logs(
 source TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
 target TEXT NOT NULL REFERENCES buckets(name),
 prefix TEXT NOT NULL,simple INTEGER NOT NULL, revision TEXT NOT NULL);";

#[derive(Clone, Default)]
pub(super) struct Index(Arc<RwLock<HashMap<String, String>>>);

impl Index {
    pub(super) fn load(db: &Connection) -> rusqlite::Result<Self> {
        let mut stmt = db.prepare("SELECT source,revision FROM bucket_logs")?;
        let routes = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        Ok(Self(Arc::new(RwLock::new(routes))))
    }
    pub(super) fn remove(&self, b: &str) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).remove(b);
    }
}

#[derive(Clone)]
pub(crate) struct Probe {
    stripe: bool,
    routes: Index,
    metrics: metrics::Index,
    matches: Arc<OnceLock<Vec<Arc<metrics::Counters>>>>,
    pub(super) record: Arc<OnceLock<Record>>,
}
pub(super) struct Record {
    pub(super) timestamp: ::time::OffsetDateTime,
    pub(super) source: String,
    pub(super) revision: String,
    pub(super) operation: String,
    pub(super) actor: String,
    pub(super) key: String,
}

pub(crate) fn capture(cx: &mut S3AccessContext<'_>) {
    crate::telemetry::operation(cx.s3_op().name());
    let Some(probe) = cx.extensions_mut().get::<Probe>().cloned() else {
        return;
    };
    let Some(source) = cx.s3_path().get_bucket_name() else {
        return;
    };
    let Some(creds) = cx.credentials() else {
        return;
    };
    capture_operation(
        &probe,
        source,
        cx.s3_path().get_object_key(),
        cx.s3_op().name(),
        &creds.access_key,
    );
}

pub(crate) fn capture_operation(
    probe: &Probe,
    source: &str,
    key: Option<&str>,
    operation: &str,
    access_key: &str,
) {
    probe
        .matches
        .get_or_init(|| probe.metrics.matching(source, key));
    let routes = probe.routes.0.read().unwrap_or_else(|e| e.into_inner());
    if let Some(revision) = routes
        .get(source)
        .map(String::as_str)
        .or_else(|| probe.stripe.then_some(""))
    {
        let _ = probe.record.set(Record {
            timestamp: ::time::OffsetDateTime::now_utc(),
            source: source.to_owned(),
            revision: revision.to_owned(),
            operation: operation.to_owned(),
            actor: format!("{:x}", Sha256::digest(access_key.as_bytes())),
            key: key
                .map(|k| {
                    if !probe.stripe && ceph::enabled() {
                        percent_encoding::utf8_percent_encode(k, LOG_KEY).to_string()
                    } else {
                        format!("{:x}", Sha256::digest(k.as_bytes()))
                    }
                })
                .unwrap_or_else(|| "-".into()),
        });
    }
}

pub(super) fn target_valid(db: &Connection, target: &str) -> S3Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM buckets b
        LEFT JOIN versioning v ON v.bucket=b.name WHERE b.name=? AND coalesce(v.locked,0)=0)",
        [target],
        |r| r.get(0),
    )
    .map_err(internal)
}

pub(super) async fn configure(store: &Store, r: S3Request<PutBucketLoggingInput>) -> S3Result<()> {
    verify_xml(&r)?;
    let settings = if ceph::enabled() {
        Some(ceph::settings(
            &r.extensions
                .get::<XmlBody>()
                .ok_or_else(|| s3_error!(InvalidRequest))?
                .0,
        )?)
    } else {
        None
    };
    let source = r.input.bucket;
    let destination = r.input.bucket_logging_status.logging_enabled;
    persist(store, source, destination, settings)
        .await
        .map(|_| ())
}
async fn persist(
    store: &Store,
    source: String,
    destination: Option<LoggingEnabled>,
    settings: Option<ceph::Settings>,
) -> S3Result<Option<String>> {
    let index = store.logs.clone();
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &source)?;
            let mut flushed = None;
            if let Some(new_settings) = &settings {
                // Reapplying the same route must preserve the open batch.
                if let Some(new) = &destination
                    && let Some(old) = get(&tx, &source)?
                    && new.target_bucket == old.target_bucket
                    && new.target_prefix == old.target_prefix
                    && new.target_object_key_format.is_some()
                        == old.target_object_key_format.is_some()
                    && controls::get::<ceph::Settings>(&tx, &source, "ceph_log")?.as_ref()
                        == Some(new_settings)
                {
                    ceph::authorize(&tx, &source, &new.target_bucket, &new.target_prefix)?;
                    return Ok(None);
                }
                // Revocation must not prevent the owner from disabling logging.
                // Delete the undeliverable batch with its route, never redirect it.
                let mut revoked = false;
                if destination.is_none()
                    && let Some(old) = get(&tx, &source)?
                {
                    match ceph::authorize(&tx, &source, &old.target_bucket, &old.target_prefix) {
                        Err(e) if e.code().as_str() == "AccessDenied" => revoked = true,
                        result => result?,
                    }
                }
                if !revoked {
                    flushed =
                        ceph::roll(&tx, &source, destination.is_some(), destination.is_some())?;
                }
            }
            if let Some(config) = destination {
                if config.target_grants.is_some()
                    || config
                        .target_object_key_format
                        .as_ref()
                        .is_some_and(|format| {
                            format.partitioned_prefix.is_some() || format.simple_prefix.is_none()
                        })
                {
                    return Err(s3_error!(NotImplemented));
                }
                if config.target_bucket == source || !target_valid(&tx, &config.target_bucket)? {
                    return Err(s3_error!(InvalidTargetBucketForLogging));
                }
                if config.target_prefix.len() > 1024 - 52
                    || config.target_prefix.chars().any(char::is_control)
                {
                    return Err(s3_error!(InvalidArgument));
                }
                if let Some(settings) = settings {
                    ceph::authorize(&tx, &source, &config.target_bucket, &config.target_prefix)?;
                    controls::save(&tx, &source, "ceph_log", &settings)?;
                    let now: i64 = tx
                        .query_row("SELECT unixepoch()", [], |r| r.get(0))
                        .map_err(internal)?;
                    controls::save(&tx, &source, "ceph_log_time", &now)?;
                }
                let revision: String = tx
                    .query_row(
                        "INSERT OR REPLACE INTO bucket_logs
                VALUES(?,?,?,?,lower(hex(randomblob(16)))) RETURNING revision",
                        params![
                            source,
                            config.target_bucket,
                            config.target_prefix,
                            config.target_object_key_format.is_some()
                        ],
                        |r| r.get(0),
                    )
                    .map_err(write_error)?;
                tx.commit().map_err(write_error)?;
                index
                    .0
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(source, revision);
            } else {
                tx.execute("DELETE FROM bucket_logs WHERE source=?", [&source])
                    .map_err(write_error)?;
                tx.commit().map_err(write_error)?;
                index.remove(&source);
            }
            Ok(flushed)
        })
        .await
}

pub(super) fn get(db: &Connection, b: &str) -> S3Result<Option<LoggingEnabled>> {
    bucket(db, b)?;
    if !db.table_exists(None, "bucket_logs").map_err(internal)? {
        return Ok(None);
    }
    db.query_row(
        "SELECT target,prefix,simple FROM bucket_logs WHERE source=?",
        [b],
        |r| {
            Ok(LoggingEnabled {
                target_bucket: r.get(0)?,
                target_prefix: r.get(1)?,
                target_grants: None,
                target_object_key_format: r.get::<_, bool>(2)?.then_some(TargetObjectKeyFormat {
                    simple_prefix: Some(SimplePrefix {}),
                    partitioned_prefix: None,
                }),
            })
        },
    )
    .optional()
    .map_err(internal)
}

impl Store {
    pub(crate) fn probe(&self) -> Option<Probe> {
        if self
            .logs
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
            && self.metrics.is_empty()
        {
            return None;
        }
        Some(Probe {
            stripe: false,
            routes: self.logs.clone(),
            metrics: self.metrics.clone(),
            matches: Arc::default(),
            record: Arc::default(),
        })
    }

    pub(crate) fn start_access_logs(
        &self,
    ) -> (
        tokio::sync::mpsc::Sender<(Probe, u16)>,
        tokio::task::JoinHandle<()>,
    ) {
        let (send, mut queue) = tokio::sync::mpsc::channel::<(Probe, u16)>(1024);
        let store = self.clone();
        let task = tokio::spawn(async move {
            while let Some((probe, status)) = queue.recv().await {
                if let Err(e) = store
                    .run(move |db| {
                        let record = probe.record.get().ok_or_else(|| s3_error!(InternalError))?;
                        deliver_one(db, record, status)
                    })
                    .await
                {
                    eprintln!(
                        "S3 server access log delivery failed: {}",
                        e.code().as_str()
                    );
                }
            }
        });
        (send, task)
    }
}

impl Probe {
    pub(super) fn stripe(metrics: metrics::Index) -> Self {
        Self {
            stripe: true,
            routes: Index::default(),
            metrics,
            matches: Arc::default(),
            record: Arc::default(),
        }
    }

    pub(crate) async fn submit_batch(self, store: &Store, status: u16) {
        if let Some(matches) = self.matches.get() {
            for counters in matches {
                counters.submit(status);
            }
        }
        if self.record.get().is_some()
            && let Err(e) = store
                .run(move |db| {
                    deliver_one(
                        db,
                        self.record.get().ok_or_else(|| s3_error!(InternalError))?,
                        status,
                    )
                })
                .await
        {
            eprintln!("Access log delivery failed: {}", e.code().as_str());
        }
    }
    pub(crate) fn submit(self, queue: &tokio::sync::mpsc::Sender<(Probe, u16)>, status: u16) {
        if let Some(matches) = self.matches.get() {
            for counters in matches {
                counters.submit(status);
            }
        }
        if self.record.get().is_some() && queue.try_send((self, status)).is_err() {
            eprintln!("S3 server access log queue unavailable, record dropped");
        }
    }
}

fn deliver_one(db: &mut Connection, record: &Record, status: u16) -> S3Result<()> {
    let tx = versions::begin(db)?;
    let route: Option<(String, String)> = tx
        .query_row(
            "SELECT target,prefix FROM bucket_logs
                WHERE source=? AND revision=?",
            params![record.source, record.revision],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    // Never send a request to a different destination after a policy change.
    let Some((target, prefix)) = route else {
        return Ok(());
    };
    if !target_valid(&tx, &target)? {
        return Err(s3_error!(InvalidTargetBucketForLogging));
    }
    let owner: String = tx
        .query_row("SELECT id FROM owner_identity WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .map_err(internal)?;
    let id: String = tx
        .query_row("SELECT upper(hex(randomblob(16)))", [], |r| r.get(0))
        .map_err(internal)?;
    let now = record.timestamp;
    let (year, month, day) = now.to_calendar_date();
    let (hour, minute, second) = now.to_hms();
    let key = format!(
        "{prefix}{year:04}-{:02}-{day:02}-{hour:02}-{minute:02}-{second:02}-{id}",
        month as u8
    );
    policy::write(&tx, &target, &key, "s3:PutObject", &vec![])?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][month as usize - 1];
    let timestamp = format!("{day:02}/{month}/{year:04}:{hour:02}:{minute:02}:{second:02} +0000");
    let operation = match record.operation.as_str() {
        "GetObject" => "REST.GET.OBJECT",
        "HeadObject" => "REST.HEAD.OBJECT",
        "PutObject" => "REST.PUT.OBJECT",
        "DeleteObject" => "REST.DELETE.OBJECT",
        "CopyObject" if ceph::enabled() => "REST.PUT.OBJECT",
        "CreateMultipartUpload" | "CompleteMultipartUpload" if ceph::enabled() => {
            "REST.POST.UPLOAD"
        }
        "UploadPart" | "UploadPartCopy" if ceph::enabled() => "REST.PUT.PART",
        "CopyObject" => "REST.COPY.OBJECT",
        "ListObjects" | "ListObjectsV2" => "REST.GET.BUCKET",
        _ => &record.operation,
    };
    let line = format!(
        "{owner} {} [{timestamp}] - {} {id} {operation} {} \"-\" {status} - - - - - \"-\" \"-\" - - SigV4 - - - - - - -\n",
        record.source, record.actor, record.key
    );
    if ceph::enabled() {
        ceph::append(&tx, record, status, operation, &timestamp, &line)?;
    } else {
        publish(&tx, &target, &key, line.as_bytes())?;
    }
    tx.commit().map_err(write_error)
}
fn publish(tx: &rusqlite::Transaction<'_>, target: &str, key: &str, data: &[u8]) -> S3Result<()> {
    let tag = format!("{:x}", Md5::digest(data));
    tx.execute(
        "INSERT INTO objects(bucket,key,updated,etag,mime,metadata,data)
                VALUES(?,?,unixepoch(),?,'text/plain',?,?)",
        params![
            target,
            key,
            tag,
            encode_metadata(&None, &None, &None)?,
            data
        ],
    )
    .map_err(write_error)?;
    tx.execute(
        "INSERT INTO object_checksums(bucket,key,sha256) VALUES(?,?,?)",
        params![target, key, STANDARD.encode(Sha256::digest(data))],
    )
    .map_err(write_error)?;
    versions::record(tx, target, key, None)?;
    Ok(())
}
