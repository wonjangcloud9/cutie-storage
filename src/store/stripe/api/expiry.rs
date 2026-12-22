//! Lifecycle expiration of objects, noncurrent versions and lone delete markers.
//!
//! One gateway does the work at a time. It reads a bucket in slices, so neither
//! its request pin nor its memory grows with the bucket, and holds no lock while
//! it looks. Each removal is judged again on the catalog that it replaces: an
//! object that was overwritten, tagged or locked in the meantime stays. As in S3,
//! bucket policies do not apply to lifecycle actions, but Object Lock does.
use super::super::consensus::Turn;
use super::*;
use crate::audit::{Context, Sink};
use std::{collections::HashSet, sync::Weak};

// Keys looked at under one pin, and versions removed by one commit.
const SLICE: usize = 20_000;
const BATCH: usize = 100;
// How often a gateway asks whether a pass is due.
const POLL: u64 = 60;

#[derive(Clone, PartialEq, Eq, Hash)]
struct Target {
    key: String,
    // None is the current object. Its ETag tells it from a later one.
    version: Option<String>,
    etag: String,
    marker: bool,
}
impl Target {
    fn operation(&self) -> &'static str {
        match (&self.version, self.marker) {
            (None, _) => "LifecycleExpireObject",
            (_, true) => "LifecycleExpireDeleteMarker",
            _ => "LifecycleExpireNoncurrentVersion",
        }
    }
}

/// What the rules remove from one key at this moment.
fn due(c: &Catalog, key: &str, rules: &LifecycleRules, now: i64) -> S3Result<Vec<Target>> {
    let current = c.objects.get(key)?;
    // Oldest first. The last one is the current object or delete marker.
    let versions: Vec<&Entry> = c
        .features
        .history
        .get(key)?
        .into_iter()
        .flatten()
        .chain(current)
        .collect();
    let mut found = Vec::new();
    for (idx, e) in versions.iter().enumerate() {
        let newer = &versions[idx + 1..];
        let tags = wire_tags(&e.info.tags);
        let subject = lifecycle::Subject {
            key,
            size: (!e.info.marker).then(|| e.len() as i64),
            tags: &tags,
            written: e.updated as i64,
        };
        let expires = match newer.first() {
            Some(next) => {
                e.info.can_delete(false).is_ok()
                    && lifecycle::superseded(rules, &subject, next.updated as i64, newer.len(), now)
            }
            None if e.info.marker => {
                versions.len() == 1 && lifecycle::lone_marker(rules, &subject, now)
            }
            None => lifecycle::expired(rules, &subject, now),
        };
        if expires {
            let latest = newer.is_empty() && !e.info.marker;
            found.push(Target {
                key: key.to_owned(),
                version: (!latest).then(|| e.info.version.clone().unwrap_or_else(|| "null".into())),
                etag: e.etag.clone(),
                marker: e.info.marker,
            });
        }
    }
    Ok(found)
}

impl Entry {
    /// The x-amz-expiration header of a current object.
    pub(super) fn expiration(&self, c: &Catalog, key: &str) -> S3Result<Option<String>> {
        let Some(rules) = c.features.lifecycle.as_ref().filter(|_| minio_compat()) else {
            return Ok(None);
        };
        let tags = wire_tags(&self.info.tags);
        lifecycle::advertised(
            rules,
            &lifecycle::Subject {
                key,
                size: Some(self.len() as i64),
                tags: &tags,
                written: self.updated as i64,
            },
        )
    }
}

impl Engine {
    pub(crate) fn start_lifecycle(&self, sink: Sink) -> Result<(), Failure> {
        // Days are the unit of every rule, so an hourly pass is enough.
        let period = lifecycle::setting("CUTIE_SWEEP_SECONDS", 3600, 1..=3600)?;
        let weak = Arc::downgrade(&self.layout);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(period.min(POLL))).await;
                let Some(l) = weak.upgrade() else { break };
                let sink = sink.clone();
                // When the runtime cancels this task, the pass ends at a slice.
                let marker = Arc::new(());
                let running = Arc::downgrade(&marker);
                let pass =
                    tokio::task::spawn_blocking(move || l.expire_all(period, &sink, &running));
                if let Err(e) = pass.await.map_err(internal).flatten() {
                    eprintln!("stripe lifecycle pass failed: {}", e.code().as_str());
                }
                drop(marker);
            }
        });
        Ok(())
    }
}

impl Layout {
    fn expire_all(&self, period: u64, sink: &Sink, running: &Weak<()>) -> S3Result<()> {
        // The turn outlives the pass, so the next one starts a period later on
        // whichever gateway asks first.
        let Some(turn) = self.turn("lifecycle", period).map_err(internal)? else {
            return Ok(());
        };
        let buckets: BTreeSet<String> = self.load("buckets").map_err(internal)?;
        let mut failed = None;
        for bucket in &buckets {
            if let Err(e) = self.expire_bucket(bucket, &turn, sink, running) {
                eprintln!("lifecycle skipped a bucket: {}", e.code().as_str());
                failed = Some(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }
    fn expire_bucket(
        &self,
        bucket: &str,
        turn: &Turn,
        sink: &Sink,
        running: &Weak<()>,
    ) -> S3Result<()> {
        let mut at = Some(table::Cursor::at(""));
        while let Some(from) = at.take() {
            if running.strong_count() == 0 {
                return Ok(());
            }
            turn.extend().map_err(internal)?;
            let (rules, found, next) = {
                let _pin = self.pin_gc().map_err(internal)?;
                let Some(c) = self.current(bucket).map_err(internal)? else {
                    return Ok(());
                };
                let Some(rules) = c.features.lifecycle.clone() else {
                    return Ok(());
                };
                if !lifecycle::expires(&rules) {
                    return Ok(());
                }
                let (found, next) = slice(&c, from, &rules)?;
                (rules, found, next)
            };
            for batch in found.chunks(BATCH) {
                self.expire_batch(bucket, &rules, batch, sink)?;
            }
            at = next;
        }
        Ok(())
    }
    fn expire_batch(
        &self,
        bucket: &str,
        rules: &LifecycleRules,
        batch: &[Target],
        sink: &Sink,
    ) -> S3Result<()> {
        // Like every other change, a removal waits until its record is accepted.
        let runtime = tokio::runtime::Handle::current();
        let digest = |v: &str| format!("{:x}", Sha256::digest(v.as_bytes()));
        let mut events = Vec::with_capacity(batch.len());
        for target in batch {
            let event = Context::new(sink.clone(), None, None);
            let mut request = serde_json::json!({
                "actor":"lifecycle","operation":target.operation(),"bucket":bucket,
                "key_sha256":digest(&target.key),
            });
            match &target.version {
                Some(id) => request["version_sha256"] = digest(id).into(),
                None => request["etag_sha256"] = digest(&target.etag).into(),
            }
            runtime
                .block_on(event.authenticated(request))
                .map_err(internal)?;
            events.push(event);
        }
        let result = {
            let _pin = self.pin_gc().map_err(internal)?;
            self.update(bucket, |c| {
                let mut removed = HashSet::new();
                if c.features.lifecycle.as_ref() != Some(rules) {
                    return Ok(removed);
                }
                let current = now() as i64;
                let mut last = None;
                for target in batch {
                    // The batch is in key order. Judge each key once, whole.
                    if last.replace(&target.key) == Some(&target.key) {
                        continue;
                    }
                    for found in due(c, &target.key, rules, current)? {
                        if batch.contains(&found) {
                            history::erase(c, &found.key, found.version.clone(), false)?;
                            removed.insert(found);
                        }
                    }
                }
                Ok(removed)
            })
        };
        for (event, target) in events.iter().zip(batch) {
            let status = match &result {
                Ok(removed) if removed.contains(target) => 204,
                Ok(_) => 409,
                Err(_) => 500,
            };
            runtime.block_on(event.response(false, status));
        }
        match result {
            // The bucket was removed. Nothing is left to expire.
            Err(e) if e.code().as_str() == "NoSuchBucket" => Ok(()),
            result => result.map(drop),
        }
    }
}

type Slice = (Vec<Target>, Option<table::Cursor>);
fn slice(c: &Catalog, mut at: table::Cursor, rules: &LifecycleRules) -> S3Result<Slice> {
    let now = now() as i64;
    let mut found = Vec::new();
    for _ in 0..SLICE {
        let current = c.objects.next(&at)?.map(|(k, _)| k);
        let past = c.features.history.next(&at)?.map(|(k, _)| k);
        let Some(key) = current.into_iter().chain(past).min() else {
            return Ok((found, None));
        };
        found.extend(due(c, key, rules, now)?);
        at = table::Cursor::after(key);
    }
    Ok((found, Some(at)))
}
