//! Lifecycle rules run in the background sweep. The default engine executes
//! AbortIncompleteMultipartUpload, Expiration (Days, Date, ExpiredObjectDeleteMarker)
//! and NoncurrentVersionExpiration. Transitions and tag filters are refused, never
//! stored inert. As in S3, bucket policies do not apply to lifecycle actions;
//! Object Lock does: a retained or held version is never removed.
use super::*;
use crate::audit::{Context, Sink};
use sha2::Sha256;

// Test settings, like Ceph's lc_debug_interval: CUTIE_LIFECYCLE_DAY_SECONDS
// shortens one lifecycle day and CUTIE_SWEEP_SECONDS the sweep period. Never
// set them on a server that holds data worth keeping.
pub(super) fn setting(
    name: &str,
    default: u64,
    range: std::ops::RangeInclusive<u64>,
) -> Result<u64, String> {
    match std::env::var_os(name) {
        None => Ok(default),
        Some(raw) => raw
            .to_str()
            .and_then(|v| v.parse().ok())
            .filter(|n| range.contains(n))
            .ok_or_else(|| {
                format!(
                    "{name} must be an integer from {} to {}",
                    range.start(),
                    range.end()
                )
            }),
    }
}

fn day() -> i64 {
    static DAY: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *DAY.get_or_init(|| {
        setting("CUTIE_LIFECYCLE_DAY_SECONDS", 86400, 1..=86400).unwrap_or(86400) as i64
    })
}

/// The sweep period. Fails on an invalid test setting.
pub fn sweep_period() -> Result<std::time::Duration, String> {
    setting("CUTIE_LIFECYCLE_DAY_SECONDS", 86400, 1..=86400)?;
    setting("CUTIE_SWEEP_SECONDS", 60, 1..=3600).map(std::time::Duration::from_secs)
}
// Actions per sweep. The sweep runs every minute, one transaction per action.
const BATCH: usize = 500;

/// Rules the stripe engine can execute: AbortIncompleteMultipartUpload only.
pub(super) fn validate(rules: &LifecycleRules) -> S3Result<()> {
    check(rules, false)
}

/// Rules the default engine can execute.
pub(super) fn validate_expiring(rules: &LifecycleRules) -> S3Result<()> {
    check(rules, true)
}

fn sizes(r: &LifecycleRule) -> (Option<i64>, Option<i64>) {
    let Some(f) = &r.filter else {
        return (None, None);
    };
    match &f.and {
        Some(a) => (a.object_size_greater_than, a.object_size_less_than),
        None => (f.object_size_greater_than, f.object_size_less_than),
    }
}

fn prefix(r: &LifecycleRule) -> &str {
    r.prefix
        .as_deref()
        .or_else(|| {
            let f = r.filter.as_ref()?;
            f.and
                .as_ref()
                .map_or(f.prefix.as_deref(), |a| a.prefix.as_deref())
        })
        .unwrap_or("")
}

fn midnight(date: &Timestamp) -> Option<i64> {
    let t = time::OffsetDateTime::from(date.clone());
    (t.time() == time::Time::MIDNIGHT).then(|| t.unix_timestamp())
}

fn check(rules: &LifecycleRules, expiring: bool) -> S3Result<()> {
    let mut ids = std::collections::HashSet::new();
    if !(1..=1000).contains(&rules.len()) {
        return Err(s3_error!(InvalidArgument));
    }
    for r in rules {
        let tags = r
            .filter
            .as_ref()
            .is_some_and(|f| f.tag.is_some() || f.and.as_ref().is_some_and(|a| a.tags.is_some()));
        let (above, below) = sizes(r);
        let expires = r.expiration.is_some() || r.noncurrent_version_expiration.is_some();
        if r.transitions.is_some()
            || r.noncurrent_version_transitions.is_some()
            || tags
            || (!expiring
                && (expires
                    || above.is_some()
                    || below.is_some()
                    || r.filter.as_ref().is_some_and(|f| f.and.is_some())))
        {
            return Err(s3_error!(NotImplemented));
        }
        let abort = r.abort_incomplete_multipart_upload.as_ref();
        let expiration_valid = r.expiration.as_ref().is_none_or(|e| {
            let given = [
                e.days.is_some(),
                e.date.is_some(),
                e.expired_object_delete_marker.is_some(),
            ];
            given.iter().filter(|g| **g).count() == 1
                && e.days.is_none_or(|d| (1..=36500).contains(&d))
                && e.date.as_ref().is_none_or(|d| midnight(d).is_some())
        });
        let noncurrent_valid = r.noncurrent_version_expiration.as_ref().is_none_or(|n| {
            matches!(n.noncurrent_days, Some(1..=36500))
                && n.newer_noncurrent_versions
                    .is_none_or(|v| (1..=100).contains(&v))
        });
        if r.id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 255 || !ids.insert(id))
            || !matches!(r.status.as_str(), "Enabled" | "Disabled")
            || r.filter.is_some() == r.prefix.is_some()
            || abort.is_some_and(|a| !matches!(a.days_after_initiation, Some(1..=36500)))
            || (abort.is_none() && !expires)
            || !expiration_valid
            || !noncurrent_valid
            || above.is_some_and(|n| n < 0)
            || below.is_some_and(|n| n <= 0)
            || matches!((above, below), (Some(a), Some(b)) if a >= b - 1)
        {
            return Err(s3_error!(InvalidArgument));
        }
    }
    Ok(())
}

pub(super) fn due(rules: &LifecycleRules, key: &str, age: i64) -> bool {
    rules.iter().any(|r| {
        r.status.as_str() == "Enabled"
            && key.starts_with(prefix(r))
            && r.abort_incomplete_multipart_upload
                .as_ref()
                .and_then(|a| a.days_after_initiation)
                .is_some_and(|days| age >= i64::from(days) * day())
    })
}

#[derive(Clone, Copy)]
enum Kind {
    Abort,
    Current,
    Noncurrent,
    Marker,
}

struct Candidate {
    bucket: String,
    key: String,
    // Upload ID, version ID, or the current ETag.
    id: String,
    kind: Kind,
    rules: LifecycleRules,
}

// Each query selects rows a rule makes due now. With `one` set it re-checks a
// single row inside the write transaction, so a candidate that changed after the
// snapshot (overwritten, newly locked, rule removed) is left alone.
fn select(
    db: &Connection,
    b: &str,
    r: &LifecycleRule,
    kind: Kind,
    one: Option<(&str, &str)>,
    limit: usize,
    out: &mut Vec<(String, String)>,
) -> S3Result<()> {
    let now = unixepoch(db)?;
    let (above, below) = sizes(r);
    let scope = "substr(key,1,length(?2))=?2 AND (?3 IS NULL OR length(data)>?3) AND (?4 IS NULL OR length(data)<?4)";
    let (sql, cutoff, keep): (String, i64, i64) = match kind {
        Kind::Abort => {
            let Some(days) = r
                .abort_incomplete_multipart_upload
                .as_ref()
                .and_then(|a| a.days_after_initiation)
            else {
                return Ok(());
            };
            (
                "SELECT key,id FROM uploads WHERE bucket=?1 AND substr(key,1,length(?2))=?2
                 AND ?3 IS ?3 AND ?4 IS ?4 AND created<=?5 AND ?6 IS ?6"
                    .into(),
                now - i64::from(days) * day(),
                0,
            )
        }
        Kind::Current => {
            let Some(e) = &r.expiration else {
                return Ok(());
            };
            let cutoff = match (e.days, &e.date) {
                (Some(days), _) => now - i64::from(days) * day(),
                (_, Some(date)) if midnight(date).is_some_and(|d| d <= now) => now,
                _ => return Ok(()),
            };
            (
                format!(
                    "SELECT key,etag FROM objects WHERE bucket=?1 AND {scope} AND updated<=?5 AND ?6 IS ?6"
                ),
                cutoff,
                0,
            )
        }
        Kind::Noncurrent => {
            let Some(n) = &r.noncurrent_version_expiration else {
                return Ok(());
            };
            let Some(days) = n.noncurrent_days else {
                return Ok(());
            };
            // A version became noncurrent when its successor was written.
            (
                format!(
                    "SELECT key,id FROM history h WHERE bucket=?1 AND {scope}
                     AND hold=0 AND (until_ms IS NULL OR until_ms<=?5*1000+999)
                     AND (SELECT updated FROM history s WHERE s.bucket=h.bucket AND s.key=h.key
                          AND s.seq>h.seq ORDER BY s.seq LIMIT 1)<=?5
                     AND (SELECT count(*) FROM history s WHERE s.bucket=h.bucket AND s.key=h.key
                          AND s.seq>h.seq)>?6"
                ),
                now - i64::from(days) * day(),
                i64::from(n.newer_noncurrent_versions.unwrap_or(0)),
            )
        }
        Kind::Marker => {
            if r.expiration
                .as_ref()
                .is_none_or(|e| e.expired_object_delete_marker != Some(true))
            {
                return Ok(());
            }
            (
                "SELECT key,id FROM history h WHERE bucket=?1 AND substr(key,1,length(?2))=?2
                 AND ?3 IS ?3 AND ?4 IS ?4 AND ?5 IS ?5 AND ?6 IS ?6 AND etag IS NULL
                 AND NOT EXISTS(SELECT 1 FROM history s WHERE s.bucket=h.bucket AND s.key=h.key
                      AND s.seq<>h.seq)"
                    .into(),
                0,
                0,
            )
        }
    };
    let id_column = if matches!(kind, Kind::Current) {
        "etag"
    } else {
        "id"
    };
    let sql = match one {
        Some(_) => format!("{sql} AND key=?7 AND {id_column}=?8"),
        None => format!("{sql} AND ?7 IS NULL AND ?8 IS NULL ORDER BY key LIMIT {limit}"),
    };
    let (key, id) = one.unzip();
    let mut stmt = db.prepare_cached(&sql).map_err(internal)?;
    let rows = stmt
        .query_map(
            params![b, prefix(r), above, below, cutoff, keep, key, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(internal)?;
    for row in rows {
        out.push(row.map_err(internal)?);
    }
    Ok(())
}

fn unixepoch(db: &Connection) -> S3Result<i64> {
    db.query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(internal)
}

const KINDS: [Kind; 4] = [Kind::Abort, Kind::Current, Kind::Noncurrent, Kind::Marker];

fn candidates(db: Reader) -> S3Result<Vec<Candidate>> {
    let mut stmt = db
        .prepare("SELECT bucket,value FROM bucket_settings WHERE kind='lifecycle'")
        .map_err(internal)?;
    let mut policies = stmt.query([]).map_err(internal)?;
    let mut out = Vec::new();
    while let Some(row) = policies.next().map_err(internal)? {
        let b: String = row.get(0).map_err(internal)?;
        let rules: LifecycleRules =
            serde_json::from_str(&row.get::<_, String>(1).map_err(internal)?).map_err(internal)?;
        validate_expiring(&rules)?;
        let versioned = versions::enabled(&db, &b)?;
        for r in rules.iter().filter(|r| r.status.as_str() == "Enabled") {
            for kind in KINDS {
                if matches!(kind, Kind::Noncurrent | Kind::Marker) && !versioned {
                    continue;
                }
                let mut found = Vec::new();
                select(&db, &b, r, kind, None, BATCH - out.len(), &mut found)?;
                out.extend(found.into_iter().map(|(key, id)| Candidate {
                    bucket: b.clone(),
                    key,
                    id,
                    kind,
                    rules: rules.clone(),
                }));
                if out.len() >= BATCH {
                    return Ok(out);
                }
            }
        }
    }
    Ok(out)
}

fn apply(db: &mut Connection, c: Candidate) -> S3Result<bool> {
    let tx = versions::begin(db)?;
    let Some(rules) = controls::get::<LifecycleRules>(&tx, &c.bucket, "lifecycle")? else {
        return Ok(false);
    };
    if rules != c.rules {
        return Ok(false);
    }
    let mut still = Vec::new();
    for r in rules.iter().filter(|r| r.status.as_str() == "Enabled") {
        select(
            &tx,
            &c.bucket,
            r,
            c.kind,
            Some((&c.key, &c.id)),
            1,
            &mut still,
        )?;
    }
    if still.is_empty() {
        return Ok(false);
    }
    let removed = match c.kind {
        Kind::Abort => {
            tx.execute("DELETE FROM uploads WHERE id=?", [&c.id])
                .map_err(write_error)?
                == 1
        }
        Kind::Current | Kind::Noncurrent | Kind::Marker => {
            let version_id = (!matches!(c.kind, Kind::Current)).then(|| c.id.clone());
            versions::remove(
                &tx,
                DeleteObjectInput {
                    bucket: c.bucket,
                    key: c.key,
                    version_id,
                    ..Default::default()
                },
            )?;
            true
        }
    };
    tx.commit().map_err(write_error)?;
    Ok(removed)
}

impl Store {
    pub(crate) async fn sweep(&self, sink: &Sink) -> S3Result<()> {
        self.run(metadata::expire).await?;
        for c in self.snapshot(candidates).await? {
            let event = Context::new(sink.clone(), None, None);
            let (operation, field) = match c.kind {
                Kind::Abort => ("LifecycleAbortMultipartUpload", "upload_sha256"),
                Kind::Current => ("LifecycleExpireObject", "etag_sha256"),
                Kind::Noncurrent => ("LifecycleExpireNoncurrentVersion", "version_sha256"),
                Kind::Marker => ("LifecycleExpireDeleteMarker", "version_sha256"),
            };
            let mut request = serde_json::json!({"actor":"lifecycle","operation":operation,"bucket":c.bucket,
            "key_sha256":format!("{:x}",Sha256::digest(c.key.as_bytes()))});
            request[field] = format!("{:x}", Sha256::digest(c.id.as_bytes())).into();
            event.authenticated(request).await.map_err(internal)?;
            let result = self.run(move |db| apply(db, c)).await;
            event
                .response(
                    false,
                    match result {
                        Ok(true) => 204,
                        Ok(false) => 409,
                        Err(_) => 500,
                    },
                )
                .await;
            result?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(xml_like: impl FnOnce(&mut LifecycleRule)) -> LifecycleRules {
        let mut r = LifecycleRule {
            abort_incomplete_multipart_upload: None,
            expiration: None,
            filter: Some(LifecycleRuleFilter::default()),
            id: None,
            noncurrent_version_expiration: None,
            noncurrent_version_transitions: None,
            prefix: None,
            status: ExpirationStatus::from_static("Enabled"),
            transitions: None,
        };
        xml_like(&mut r);
        vec![r]
    }

    #[test]
    fn expiration_rules_are_checked() {
        let days = |d| {
            rule(move |r| {
                r.expiration = Some(LifecycleExpiration {
                    days: Some(d),
                    ..Default::default()
                })
            })
        };
        assert!(validate_expiring(&days(30)).is_ok());
        assert!(validate_expiring(&days(0)).is_err());
        // The stripe engine cannot execute expiration and refuses to store it.
        assert_eq!(
            validate(&days(30)).unwrap_err().code().as_str(),
            "NotImplemented"
        );
        // Days together with ExpiredObjectDeleteMarker is invalid.
        let both = rule(|r| {
            r.expiration = Some(LifecycleExpiration {
                days: Some(1),
                expired_object_delete_marker: Some(true),
                ..Default::default()
            })
        });
        assert!(validate_expiring(&both).is_err());
        // A rule needs an action.
        assert!(validate_expiring(&rule(|_| {})).is_err());
        let noncurrent = |keep| {
            rule(move |r| {
                r.noncurrent_version_expiration = Some(NoncurrentVersionExpiration {
                    noncurrent_days: Some(7),
                    newer_noncurrent_versions: keep,
                })
            })
        };
        assert!(validate_expiring(&noncurrent(None)).is_ok());
        assert!(validate_expiring(&noncurrent(Some(100))).is_ok());
        assert!(validate_expiring(&noncurrent(Some(101))).is_err());
        let tagged = rule(|r| {
            r.expiration = Some(LifecycleExpiration {
                days: Some(1),
                ..Default::default()
            });
            r.filter = Some(LifecycleRuleFilter {
                tag: Some(Tag::default()),
                ..Default::default()
            });
        });
        assert_eq!(
            validate_expiring(&tagged).unwrap_err().code().as_str(),
            "NotImplemented"
        );
        let sized = |above, below| {
            rule(move |r| {
                r.expiration = Some(LifecycleExpiration {
                    days: Some(1),
                    ..Default::default()
                });
                r.filter = Some(LifecycleRuleFilter {
                    object_size_greater_than: above,
                    object_size_less_than: below,
                    ..Default::default()
                });
            })
        };
        assert!(validate_expiring(&sized(Some(10), Some(100))).is_ok());
        assert!(validate_expiring(&sized(Some(100), Some(10))).is_err());
    }
}
