//! Lifecycle rules run in the background sweep. The default engine executes
//! AbortIncompleteMultipartUpload, Expiration (Days, Date, ExpiredObjectDeleteMarker)
//! and NoncurrentVersionExpiration. Tag filters match exact versions. Local class transitions run separately. As in S3, bucket policies do not apply to lifecycle actions;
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

pub(super) fn day() -> i64 {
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
/// Check the rules of a request and complete them with IDs, which MinIO assigns.
/// `tiers` tells whether the engine has storage classes to move objects to.
pub(super) fn accept(
    r: &S3Request<PutBucketLifecycleConfigurationInput>,
    tiers: bool,
) -> S3Result<LifecycleRules> {
    verify_xml(r)?;
    let rules = &r
        .input
        .lifecycle_configuration
        .as_ref()
        .ok_or_else(|| s3_error!(MalformedXML))?
        .rules;
    if rules
        .iter()
        .flat_map(|r| r.transitions.iter().flatten())
        .filter_map(|t| t.date.as_ref())
        .any(|d| time::OffsetDateTime::from(d.clone()).time() != time::Time::MIDNIGHT)
    {
        return Err(s3_error!(InvalidArgument));
    }
    let mut rules = rules.clone();
    if minio_compat() {
        for rule in &mut rules {
            if !matches!(rule.status.as_str(), "Enabled" | "Disabled") {
                return Err(s3_error!(MalformedXML));
            }
            // Some clients send Filter.Tag and Filter.And together.
            // Intersect both prefixes and keep every tag, or reject.
            if let Some(f) = rule.filter.as_mut()
                && let Some(a) = f.and.as_mut()
            {
                if let Some(prefix) = f.prefix.take() {
                    match &a.prefix {
                        Some(p) if p.starts_with(&prefix) => {}
                        Some(p) if !prefix.starts_with(p) => {
                            return Err(s3_error!(InvalidArgument));
                        }
                        _ => a.prefix = Some(prefix),
                    }
                }
                if let Some(tag) = f.tag.take() {
                    a.tags.get_or_insert_default().push(tag);
                }
            }
        }
    }
    if !tiers
        && rules
            .iter()
            .any(|r| r.transitions.is_some() || r.noncurrent_version_transitions.is_some())
    {
        return Err(s3_error!(NotImplemented));
    }
    external_tier::validate(&rules)?;
    validate_expiring(&rules)?;
    check_xml(r, &rules)?;
    if minio_compat() {
        for rule in &mut rules {
            if rule.id.is_none() {
                rule.id = Some(format!(
                    "cutie-{}",
                    aws_lc_rs::rand::generate::<[u8; 16]>(&aws_lc_rs::rand::SystemRandom::new())
                        .map_err(internal)?
                        .expose()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ));
            }
        }
    }
    Ok(rules)
}

// Actions per sweep. The sweep runs every minute, one transaction per action.
const BATCH: usize = 500;

/// Rules that both engines can execute, and transitions.
pub(super) fn validate_expiring(rules: &LifecycleRules) -> S3Result<()> {
    check(rules)
}

fn rule_tags(rule: &LifecycleRule) -> &[Tag] {
    let Some(f) = &rule.filter else { return &[] };
    if let Some(tag) = &f.tag {
        return std::slice::from_ref(tag);
    }
    f.and
        .as_ref()
        .and_then(|a| a.tags.as_deref())
        .unwrap_or_default()
}

// A skipped XML element must never broaden a destructive filter. Validate the
// original tree as well as the SDK DTO and require every tag to survive decoding.
pub(super) fn check_xml(
    req: &S3Request<PutBucketLifecycleConfigurationInput>,
    rules: &LifecycleRules,
) -> S3Result<()> {
    use quick_xml::events::Event;
    let body = &req
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let mut reader = quick_xml::Reader::from_reader(body.as_ref());
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<(String, std::collections::HashSet<String>)> = Vec::new();
    let mut counts: Vec<usize> = Vec::new();
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(node) => {
                let tag = node.name();
                let name = tag.as_ref();
                let parent = stack.last().map(|p| p.0.as_str()).unwrap_or("");
                let valid = matches!(
                    (parent, name),
                    ("", "LifecycleConfiguration")
                        | ("LifecycleConfiguration", "Rule")
                        | (
                            "Rule",
                            "ID" | "Status"
                                | "Prefix"
                                | "Filter"
                                | "Expiration"
                                | "NoncurrentVersionExpiration"
                                | "AbortIncompleteMultipartUpload"
                        )
                        | ("Rule", "Transition" | "NoncurrentVersionTransition")
                        | (
                            "NoncurrentVersionTransition",
                            "NoncurrentDays" | "StorageClass"
                        )
                        | ("Transition", "Days" | "StorageClass")
                        | ("Filter", "And")
                        | (
                            "Filter" | "And",
                            "Prefix" | "ObjectSizeGreaterThan" | "ObjectSizeLessThan" | "Tag"
                        )
                        | ("Tag", "Key" | "Value")
                        | ("Expiration", "Date" | "Days" | "ExpiredObjectDeleteMarker")
                        | (
                            "NoncurrentVersionExpiration",
                            "NoncurrentDays" | "NewerNoncurrentVersions"
                        )
                        | ("AbortIncompleteMultipartUpload", "DaysAfterInitiation")
                );
                let repeat = matches!(name, "Transition" | "NoncurrentVersionTransition")
                    || name == "Rule"
                    || (parent == "And" && name == "Tag");
                if !valid
                    || (!repeat
                        && stack
                            .last_mut()
                            .is_some_and(|p| !p.1.insert(name.to_owned())))
                {
                    return Err(s3_error!(MalformedXML));
                }
                if name == "Rule" {
                    counts.push(0)
                }
                if name == "Tag" {
                    *counts.last_mut().ok_or_else(|| s3_error!(MalformedXML))? += 1
                }
                stack.push((name.to_owned(), Default::default()));
            }
            Event::End(_) => {
                stack.pop().ok_or_else(|| s3_error!(MalformedXML))?;
            }
            Event::Text(t) if t.as_ref().trim().is_empty() => (),
            Event::Text(_) | Event::GeneralRef(_)
                if stack.last().is_some_and(|p| {
                    matches!(
                        p.0.as_str(),
                        "ID" | "Status"
                            | "Prefix"
                            | "ObjectSizeGreaterThan"
                            | "ObjectSizeLessThan"
                            | "Key"
                            | "Value"
                            | "Date"
                            | "StorageClass"
                            | "Days"
                            | "ExpiredObjectDeleteMarker"
                            | "NoncurrentDays"
                            | "NewerNoncurrentVersions"
                            | "DaysAfterInitiation"
                    )
                }) => {}
            Event::Decl(_) | Event::Comment(_) => (),
            Event::Eof
                if stack.is_empty()
                    && counts
                        .iter()
                        .copied()
                        .eq(rules.iter().map(|r| rule_tags(r).len())) =>
            {
                return Ok(());
            }
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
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

pub(super) fn prefix(r: &LifecycleRule) -> &str {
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

fn check(rules: &LifecycleRules) -> S3Result<()> {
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
        if let Some(steps) = &r.transitions {
            if (!minio_compat() && !external_tier::cloud(r))
                || tags
                || above.is_some()
                || below.is_some()
                || steps.is_empty()
            {
                return Err(s3_error!(NotImplemented));
            }
            let mut last = 0;
            for step in steps {
                let n = step.days.ok_or_else(|| s3_error!(InvalidArgument))?;
                if n <= last || n > 36500 || step.date.is_some() {
                    return Err(s3_error!(InvalidArgument));
                }
                let class = step
                    .storage_class
                    .as_ref()
                    .ok_or_else(|| s3_error!(InvalidArgument))?
                    .as_str();
                if class != "CLOUDTIER" {
                    tiering::transition_class(class)?;
                }
                last = n;
            }
        }
        if let Some(steps) = &r.noncurrent_version_transitions {
            if !minio_compat() || tags || above.is_some() || below.is_some() || steps.is_empty() {
                return Err(s3_error!(NotImplemented));
            }
            let mut last = 0;
            for step in steps {
                let n = step
                    .noncurrent_days
                    .ok_or_else(|| s3_error!(InvalidArgument))?;
                if n <= last || n > 36500 || step.newer_noncurrent_versions.is_some() {
                    return Err(s3_error!(InvalidArgument));
                }
                tiering::transition_class(
                    step.storage_class
                        .as_ref()
                        .ok_or_else(|| s3_error!(InvalidArgument))?
                        .as_str(),
                )?;
                last = n;
            }
        }
        let abort = r.abort_incomplete_multipart_upload.as_ref();
        if let Some(f) = &r.filter {
            if (f.and.is_some() || f.tag.is_some())
                && ((f.prefix.is_some() && !(minio_compat() && f.tag.is_some() && f.and.is_none()))
                    || f.object_size_greater_than.is_some()
                    || f.object_size_less_than.is_some()
                    || (f.and.is_some() && f.tag.is_some()))
            {
                return Err(s3_error!(InvalidArgument));
            }
            if let Some(a) = &f.and {
                let count = usize::from(a.prefix.is_some())
                    + usize::from(above.is_some())
                    + usize::from(below.is_some())
                    + rule_tags(r).len();
                if count < 2 {
                    return Err(s3_error!(InvalidArgument));
                }
            }
        }
        if tags {
            if rule_tags(r).is_empty()
                || abort.is_some()
                || r.expiration
                    .as_ref()
                    .is_some_and(|e| e.expired_object_delete_marker.is_some())
            {
                return Err(s3_error!(InvalidArgument));
            }
            tags::validate(rule_tags(r), 10)?;
        }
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
            || (abort.is_none()
                && !expires
                && r.transitions.is_none()
                && r.noncurrent_version_transitions.is_none())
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

/// One version of a key, for an engine that keeps its catalog in memory.
pub(super) struct Subject<'a> {
    pub(super) key: &'a str,
    // None for a delete marker, which no size or tag filter matches.
    pub(super) size: Option<i64>,
    pub(super) tags: &'a [Tag],
    pub(super) written: i64,
}
fn matching<'a>(
    rules: &'a LifecycleRules,
    s: &'a Subject,
) -> impl Iterator<Item = &'a LifecycleRule> {
    rules.iter().filter(move |r| {
        let (above, below) = sizes(r);
        r.status.as_str() == "Enabled"
            && s.key.starts_with(prefix(r))
            && above.is_none_or(|n| s.size.is_some_and(|size| size > n))
            && below.is_none_or(|n| s.size.is_some_and(|size| size < n))
            && rule_tags(r).iter().all(|tag| s.tags.contains(tag))
    })
}
fn aged(days: i32, since: i64, now: i64) -> bool {
    now - since >= i64::from(days) * day()
}
/// Whether any rule removes objects or versions.
pub(super) fn expires(rules: &LifecycleRules) -> bool {
    rules.iter().any(|r| {
        r.status.as_str() == "Enabled"
            && (r.expiration.is_some() || r.noncurrent_version_expiration.is_some())
    })
}
/// Whether a current object expires.
pub(super) fn expired(rules: &LifecycleRules, s: &Subject, now: i64) -> bool {
    matching(rules, s)
        .filter_map(|r| r.expiration.as_ref())
        .any(|e| match (e.days, &e.date) {
            (Some(days), _) => aged(days, s.written, now),
            (_, Some(date)) => midnight(date).is_some_and(|d| d <= now),
            _ => false,
        })
}
/// Whether a noncurrent version expires. `newer` counts the current one too.
pub(super) fn superseded(
    rules: &LifecycleRules,
    s: &Subject,
    since: i64,
    newer: usize,
    now: i64,
) -> bool {
    matching(rules, s)
        .filter_map(|r| r.noncurrent_version_expiration.as_ref())
        .any(|n| {
            n.noncurrent_days.is_some_and(|days| aged(days, since, now))
                && newer as i64 > i64::from(n.newer_noncurrent_versions.unwrap_or(0))
        })
}
/// Whether a delete marker without any other version expires.
pub(super) fn lone_marker(rules: &LifecycleRules, s: &Subject, now: i64) -> bool {
    matching(rules, s)
        .filter_map(|r| r.expiration.as_ref())
        .any(|e| match (e.expired_object_delete_marker, e.days) {
            (Some(true), _) => true,
            (_, Some(days)) => minio_compat() && aged(days, s.written, now),
            _ => false,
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
            let Some(e) = &r.expiration else {
                return Ok(());
            };
            let cutoff = match (e.expired_object_delete_marker, e.days) {
                (Some(true), _) => now,
                (_, Some(days))
                    if minio_compat()
                        && rule_tags(r).is_empty()
                        && above.is_none()
                        && below.is_none() =>
                {
                    now - i64::from(days) * day()
                }
                _ => return Ok(()),
            };
            (
                "SELECT key,id FROM history h WHERE bucket=?1 AND substr(key,1,length(?2))=?2
                 AND ?3 IS ?3 AND ?4 IS ?4 AND updated<=?5 AND ?6 IS ?6 AND etag IS NULL
                 AND NOT EXISTS(SELECT 1 FROM tier_archives WHERE marker=h.seq)
                 AND NOT EXISTS(SELECT 1 FROM history s WHERE s.bucket=h.bucket AND s.key=h.key
                      AND s.seq<>h.seq)"
                    .into(),
                cutoff,
                0,
            )
        }
    };
    let id_column = if matches!(kind, Kind::Current) {
        "etag"
    } else {
        "id"
    };
    let required = rule_tags(r);
    let sql = match one {
        Some(_) => format!("{sql} AND key=?7 AND {id_column}=?8"),
        // The batch limit applies to matches, not the first N non-matching keys.
        None if !required.is_empty() => {
            format!("{sql} AND {id_column} IS NOT NULL AND ?7 IS NULL AND ?8 IS NULL ORDER BY key")
        }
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
        let (key, id): (String, String) = row.map_err(internal)?;
        if !required.is_empty() {
            let version = match kind {
                Kind::Current => None,
                Kind::Noncurrent => Some(id.as_str()),
                _ => continue,
            };
            if version.is_some()
                && !db
                    .query_row(
                        "SELECT etag IS NOT NULL FROM history WHERE bucket=? AND key=? AND id=?",
                        params![b, key, id],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(internal)?
            {
                continue;
            }
            let seq = versions::resolve(db, b, &key, version)?.map(|v| v.seq);
            let actual = tags::load(db, b, &key, seq)?;
            if !required.iter().all(|tag| actual.contains(tag)) {
                continue;
            }
        }
        out.push((key, id));
        if out.len() >= limit {
            break;
        }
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
        if minio_compat() {
            self.run(transition).await?;
        }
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

// Advertise the earliest matching current-object rule. Test clocks accelerate
// the sweeper only. The S3 wire format uses UTC calendar days.
pub(super) fn expiration(
    db: &Connection,
    b: &str,
    k: &str,
    seq: Option<i64>,
) -> S3Result<Option<String>> {
    if !minio_compat() {
        return Ok(None);
    }
    let Some(rules) = controls::get::<LifecycleRules>(db, b, "lifecycle")? else {
        return Ok(None);
    };
    let Some((updated, size)) = db
        .query_row(
            "SELECT updated,length(data) FROM objects WHERE bucket=? AND key=?",
            params![b, k],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(internal)?
    else {
        return Ok(None);
    };
    let tags = tags::load(db, b, k, seq)?;
    advertised(
        &rules,
        &Subject {
            key: k,
            size: Some(size),
            tags: &tags,
            written: updated,
        },
    )
}
pub(super) fn advertised(rules: &LifecycleRules, s: &Subject) -> S3Result<Option<String>> {
    let Some((expiry, id)) = matching(rules, s)
        .filter_map(|r| {
            let e = r.expiration.as_ref()?;
            let date = match e.days {
                Some(days) => (s.written / 86400 + 1 + i64::from(days)) * 86400,
                None => midnight(e.date.as_ref()?)?,
            };
            Some((date, r.id.as_ref()?))
        })
        .min()
    else {
        return Ok(None);
    };
    let mut date = Vec::new();
    time(expiry)
        .format(TimestampFormat::HttpDate, &mut date)
        .map_err(internal)?;
    const ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    let id = percent_encoding::utf8_percent_encode(id, ESCAPE);
    Ok(Some(format!(
        "expiry-date=\"{}\", rule-id=\"{id}\"",
        String::from_utf8(date).map_err(internal)?
    )))
}
// Apply only the latest due step. Never overwrite or rearchive a restored
// generation on the next sweep. Replacement cascades the old tier row.
fn transition(db: &mut Connection) -> S3Result<()> {
    let tx = versions::begin(db)?;
    let policies=tx.prepare("SELECT bucket,value FROM bucket_settings WHERE kind='lifecycle' AND instr(value,'transitions')>0").map_err(internal)?
        .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(internal)?.collect::<rusqlite::Result<Vec<_>>>().map_err(internal)?;
    let mut remaining = BATCH;
    for (b, raw) in policies {
        let rules: LifecycleRules = serde_json::from_str(&raw).map_err(internal)?;
        validate_expiring(&rules)?;
        for rule in rules.iter().filter(|r| r.status.as_str() == "Enabled") {
            if external_tier::cloud(rule) {
                continue;
            }
            if versions::enabled(&tx, &b)? {
                for old in [false, true] {
                    let steps: Vec<_> = if old {
                        rule.noncurrent_version_transitions
                            .iter()
                            .flatten()
                            .map(|step| (step.noncurrent_days, step.storage_class.as_ref()))
                            .collect()
                    } else {
                        rule.transitions
                            .iter()
                            .flatten()
                            .map(|step| (step.days, step.storage_class.as_ref()))
                            .collect()
                    };
                    for (days, class) in steps.into_iter().rev() {
                        let days = i64::from(days.ok_or_else(|| s3_error!(InvalidArgument))?);
                        let class = class.ok_or_else(|| s3_error!(InvalidArgument))?.as_str();
                        // Age a noncurrent version from the write that superseded it.
                        remaining-=tx.execute("INSERT INTO history_tiers(seq,class,step,old)
                            SELECT h.seq,?1,?2,?3 FROM history h
                            LEFT JOIN history_tiers t ON t.seq=h.seq
                            LEFT JOIN history n ON n.seq=(SELECT min(seq) FROM history
                                WHERE bucket=h.bucket AND key=h.key AND seq>h.seq)
                            WHERE h.bucket=?4 AND h.etag IS NOT NULL AND substr(h.key,1,length(?5))=?5
                            AND (n.seq IS NOT NULL)=?3 AND coalesce(n.updated,h.updated)<=unixepoch()-?6
                            AND (t.old IS NULL OR t.old!=?3 OR t.step<?2)
                            LIMIT ?7 ON CONFLICT(seq) DO UPDATE SET class=excluded.class,step=excluded.step,old=excluded.old,until=NULL",
                            params![class,days,old,b,prefix(rule),days*day(),remaining as i64]).map_err(write_error)?;
                        if remaining == 0 {
                            return tx.commit().map_err(write_error);
                        }
                    }
                }
                continue;
            }
            let Some(steps) = &rule.transitions else {
                continue;
            };
            for step in steps.iter().rev() {
                let class = step
                    .storage_class
                    .as_ref()
                    .ok_or_else(|| s3_error!(InvalidArgument))?
                    .as_str();
                let days = i64::from(step.days.ok_or_else(|| s3_error!(InvalidArgument))?);
                remaining-=tx.execute("INSERT INTO local_tiers(bucket,key,class,step)
                    SELECT o.bucket,o.key,?1,?2 FROM objects o LEFT JOIN local_tiers l USING(bucket,key)
                    WHERE o.bucket=?3 AND substr(o.key,1,length(?4))=?4 AND o.updated<=unixepoch()-?5
                    AND coalesce(l.step,0)<?2 AND NOT EXISTS(SELECT 1 FROM object_tiers t WHERE t.bucket=o.bucket AND t.key=o.key)
                    LIMIT ?6 ON CONFLICT(bucket,key) DO UPDATE SET class=excluded.class, step=excluded.step, until=NULL",
                    params![class,days,b,prefix(rule),days*day(),remaining as i64]).map_err(write_error)?;
                if remaining == 0 {
                    return tx.commit().map_err(write_error);
                }
            }
        }
    }
    tx.commit().map_err(write_error)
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
    fn rules_judge_one_version() {
        let rules = rule(|r| {
            r.filter = Some(LifecycleRuleFilter {
                object_size_greater_than: Some(5),
                ..Default::default()
            });
            r.expiration = Some(LifecycleExpiration {
                days: Some(2),
                ..Default::default()
            });
            r.noncurrent_version_expiration = Some(NoncurrentVersionExpiration {
                noncurrent_days: Some(1),
                newer_noncurrent_versions: Some(1),
            });
        });
        let s = |size| Subject {
            key: "k",
            size,
            tags: &[],
            written: 1000,
        };
        let at = |days: i64| 1000 + days * day();
        assert!(expires(&rules));
        assert!(!expired(&rules, &s(Some(6)), at(2) - 1));
        assert!(expired(&rules, &s(Some(6)), at(2)));
        // The size filter spares small objects and delete markers.
        assert!(!expired(&rules, &s(Some(5)), at(2)));
        assert!(!superseded(&rules, &s(None), 1000, 2, at(1)));
        // One noncurrent version is kept beside the current one.
        assert!(!superseded(&rules, &s(Some(6)), 1000, 1, at(1)));
        assert!(superseded(&rules, &s(Some(6)), 1000, 2, at(1)));
        assert!(!superseded(&rules, &s(Some(6)), 1001, 2, at(1)));
        assert!(!lone_marker(&rules, &s(None), at(9)));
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
            "InvalidTag"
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
