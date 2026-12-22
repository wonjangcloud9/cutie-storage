//! Offline restore check. Read both the live projection and history in one snapshot.
use super::*;

#[derive(Default, serde::Serialize)]
struct Scan {
    bodies: u64,
    verified_bytes: u64,
    mismatched: u64,
    missing_layout: u64,
}

fn scan(db: &Connection, name: &str, history: bool) -> Result<Scan, Box<dyn std::error::Error>> {
    let (parts, sql) = if history {
        (
            "history_parts",
            "SELECT seq,key,length(data),etag,crc32,sha256 FROM history
         WHERE bucket=? AND etag IS NOT NULL",
        )
    } else {
        (
            "object_parts",
            "SELECT objects.rowid,key,length(data),etag,crc32,sha256 FROM objects
         LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=?",
        )
    };
    let has_parts = db.table_exists(None, parts)?;
    let mut stats = Scan::default();
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query([name])?;
    while let Some(row) = rows.next()? {
        stats.bodies += 1;
        let body = Body {
            history,
            id: row.get(0)?,
            key: row.get(1)?,
            size: usize::try_from(row.get::<_, i64>(2)?)?,
            etag: row.get(3)?,
            crc: row.get(4)?,
            sha: row.get(5)?,
        };
        match verify(db, name, has_parts, &body)? {
            Outcome::Verified => stats.verified_bytes += body.size as u64,
            Outcome::Mismatched => stats.mismatched += 1,
            Outcome::NoLayout => stats.missing_layout += 1,
        }
    }
    Ok(stats)
}

pub(super) struct Body {
    pub history: bool,
    pub id: i64,
    pub key: String,
    pub size: usize,
    pub etag: String,
    pub crc: Option<Crc>,
    pub sha: Option<String>,
}

pub(super) enum Outcome {
    Verified,
    Mismatched,
    // A multipart object from before part boundaries were stored.
    NoLayout,
}

// Re-read one stored body and compare it with its ETag and stored checksums.
pub(super) fn verify(
    db: &Connection,
    bucket: &str,
    has_parts: bool,
    b: &Body,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let table = if b.history { "history" } else { "objects" };
    let sizes = if let Some((_, count)) = b.etag.split_once('-') {
        if !has_parts {
            return Ok(Outcome::NoLayout);
        }
        match download::copy_parts(db, bucket, &b.key, b.history.then_some(b.id), b.size, count) {
            Ok(parts) => Some(parts),
            Err(e) if e.code().as_str() == "NotImplemented" => return Ok(Outcome::NoLayout),
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let (full, composite) = match copy::transfer(
        db,
        table,
        b.id,
        None,
        b.size,
        sizes.as_deref(),
        (b.crc.as_ref().map(Crc::algorithm), b.sha.is_some()),
    ) {
        Err(e) if e.code().as_str() == "BadDigest" => return Ok(Outcome::Mismatched),
        other => other?,
    };
    let checked = composite.as_ref().unwrap_or(&full);
    Ok(
        if b.etag != checked.etag
            || b.crc.as_ref().is_some_and(|c| !c.verified(&full, checked))
            || b.sha.as_ref().is_some_and(|s| *s != checked.sha)
        {
            Outcome::Mismatched
        } else {
            Outcome::Verified
        },
    )
}

#[derive(Default, serde::Serialize)]
struct Staged {
    uploads: i64,
    parts: u64,
    verified_bytes: u64,
    mismatched: u64,
}

// A pending upload is recoverable state, including parts not yet selected
// for completion. An empty session is valid and contributes no parts.
fn staged(db: &Connection, name: &str) -> Result<Staged, Box<dyn std::error::Error>> {
    let uploads = db.query_row(
        "SELECT count(*) FROM uploads WHERE bucket=?",
        [name],
        |row| row.get(0),
    )?;
    let mut stats = Staged {
        uploads,
        ..Default::default()
    };
    let mut stmt = db.prepare(
        "SELECT p.rowid,length(p.data),p.etag,p.crc32,p.sha256,u.algorithm
        FROM uploads u JOIN upload_parts p ON p.upload=u.id WHERE u.bucket=?",
    )?;
    let mut rows = stmt.query([name])?;
    while let Some(row) = rows.next()? {
        stats.parts += 1;
        let size = usize::try_from(row.get::<_, i64>(1)?)?;
        let etag: String = row.get(2)?;
        let crc: Option<Crc> = row.get(3)?;
        let sha: Option<String> = row.get(4)?;
        let mode: Option<crc::Mode> = row.get(5)?;
        let algorithm = mode.map(crc::Mode::algorithm);
        let (actual, _) = copy::transfer(
            db,
            "upload_parts",
            row.get(0)?,
            None,
            size,
            None,
            (None, false),
        )?;
        let required = match algorithm {
            None => true,
            Some("CRC32" | "CRC32C" | "CRC64NVME") => crc.as_ref().map(Crc::algorithm) == algorithm,
            Some("SHA256") => sha.is_some(),
            _ => false,
        };
        if !required
            || etag != actual.etag
            || crc.is_some_and(|v| !v.verified(&actual, &actual))
            || sha.is_some_and(|v| v != actual.sha)
        {
            stats.mismatched += 1;
        } else {
            stats.verified_bytes += size as u64;
        }
    }
    Ok(stats)
}

// A structurally valid SQLite file can still contain an incomplete retention
// rule. Reject ambiguous states before serving, publishing or accepting a copy.
// Expired dates are valid: this checks representation, not the wall clock.
pub(crate) fn locks_valid(db: &Connection, bucket: Option<&str>) -> rusqlite::Result<bool> {
    let filter = if bucket.is_some() {
        "bucket = ?1"
    } else {
        "?1 IS NULL"
    };
    let sql = format!(
        "SELECT 1 FROM versioning WHERE {filter} AND (
            locked NOT IN (0,1)
            OR (mode IS NULL AND (days IS NOT NULL OR years IS NOT NULL))
            OR (mode IS NOT NULL AND (
                locked != 1 OR mode NOT IN ('GOVERNANCE','COMPLIANCE')
                OR (days IS NULL) = (years IS NULL)
                OR (days IS NOT NULL AND (typeof(days) != 'integer' OR days NOT BETWEEN 1 AND 36500))
                OR (years IS NOT NULL AND (typeof(years) != 'integer' OR years NOT BETWEEN 1 AND 100))
            ))
        ) LIMIT 1"
    );
    if db.prepare(&sql)?.exists([bucket])? {
        return Ok(false);
    }
    let sql = format!(
        "WITH rules AS (
            SELECT bucket,hold,mode,until_ms,etag IS NULL AS marker,0 AS staged
              FROM history WHERE {filter}
            UNION ALL
            SELECT bucket,l.hold,l.mode,l.until_ms,0,1
              FROM upload_locks l LEFT JOIN uploads u ON u.id=l.upload WHERE {filter}
        )
        SELECT 1 FROM rules r LEFT JOIN versioning v ON v.bucket=r.bucket
        WHERE r.hold NOT IN (0,1)
           OR (r.mode IS NULL) != (r.until_ms IS NULL)
           OR r.mode NOT IN ('GOVERNANCE','COMPLIANCE')
           OR (r.until_ms IS NOT NULL AND (typeof(r.until_ms) != 'integer'
               OR r.until_ms NOT BETWEEN 1 AND 253402300799999))
           OR (r.marker AND (r.hold != 0 OR r.mode IS NOT NULL))
           OR v.locked IS NULL
           OR (v.locked != 1 AND (r.staged OR r.hold != 0 OR r.mode IS NOT NULL))
        LIMIT 1"
    );
    Ok(!db.prepare(&sql)?.exists([bucket])?)
}

// Check both directions, including a missing live row and stale data after a marker.
// Avoid comparing BLOBs in SQL, which can materialize entire objects in memory.
fn projection_errors(db: &Connection, name: &str) -> rusqlite::Result<i64> {
    db.query_row("SELECT
      (SELECT count(*) FROM objects o
       LEFT JOIN object_checksums c USING(bucket,key)
       LEFT JOIN history h ON h.seq=(SELECT max(seq) FROM history WHERE bucket=o.bucket AND key=o.key)
       WHERE o.bucket=?1 AND (o.etag IS NOT h.etag OR length(o.data) IS NOT length(h.data)
        OR o.updated IS NOT h.updated OR o.metadata IS NOT h.metadata OR o.mime IS NOT h.mime
        OR c.crc32 IS NOT h.crc32 OR c.sha256 IS NOT h.sha256))
      + (SELECT count(*) FROM history h WHERE h.bucket=?1 AND h.etag IS NOT NULL
         AND h.seq=(SELECT max(seq) FROM history WHERE bucket=h.bucket AND key=h.key)
         AND NOT EXISTS(SELECT 1 FROM objects WHERE bucket=h.bucket AND key=h.key))",
      [name],|r|r.get(0))
}

#[derive(serde::Serialize)]
struct Report {
    verified: bool,
    versioned: bool,
    live: Scan,
    history: Scan,
    pending: Staged,
    projection_errors: i64,
}

// GetPart must resolve an upload ID to exactly one object or immutable
// version. Foreign keys alone do not bind the redundant bucket on a
// history reference, nor exclude a simultaneous staged upload.
pub(crate) fn bindings_valid(db: &Connection, bucket: Option<&str>) -> rusqlite::Result<bool> {
    if !db.table_exists(Some("main"), "completed_parts")? {
        return Ok(true);
    }
    let mut sql = String::from(
        "SELECT 1 FROM completed_parts c
         LEFT JOIN history h ON h.seq=c.seq
         LEFT JOIN versioning v ON v.bucket=c.bucket
         WHERE ",
    );
    if bucket.is_some() {
        // Scope by both directions without scanning every other bucket's parts.
        sql.push_str(
            "c.rowid IN (
            SELECT rowid FROM completed_parts WHERE bucket=?1
            UNION ALL
            SELECT p.rowid FROM history v JOIN completed_parts p ON p.seq=v.seq
             WHERE v.bucket=?1 AND p.bucket<>?1
        ) AND ",
        );
    }
    sql.push_str(
        "(
        c.upload='' OR c.number NOT BETWEEN 1 AND 10000
        OR (c.seq IS NOT NULL AND (h.bucket IS NOT c.bucket OR h.etag IS NULL))
        OR (c.live IS NOT NULL AND v.bucket IS NOT NULL)
        OR EXISTS (SELECT 1 FROM uploads WHERE id=c.upload)
        OR (c.bucket,c.live,c.seq) IS NOT (
            SELECT x.bucket,x.live,x.seq FROM completed_parts x
            WHERE x.upload=c.upload ORDER BY x.number LIMIT 1)
    ) LIMIT 1",
    );
    Ok(!db
        .prepare(&sql)?
        .exists(rusqlite::params_from_iter(bucket))?)
}

// A valid SQLite image can still bind the wrong tags to a deny rule.
// Check each policy even if an older writer dropped the activation row.
pub(crate) fn policies_valid(db: &Connection, bucket: Option<&str>) -> rusqlite::Result<bool> {
    if !tags::consistent(db, bucket)? {
        return Ok(false);
    }
    if !db.table_exists(Some("main"), "bucket_settings")? {
        return Ok(true);
    }
    let valid = |b: &str| {
        if controls::explicit_aes(db, b).is_err() || !replication::valid(db, b) {
            return false;
        }
        let Ok(tags) = controls::abac_tags(db, b) else {
            return false;
        };
        let Ok(document) = controls::get::<String>(db, b, "policy") else {
            return false;
        };
        document.is_none_or(|doc| {
            policy::uses_bucket_tags(b, &doc).is_ok_and(|required| !required || tags.is_some())
        })
    };
    if let Some(b) = bucket {
        return Ok(valid(b));
    }
    let mut stmt = db.prepare(
        "SELECT DISTINCT bucket FROM bucket_settings WHERE kind IN ('abac','policy','encryption','replication')",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if !valid(&row.get::<_, String>(0)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn inspect(
    db: &Connection,
    name: &str,
    legacy: bool,
) -> Result<Report, Box<dyn std::error::Error>> {
    let live = scan(db, name, false)?;
    let history = scan(db, name, true)?;
    let pending = staged(db, name)?;
    let versioned = versions::enabled(db, name)?;
    let projection_errors = if versioned {
        projection_errors(db, name)?
    } else {
        0
    };
    let verified = locks_valid(db, Some(name))?
        && policies_valid(db, Some(name))?
        && bindings_valid(db, Some(name))?
        && inventory::valid(db, name)?
        && analytics::valid(db, name)?
        && metrics::verified(db, name)?
        && annotations::valid(db, name)?
        && metadata::valid(db, name)?
        && notifications::valid(db, name)?
        && projection_errors == 0
        && pending.mismatched == 0
        && (versioned || history.bodies == 0)
        && [&live, &history]
            .iter()
            .all(|s| s.mismatched == 0 && (legacy || s.missing_layout == 0));
    Ok(Report {
        verified,
        versioned,
        live,
        history,
        pending,
        projection_errors,
    })
}

fn snapshot(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
) -> Result<Connection, Box<dyn std::error::Error>> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, key)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN DEFERRED")?;
    Ok(db)
}

// A bucket-wide header requirement can strand uploads that were initiated
// without an explicit algorithm. Inspect the same snapshot as the body scan.
// Return aggregate counts only, including sessions with no uploaded parts.
pub(crate) fn encryption(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
    require: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = snapshot(path, key)?;
    bucket(&db, name)?;
    sealed_parts::check(&db, key.is_some())?;
    if !sealed_parts::bodies::enabled(&db)? {
        return Err("per-body encryption is not enabled".into());
    }
    let state = inspect(&db, name, false)?;
    if !state.verified {
        return Err("body verification incomplete or inconsistent".into());
    }
    let mut ids = db.prepare("SELECT id FROM uploads WHERE bucket=?")?;
    let mut rows = ids.query([name])?;
    let mut missing = 0_i64;
    while let Some(row) = rows.next()? {
        missing += i64::from(!multipart::explicit_upload(&row.get::<_, String>(0)?));
    }
    let result = serde_json::json!({
        "algorithm":if controls::default_kms(&db,name)?.is_some() { "aws:kms" } else { "AES256" },
        "authenticated_readback":controls::explicit_aes(&db, name)?,
        "live_bodies":state.live.bodies,
        "historical_bodies":state.history.bodies,
        "pending_parts":state.pending.parts,
        "pending_uploads":state.pending.uploads,
        "uploads_without_explicit_aes256":missing,
        "verified_bytes":state.live.verified_bytes + state.history.verified_bytes + state.pending.verified_bytes,
        "verified":true
    });
    if require && missing != 0 {
        return Err(format!(
            "{missing} pending uploads lack proof of explicit AES256 at initiation"
        )
        .into());
    }
    println!("{result}");
    Ok(())
}

pub(crate) fn report(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = snapshot(path, key)?;
    bucket(&db, name)?;
    let result = inspect(&db, name, false)?;
    println!("{}", serde_json::to_string(&result)?);
    if !result.verified {
        return Err("body verification incomplete or inconsistent".into());
    }
    Ok(())
}

// Scan the whole snapshot without putting private bucket names in operator logs.
pub(crate) fn all(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_all(path, key, true)
}

pub(crate) fn validate_all(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    report: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_copy(path, key, report, false)
}

pub(crate) fn validate_copy(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    report: bool,
    legacy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = snapshot(path, key)?;
    sealed_parts::check(&db, key.is_some())?;
    let extended = representation::check(&db)?;
    if legacy {
        for table in ["object_parts", "history_parts", "completed_parts"] {
            if db.table_exists(Some("main"), table)? {
                return Err(
                    "legacy conversion requires a database predating multipart layouts".into(),
                );
            }
        }
    }
    let ok: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if ok != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("database failed integrity check".into());
    }
    let mut pending_parts = 0;
    let mut skipped = 0;
    let mut list = db.prepare("SELECT name FROM buckets")?;
    let mut rows = list.query([])?;
    let (mut buckets, mut failed, mut verified_bytes, mut uploads) = (0u64, 0u64, 0u64, 0i64);
    while let Some(row) = rows.next()? {
        let report = inspect(&db, &row.get::<_, String>(0)?, legacy)?;
        buckets += 1;
        skipped += report.live.missing_layout + report.history.missing_layout;
        failed += u64::from(!report.verified);
        verified_bytes += report.live.verified_bytes
            + report.history.verified_bytes
            + report.pending.verified_bytes;
        uploads += report.pending.uploads;
        pending_parts += report.pending.parts;
    }
    if legacy {
        if skipped == 0 {
            return Err("no missing multipart layouts, use --encrypt-copy".into());
        }
        eprintln!("WARNING: {skipped} multipart rows lack boundaries and cannot be verified");
    }
    let verified = failed == 0;
    if report {
        let mut summary = serde_json::json!({
            "verified":verified, "buckets":buckets, "failed_buckets":failed,
            "verified_bytes":verified_bytes, "pending_uploads":uploads
        });
        if !extended.is_empty() {
            summary["extended_metadata"] = extended.into();
        }
        if sealed_parts::enabled(&db)? {
            summary["sealed_parts_v1"] = pending_parts.into();
        }
        if sealed_parts::bodies::enabled(&db)? {
            let explicit: i64 = db.query_row(
                r#"SELECT count(*) FROM bucket_settings WHERE kind='encryption' AND value='"AES256"'"#,
                [],
                |row| row.get(0),
            )?;
            if explicit > 0 {
                summary["explicit_aes256_buckets"] = explicit.into();
            }
            let kms: i64 = db.query_row(
                r#"SELECT count(*) FROM bucket_settings WHERE kind='encryption' AND value LIKE '"arn:aws:kms:%'"#,
                [],
                |row| row.get(0),
            )?;
            if kms > 0 {
                summary["default_kms_buckets"] = kms.into();
            }
            summary["sealed_live_v1"] = db
                .query_row("SELECT count(*) FROM sealed_live_v1", [], |r| {
                    r.get::<_, i64>(0)
                })?
                .into();
            summary["sealed_history_v1"] = db
                .query_row("SELECT count(*) FROM sealed_history_v1", [], |r| {
                    r.get::<_, i64>(0)
                })?
                .into();
        }
        println!("{summary}");
    }
    if !verified {
        return Err("body verification incomplete or inconsistent".into());
    }
    Ok(())
}

// All checks and the subsequent export share this exact read transaction.
pub(super) fn import_snapshot(
    path: &std::path::Path,
    key: &crate::security::DbKey,
    name: &str,
) -> Result<Connection, Box<dyn std::error::Error>> {
    let db = snapshot(path, Some(key))?;
    sealed_parts::check(&db, true)?;
    bucket(&db, name)?;
    // Reject even newly introduced bucket-scoped state unless explicitly supported.
    let mut stmt=db.prepare("SELECT m.name FROM sqlite_schema m WHERE m.type='table' AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) WHERE name='bucket')")?;
    for table in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let table = table?;
        if matches!(
            table.as_str(),
            "objects"
                | "object_checksums"
                | "object_parts"
                | "completed_parts"
                | "sealed_live_v1"
                // A counter derived from the tables above; a quota itself is still refused.
                | "bucket_usage"
        ) {
            continue;
        }
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM \"{}\" WHERE bucket=?)",
            table.replace('"', "\"\"")
        );
        if db.query_row(&sql, [name], |r| r.get::<_, bool>(0))? {
            return Err("unsupported bucket state, source left unchanged".into());
        }
    }
    drop(stmt);
    let result = inspect(&db, name, false)?;
    if !result.verified || result.versioned || result.pending.uploads != 0 {
        return Err("expected verified unversioned objects without pending uploads".into());
    }
    Ok(db)
}
