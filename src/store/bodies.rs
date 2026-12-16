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
    let (table, parts, sql) = if history {
        (
            "history",
            "history_parts",
            "SELECT seq,key,length(data),etag,crc32,sha256 FROM history
         WHERE bucket=? AND etag IS NOT NULL",
        )
    } else {
        (
            "objects",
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
        let id: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        let size = usize::try_from(row.get::<_, i64>(2)?)?;
        let etag: String = row.get(3)?;
        let crc: Option<String> = row.get(4)?;
        let sha: Option<String> = row.get(5)?;
        let sizes = if let Some((_, count)) = etag.split_once('-') {
            if !has_parts {
                stats.missing_layout += 1;
                continue;
            }
            match download::copy_sizes(db, name, &key, history.then_some(id), size, count) {
                Ok(parts) => Some(parts),
                Err(e) if e.code().as_str() == "NotImplemented" => {
                    stats.missing_layout += 1;
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };
        let (full, composite) = copy::transfer(db, table, id, None, size, sizes.as_deref())?;
        let checked = composite.unwrap_or(full);
        if etag != checked.etag
            || crc.is_some_and(|c| c != checked.crc)
            || sha.is_some_and(|s| s != checked.sha)
        {
            stats.mismatched += 1;
        } else {
            stats.verified_bytes += size as u64;
        }
    }
    Ok(stats)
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

pub(crate) fn report(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, key)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    bucket(&db, name)?;
    let live = scan(&db, name, false)?;
    let history = scan(&db, name, true)?;
    let versioned = versions::enabled(&db, name)?;
    let projection_errors = if versioned {
        projection_errors(&db, name)?
    } else {
        0
    };
    let verified = projection_errors == 0
        && (versioned || history.bodies == 0)
        && [&live, &history]
            .iter()
            .all(|s| s.mismatched == 0 && s.missing_layout == 0);
    println!(
        "{}",
        serde_json::json!({"verified":verified,"versioned":versioned,"live":live,"history":history,"projection_errors":projection_errors})
    );
    if !verified {
        return Err("body verification incomplete or inconsistent".into());
    }
    Ok(())
}
