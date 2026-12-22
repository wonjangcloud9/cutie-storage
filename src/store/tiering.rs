//! Local logical archive. Only explicitly opted-in single PUTs are tracked.
//! Never rewrite an immutable body or move plaintext outside the encrypted DB.
use super::*;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS upload_tiers(
 upload TEXT PRIMARY KEY REFERENCES uploads(id) ON DELETE CASCADE,class TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history_tiers(
 seq INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,class TEXT NOT NULL,
 step INTEGER NOT NULL, old INTEGER NOT NULL,until INTEGER);
CREATE TABLE IF NOT EXISTS local_tiers(
 bucket TEXT NOT NULL,key TEXT NOT NULL,class TEXT NOT NULL,step INTEGER NOT NULL,until INTEGER,
 PRIMARY KEY(bucket,key),FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS object_tiers(
 bucket TEXT NOT NULL, key TEXT NOT NULL, generation TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))),
 accessed INTEGER NOT NULL, due INTEGER,
 PRIMARY KEY(bucket,key), FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);";

pub(super) const CLASS: &str = "INTELLIGENT_TIERING";
type Rule = (String, bool, i32);
fn rule(db: &Connection, b: &str) -> S3Result<Option<Rule>> {
    bucket(db, b)?;
    controls::get(db, b, "tiering")
}

pub(super) fn lookup(
    db: &Connection,
    b: &str,
    id: Option<&str>,
) -> S3Result<Option<IntelligentTieringConfiguration>> {
    let Some((name, enabled, days)) = rule(db, b)?.filter(|r| id.is_none_or(|v| v == r.0)) else {
        return if id.is_some() {
            Err(controls::missing_config())
        } else {
            Ok(None)
        };
    };
    Ok(Some(IntelligentTieringConfiguration {
        id: name,
        filter: None,
        status: IntelligentTieringStatus::from_static(if enabled { "Enabled" } else { "Disabled" }),
        tierings: vec![Tiering {
            days,
            access_tier: IntelligentTieringAccessTier::from_static("ARCHIVE_ACCESS"),
        }],
    }))
}

pub(super) fn configure(
    db: &mut Connection,
    b: String,
    id: String,
    c: Option<IntelligentTieringConfiguration>,
) -> S3Result<()> {
    let tx = versions::begin(db)?;
    let prior = rule(&tx, &b)?;
    if !controls::valid_config_id(&id) {
        return Err(s3_error!(InvalidArgument));
    }
    let days = if let Some(c) = c {
        if c.id != id {
            return Err(s3_error!(InvalidArgument));
        }
        if c.filter.is_some()
            || c.tierings.len() != 1
            || c.tierings[0].access_tier.as_str() != "ARCHIVE_ACCESS"
            || prior.is_some_and(|v| v.0 != id)
        {
            return Err(s3_error!(NotImplemented));
        }
        let days = c.tierings[0].days;
        if !(90..=730).contains(&days) {
            return Err(s3_error!(InvalidArgument));
        }
        let enabled = match c.status.as_str() {
            "Enabled" => true,
            "Disabled" => false,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        controls::save(&tx, &b, "tiering", &(id, enabled, days))?;
        enabled.then_some(days)
    } else {
        if prior.is_none_or(|v| v.0 != id) {
            return Err(controls::missing_config());
        }
        tx.execute(
            "DELETE FROM bucket_settings WHERE bucket=? AND kind='tiering'",
            [&b],
        )
        .map_err(write_error)?;
        None
    };
    // Disabling a rule cannot recall already archived objects.
    tx.execute("UPDATE object_tiers SET due=accessed+?1*86400 WHERE bucket=?2 AND (due IS NULL OR due>unixepoch())
      AND EXISTS(SELECT 1 FROM objects WHERE bucket=?2 AND key=object_tiers.key AND length(data)>=131072)",params![days,b]).map_err(write_error)?;
    tx.commit().map_err(write_error)
}

pub(super) fn enroll(db: &Connection, b: &str, k: &str) -> S3Result<()> {
    let Some((_, true, days)) = rule(db, b)? else {
        return Err(s3_error!(NotImplemented));
    };
    if versions::enabled(db, b)? {
        return Err(s3_error!(NotImplemented));
    }
    db.execute(
        "INSERT INTO object_tiers(bucket,key,accessed,due)
      SELECT bucket,key,unixepoch(),CASE WHEN length(data)>=131072 THEN unixepoch()+?3*86400 END
      FROM objects WHERE bucket=?1 AND key=?2",
        params![b, k, days],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn state(db: &Connection, b: &str, k: &str) -> S3Result<Option<(String, bool)>> {
    if let Some((class, expiry)) = local(db, b, k)? {
        return Ok(Some((
            String::new(),
            class == "GLACIER" && expiry.is_none(),
        )));
    }
    if !db.table_exists(None, "object_tiers").map_err(internal)? {
        return Ok(None);
    }
    db.query_row(
        "SELECT generation,coalesce(due<=unixepoch(),0) FROM object_tiers WHERE bucket=? AND key=?",
        params![b, k],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(internal)
}
pub(super) fn class(db: &Connection, b: &str, k: &str) -> S3Result<&'static str> {
    if let Some((name, _)) = local(db, b, k)? {
        return Ok(name);
    }
    Ok(if state(db, b, k)?.is_some() {
        CLASS
    } else {
        "STANDARD"
    })
}

pub(super) fn touch(db: &Connection, b: &str, k: &str, generation: &str) -> S3Result<()> {
    if generation.is_empty() {
        return Ok(());
    }
    if db.is_readonly("main").map_err(internal)? {
        return Ok(());
    }
    let days = controls::get::<Rule>(db, b, "tiering")?
        .filter(|r| r.1)
        .map(|r| r.2);
    db.execute("UPDATE object_tiers SET accessed=unixepoch(),due=CASE WHEN due IS NOT NULL THEN unixepoch()+?4*86400 END
        WHERE bucket=?1 AND key=?2 AND generation=?3",params![b,k,generation,days]).map_err(write_error)?;
    Ok(())
}

pub(super) fn restore(db: &mut Connection, i: RestoreObjectInput, admin: bool) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    policy::read(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    if admin && external_tier::enabled() && external_tier::request(&tx, &i)? {
        return tx.commit().map_err(write_error);
    }
    tags::target(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    let days = i.restore_request.as_ref().and_then(|r| r.days);
    if let Some(v) = versions::resolve(&tx, &i.bucket, &i.key, i.version_id.as_deref())? {
        if !matches!(historical(&tx, v.seq)?, Some(("GLACIER", _))) {
            return Err(s3_error!(InvalidObjectState));
        }
        let n = days
            .filter(|n| (1..=36500).contains(n))
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        tx.execute(
            "UPDATE history_tiers SET until=unixepoch()+? WHERE seq=?",
            params![i64::from(n) * lifecycle::day(), v.seq],
        )
        .map_err(write_error)?;
        return tx.commit().map_err(write_error);
    }
    if let Some(("GLACIER", _)) = local(&tx, &i.bucket, &i.key)? {
        let n = days
            .filter(|n| (1..=36500).contains(n))
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        tx.execute(
            "UPDATE local_tiers SET until=unixepoch()+? WHERE bucket=? AND key=?",
            params![i64::from(n) * lifecycle::day(), i.bucket, i.key],
        )
        .map_err(write_error)?;
        return tx.commit().map_err(write_error);
    }
    if days.is_some() {
        return Err(s3_error!(InvalidArgument));
    }
    let Some((generation, true)) = state(&tx, &i.bucket, &i.key)? else {
        return Err(s3_error!(InvalidObjectState));
    };
    touch(&tx, &i.bucket, &i.key, &generation)?;
    tx.commit().map_err(write_error)
}

// SQLite class transitions change availability while keeping the original
// ciphertext, version metadata, checksum and retention in the same transaction.
pub(super) fn local_class(value: &str) -> S3Result<&'static str> {
    match value {
        "STANDARD" => Ok("STANDARD"),
        "STANDARD_IA" => Ok("STANDARD_IA"),
        "GLACIER" => Ok("GLACIER"),
        "REDUCED_REDUNDANCY" => Ok("REDUCED_REDUNDANCY"),
        _ => Err(s3_error!(InvalidStorageClass)),
    }
}

// As in S3, a write can name REDUCED_REDUNDANCY but a lifecycle rule cannot.
pub(super) fn transition_class(value: &str) -> S3Result<&'static str> {
    local_class(value).and_then(|class| match class {
        "REDUCED_REDUNDANCY" => Err(s3_error!(InvalidStorageClass)),
        _ => Ok(class),
    })
}

/// The logical class a copy or multipart upload names, or None for STANDARD.
pub(super) fn requested(value: Option<&StorageClass>) -> S3Result<Option<&'static str>> {
    match value.map(|v| v.as_str()) {
        None | Some("STANDARD") => Ok(None),
        Some(class) if minio_compat() => local_class(class)
            .map(Some)
            .map_err(|_| s3_error!(NotImplemented)),
        Some(_) => Err(s3_error!(NotImplemented)),
    }
}

pub(super) fn stage(db: &Connection, id: &str, class: &str) -> S3Result<()> {
    db.execute("INSERT INTO upload_tiers VALUES(?,?)", params![id, class])
        .map_err(write_error)?;
    Ok(())
}

pub(super) fn staged(db: &Connection, id: &str) -> S3Result<Option<&'static str>> {
    // A read-only copy of an older store has no such table.
    if !db.table_exists(None, "upload_tiers").map_err(internal)? {
        return Ok(None);
    }
    db.query_row("SELECT class FROM upload_tiers WHERE upload=?", [id], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .map_err(internal)?
    .map(|class| local_class(&class))
    .transpose()
}

/// Label a new object. In a versioned bucket the label belongs to its version.
pub(super) fn assign(
    db: &Connection,
    b: &str,
    k: &str,
    version: Option<&str>,
    class: &str,
) -> S3Result<()> {
    let class = local_class(class)?;
    if controls::get::<bool>(db, b, "directory")?.is_some() {
        return Err(s3_error!(InvalidBucketState));
    }
    if versions::enabled(db, b)? {
        let id = version.ok_or_else(|| s3_error!(InternalError))?;
        let added = db
            .execute(
                "INSERT INTO history_tiers(seq,class,step,old)
                 SELECT seq,?,0,0 FROM history WHERE bucket=? AND key=? AND id=?",
                params![class, b, k, id],
            )
            .map_err(write_error)?;
        return if added == 1 {
            Ok(())
        } else {
            Err(s3_error!(InternalError))
        };
    }
    db.execute(
        "INSERT INTO local_tiers(bucket,key,class,step) VALUES(?,?,?,0)",
        params![b, k, class],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn local(
    db: &Connection,
    b: &str,
    k: &str,
) -> S3Result<Option<(&'static str, Option<i64>)>> {
    if !db.table_exists(None, "local_tiers").map_err(internal)? {
        return Ok(None);
    }
    if versions::enabled(db, b)?
        && let Some(seq) = db
            .query_row(
                "SELECT max(seq) FROM history WHERE bucket=? AND key=?",
                params![b, k],
                |r| r.get::<_, Option<i64>>(0),
            )
            .map_err(internal)?
    {
        return historical(db, seq);
    }
    let row=db.query_row("SELECT class,CASE WHEN until>unixepoch() THEN until END FROM local_tiers WHERE bucket=? AND key=?",params![b,k],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<i64>>(1)?))).optional().map_err(internal)?;
    row.map(|(name, expiry)| Ok((local_class(&name)?, expiry)))
        .transpose()
}

pub(super) fn restored(expiry: Option<i64>) -> S3Result<Option<String>> {
    let Some(until) = expiry else { return Ok(None) };
    let mut buf = Vec::new();
    time(until)
        .format(TimestampFormat::HttpDate, &mut buf)
        .map_err(internal)?;
    Ok(Some(format!(
        "ongoing-request=\"false\", expiry-date=\"{}\"",
        String::from_utf8(buf).map_err(internal)?
    )))
}

pub(super) fn historical(
    db: &Connection,
    seq: i64,
) -> S3Result<Option<(&'static str, Option<i64>)>> {
    if !db.table_exists(None, "history_tiers").map_err(internal)? {
        return Ok(None);
    }
    let row=db.query_row("SELECT class,CASE WHEN until>unixepoch() THEN until END FROM history_tiers WHERE seq=?",[seq],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<i64>>(1)?))).optional().map_err(internal)?;
    row.map(|(name, expiry)| Ok((local_class(&name)?, expiry)))
        .transpose()
}
