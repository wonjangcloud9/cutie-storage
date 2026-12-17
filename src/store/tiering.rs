//! Local logical archive. Only explicitly opted-in single PUTs are tracked.
//! Never rewrite an immutable body or move plaintext outside the encrypted DB.
use super::*;

pub(super) const SCHEMA: &str = "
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
    Ok(if state(db, b, k)?.is_some() {
        CLASS
    } else {
        "STANDARD"
    })
}

pub(super) fn touch(db: &Connection, b: &str, k: &str, generation: &str) -> S3Result<()> {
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

pub(super) fn restore(db: &mut Connection, i: RestoreObjectInput) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    policy::read(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    tags::target(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    let Some((generation, true)) = state(&tx, &i.bucket, &i.key)? else {
        return Err(s3_error!(InvalidObjectState));
    };
    touch(&tx, &i.bucket, &i.key, &generation)?;
    tx.commit().map_err(write_error)
}
