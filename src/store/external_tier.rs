//! A signed finalization attaches a verified external receipt to a specific
//! delete marker. Network I/O never takes place inside the writer transaction.
use super::*;
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tier_archives(
 marker INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,
 original TEXT NOT NULL, receipt TEXT NOT NULL UNIQUE, bytes INTEGER NOT NULL,
 days INTEGER, restored TEXT, until INTEGER);
CREATE TABLE IF NOT EXISTS tier_attempts(
 seq INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,
 retry INTEGER NOT NULL);";
pub(super) fn enabled() -> bool {
    std::env::var_os("CUTIE_TIER_WORKER").is_some()
}
pub(super) fn cloud(rule: &LifecycleRule) -> bool {
    rule.transitions.iter().flatten().any(|t| {
        t.storage_class
            .as_ref()
            .is_some_and(|v| v.as_str() == "CLOUDTIER")
    })
}
pub(super) fn validate(rules: &LifecycleRules) -> S3Result<()> {
    if !rules.iter().any(cloud) {
        return Ok(());
    }
    if !enabled()
        || rules.len() != 1
        || lifecycle::prefix(&rules[0]).is_empty()
        || rules[0].expiration.is_some()
        || rules[0].noncurrent_version_expiration.is_some()
        || rules[0].noncurrent_version_transitions.is_some()
        || rules[0].transitions.as_ref().is_none_or(|t| t.len() != 1)
    {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(())
}
fn due(db: &Connection, b: &str) -> S3Result<Option<(String, i64)>> {
    let Some(rules) = controls::get::<LifecycleRules>(db, b, "lifecycle")? else {
        return Ok(None);
    };
    if !rules.iter().any(cloud) {
        return Ok(None);
    }
    validate(&rules)?;
    let r = &rules[0];
    if r.status.as_str() != "Enabled" || !versions::enabled(db, b)? || versions::suspended(db, b)? {
        return Ok(None);
    }
    let days = r
        .transitions
        .as_ref()
        .and_then(|v| v.first())
        .and_then(|s| s.days)
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    Ok(Some((
        lifecycle::prefix(r).to_owned(),
        i64::from(days) * lifecycle::day(),
    )))
}
pub(super) fn token<T>(r: &S3Request<T>, name: &str) -> S3Result<Option<String>> {
    let Some(v) = r.headers.get(name) else {
        return Ok(None);
    };
    if !enabled()
        || !r.headers.contains_key("authorization")
        || !matches!(
            r.extensions.get::<crate::security::Principal>(),
            Some(crate::security::Principal::Admin)
        )
        || r.headers.get_all(name).iter().count() != 1
        || v.as_bytes().len() != 64
        || !v.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return Err(s3_error!(AccessDenied));
    }
    Ok(Some(v.to_str().map_err(internal)?.to_owned()))
}
pub(super) fn retired(
    db: &Connection,
    b: &str,
    k: &str,
    id: &str,
    seq: i64,
    receipt: &str,
) -> S3Result<()> {
    let (prefix, age) = due(db, b)?.ok_or_else(|| s3_error!(PreconditionFailed))?;
    if !k.starts_with(&prefix) {
        return Err(s3_error!(PreconditionFailed));
    }
    let changed = db
        .execute(
            "INSERT INTO tier_archives(marker,original,receipt,bytes)
 SELECT (SELECT max(seq) FROM history WHERE bucket=?1 AND key=?2),?3,?4,length(data)
 FROM history WHERE seq=?5 AND id=?3 AND updated<=unixepoch()-?6 AND etag IS NOT NULL",
            params![b, k, id, receipt, seq, age],
        )
        .map_err(write_error)?;
    if changed != 1 {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(())
}
pub(super) fn finish(
    db: &Connection,
    b: &str,
    k: &str,
    id: Option<&str>,
    token: Option<&str>,
) -> S3Result<()> {
    let Some(token) = token else { return Ok(()) };
    let id = id
        .filter(|s| *s != "null")
        .ok_or_else(|| s3_error!(InvalidBucketState))?;
    let changed=db.execute("UPDATE tier_archives SET restored=?1,until=unixepoch()+days*?2,days=NULL
 WHERE receipt=?3 AND days IS NOT NULL AND marker=(SELECT seq FROM history WHERE bucket=?4 AND key=?5 ORDER BY seq DESC LIMIT 1 OFFSET 1)",
 params![id,lifecycle::day(),token,b,k]).map_err(write_error)?;
    if changed != 1 {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(())
}
pub(super) fn request(db: &Connection, i: &RestoreObjectInput) -> S3Result<bool> {
    let days = i
        .restore_request
        .as_ref()
        .and_then(|r| r.days)
        .filter(|d| (1..=36500).contains(d));
    let marker=db.query_row("SELECT marker FROM tier_archives WHERE marker=(SELECT max(seq) FROM history WHERE bucket=? AND key=?) AND (?3 IS NULL OR original=?3)",params![i.bucket,i.key,i.version_id],|r|r.get::<_,i64>(0)).optional().map_err(internal)?;
    let Some(marker) = marker else {
        return Ok(false);
    };
    let n = days.ok_or_else(|| s3_error!(InvalidArgument))?;
    if db
        .execute(
            "UPDATE tier_archives SET days=? WHERE marker=? AND days IS NULL",
            params![n, marker],
        )
        .map_err(write_error)?
        == 0
    {
        return Err(s3_error!(RestoreAlreadyInProgress));
    }
    db.execute("DELETE FROM tier_attempts WHERE seq=?", [marker])
        .map_err(write_error)?;
    Ok(true)
}
pub(super) struct Archived {
    pub original: String,
    pub bytes: i64,
    pub pending: bool,
    pub restored: Option<String>,
    pub until: Option<i64>,
}
pub(super) async fn status(
    store: &Store,
    b: String,
    k: String,
    version: Option<String>,
) -> S3Result<Option<Archived>> {
    store.snapshot(move|db|{
 policy::read(&db,&b,&k,version.as_deref())?;
 db.query_row("SELECT a.original,a.bytes,a.days IS NOT NULL,CASE WHEN a.marker!=h.seq THEN a.until END, a.restored FROM tier_archives a JOIN history m ON m.seq=a.marker JOIN history h ON h.bucket=m.bucket AND h.key=m.key
 WHERE h.seq=(SELECT max(seq) FROM history WHERE bucket=?1 AND key=?2)
 AND (a.marker=h.seq OR a.restored=h.id) AND (?3 IS NULL OR ?3=a.original OR ?3=a.restored)",
 params![b,k,version],|r|Ok(Archived{original:r.get(0)?,bytes:r.get(1)?,pending:r.get(2)?,until:r.get(3)?,restored:r.get(4)?})).optional().map_err(internal)
 }).await
}

type Job = (i64, String, String, String, Option<String>);
fn next(db: &mut Connection) -> S3Result<Option<Job>> {
    let tx = versions::begin(db)?;
    // Remove just the temporary copy, even if a newer version now exists.
    let expired=tx.query_row("SELECT a.marker,m.bucket,m.key,a.restored FROM tier_archives a JOIN history m ON m.seq=a.marker WHERE a.until<=unixepoch() LIMIT 1",[],|r|Ok((r.get::<_,i64>(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(internal)?;
    if let Some((marker, bucket, key, version_id)) = expired {
        versions::delete_one(
            &tx,
            DeleteObjectInput {
                bucket,
                key,
                version_id,
                ..Default::default()
            },
        )?;
        tx.execute(
            "UPDATE tier_archives SET restored=NULL,until=NULL WHERE marker=?",
            [marker],
        )
        .map_err(write_error)?;
    }
    let mut job:Option<Job>=tx.query_row("SELECT h.seq,h.bucket,h.key,a.original,a.receipt FROM tier_archives a JOIN history h ON h.seq=a.marker LEFT JOIN tier_attempts t ON h.seq=t.seq
 WHERE a.days IS NOT NULL AND coalesce(t.retry,0)<=unixepoch() AND h.seq=(SELECT max(seq) FROM history WHERE bucket=h.bucket AND key=h.key) LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(internal)?;
    if job.is_none() {
        let buckets=tx.prepare("SELECT bucket FROM bucket_settings WHERE kind='lifecycle' AND instr(value,'CLOUDTIER')>0").map_err(internal)?.query_map([],|r|r.get::<_,String>(0)).map_err(internal)?.collect::<rusqlite::Result<Vec<_>>>().map_err(internal)?;
        for b in buckets {
            let Some((prefix, age)) = due(&tx, &b)? else {
                continue;
            };
            job=tx.query_row("SELECT h.seq,h.bucket,h.key,h.id FROM history h LEFT JOIN tier_attempts t ON h.seq=t.seq
 WHERE h.bucket=?1 AND substr(h.key,1,length(?2))=?2 AND h.updated<=unixepoch()-?3 AND h.id!='null' AND h.etag IS NOT NULL AND coalesce(t.retry,0)<=unixepoch()
 AND h.seq=(SELECT max(seq) FROM history WHERE bucket=h.bucket AND key=h.key)
 AND NOT EXISTS(SELECT 1 FROM tier_archives a WHERE a.restored=h.id) ORDER BY h.seq LIMIT 1",params![b,prefix,age],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,None))).optional().map_err(internal)?;
            if job.is_some() {
                break;
            }
        }
    }
    if let Some((seq, ..)) = &job {
        tx.execute(
            "INSERT OR REPLACE INTO tier_attempts VALUES(?,unixepoch()+300)",
            [seq],
        )
        .map_err(write_error)?;
    }
    tx.commit().map_err(write_error)?;
    Ok(job)
}

pub(crate) fn start(
    db: Option<&Store>,
    port: u16,
    period: std::time::Duration,
    readonly: bool,
) -> Result<(), String> {
    if !enabled() {
        return Ok(());
    }
    let store = db
        .filter(|s| s.key.is_some() && !readonly)
        .ok_or("external tier requires a TLS SQLite writer")?
        .clone();
    if std::env::var("CUTIE_TIER_EXPORT").as_deref() != Ok("1") {
        return Err("external tier requires CUTIE_TIER_EXPORT=1".into());
    }
    for name in [
        "CUTIE_TIER_PYTHON",
        "CUTIE_TIER_WORKER",
        "CUTIE_TIER_RECEIPTS",
        "CUTIE_TIER_BUCKET",
        "CUTIE_TIER_RETENTION_DAYS",
        "CUTIE_HOT_CA",
        "CUTIE_COLD_URL",
        "CUTIE_COLD_ACCESS_KEY",
        "CUTIE_COLD_SECRET_KEY",
    ] {
        if std::env::var(name).unwrap_or_default().is_empty() {
            return Err(format!("missing {name}"));
        }
    }
    let python = std::env::var("CUTIE_TIER_PYTHON").unwrap();
    let worker = std::env::var("CUTIE_TIER_WORKER").unwrap();
    if !std::path::Path::new(&python).is_absolute() || !std::path::Path::new(&worker).is_absolute()
    {
        return Err("absolute tier executable paths required".into());
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let job = match store.run(next).await {
                Ok(Some(j)) => j,
                Ok(None) => continue,
                Err(_) => {
                    eprintln!("tier scheduling failed");
                    continue;
                }
            };
            let mut command = tokio::process::Command::new(&python);
            command
                .env_clear()
                .args(["-I", &worker, "worker"])
                .kill_on_drop(true)
                .env("CUTIE_HOT_URL", format!("https://127.0.0.1:{port}"))
                .env(
                    "CUTIE_HOT_ACCESS_KEY",
                    std::env::var("CUTIE_ACCESS_KEY").unwrap(),
                )
                .env(
                    "CUTIE_HOT_SECRET_KEY",
                    std::env::var("CUTIE_SECRET_KEY").unwrap(),
                )
                .env("CUTIE_TIER_JOB", serde_json::to_string(&job).unwrap());
            for (name, value) in std::env::vars_os() {
                if name.to_str().is_some_and(|v| {
                    v.starts_with("CUTIE_COLD_")
                        || matches!(
                            v,
                            "CUTIE_HOT_CA"
                                | "CUTIE_TIER_RECEIPTS"
                                | "CUTIE_TIER_BUCKET"
                                | "CUTIE_TIER_RETENTION_DAYS"
                        )
                }) {
                    command.env(name, value);
                }
            }
            if !matches!(tokio::time::timeout(std::time::Duration::from_secs(86400),command.status()).await,Ok(Ok(s)) if s.success())
            {
                eprintln!("external tier job failed; retained receipt or source for retry");
            }
        }
    });
    Ok(())
}
