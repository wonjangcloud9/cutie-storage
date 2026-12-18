//! Only explicitly enabled AbortIncompleteMultipartUpload rules are executable.
//! A sweep never issues an object deletion or mutates history.
use super::*;
use crate::audit::{Context, Sink};
use sha2::Sha256;

pub(super) fn validate(rules: &LifecycleRules) -> S3Result<()> {
    let mut ids = std::collections::HashSet::new();
    if !(1..=1000).contains(&rules.len()) {
        return Err(s3_error!(InvalidArgument));
    }
    for r in rules {
        if r.expiration.is_some()
            || r.transitions.is_some()
            || r.noncurrent_version_expiration.is_some()
            || r.noncurrent_version_transitions.is_some()
            || r.filter.as_ref().is_some_and(|f| {
                f.and.is_some()
                    || f.tag.is_some()
                    || f.object_size_greater_than.is_some()
                    || f.object_size_less_than.is_some()
            })
        {
            return Err(s3_error!(NotImplemented));
        }
        if r.id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 255 || !ids.insert(id))
            || !matches!(r.status.as_str(), "Enabled" | "Disabled")
            || r.filter.is_some() == r.prefix.is_some()
            || !matches!(
                r.abort_incomplete_multipart_upload
                    .as_ref()
                    .and_then(|a| a.days_after_initiation),
                Some(1..=36500)
            )
        {
            return Err(s3_error!(InvalidArgument));
        }
    }
    Ok(())
}

pub(super) fn due(rules: &LifecycleRules, key: &str, age: i64) -> bool {
    rules.iter().any(|r| {
        let prefix = r
            .prefix
            .as_deref()
            .or_else(|| r.filter.as_ref()?.prefix.as_deref())
            .unwrap_or("");
        r.status.as_str() == "Enabled"
            && key.starts_with(prefix)
            && r.abort_incomplete_multipart_upload
                .as_ref()
                .and_then(|a| a.days_after_initiation)
                .is_some_and(|days| age >= i64::from(days) * 86400)
    })
}

struct Candidate {
    bucket: String,
    key: String,
    id: String,
}

fn candidates(db: Connection) -> S3Result<Vec<Candidate>> {
    let mut stmt = db
        .prepare("SELECT bucket,value FROM bucket_settings WHERE kind='lifecycle'")
        .map_err(internal)?;
    let mut policies = stmt.query([]).map_err(internal)?;
    let mut out = Vec::new();
    let mut uploads=db.prepare("SELECT key,id,unixepoch()-created FROM uploads WHERE bucket=? AND created<=unixepoch()-86400").map_err(internal)?;
    while let Some(row) = policies.next().map_err(internal)? {
        let b: String = row.get(0).map_err(internal)?;
        let rules: LifecycleRules =
            serde_json::from_str(&row.get::<_, String>(1).map_err(internal)?).map_err(internal)?;
        validate(&rules)?;
        let mut rows = uploads.query([&b]).map_err(internal)?;
        while let Some(row) = rows.next().map_err(internal)? {
            let k: String = row.get(0).map_err(internal)?;
            if due(&rules, &k, row.get(2).map_err(internal)?) {
                out.push(Candidate {
                    bucket: b.clone(),
                    key: k,
                    id: row.get(1).map_err(internal)?,
                });
                if out.len() == 64 {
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
    validate(&rules)?;
    let age = tx
        .query_row(
            "SELECT unixepoch()-created FROM uploads WHERE bucket=? AND key=? AND id=?",
            params![c.bucket, c.key, c.id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(internal)?;
    if !age.is_some_and(|a| due(&rules, &c.key, a)) {
        return Ok(false);
    }
    let removed = tx
        .execute("DELETE FROM uploads WHERE id=?", [c.id])
        .map_err(write_error)?;
    tx.commit().map_err(write_error)?;
    Ok(removed == 1)
}

impl Store {
    pub(crate) async fn sweep(&self, sink: &Sink) -> S3Result<()> {
        self.run(metadata::expire).await?;
        for c in self.snapshot(candidates).await? {
            let event = Context::new(sink.clone(), None, None);
            let request = serde_json::json!({"actor":"lifecycle","operation":"LifecycleAbortMultipartUpload","bucket":c.bucket,
            "key_sha256":format!("{:x}",Sha256::digest(c.key.as_bytes())),
            "upload_sha256":format!("{:x}",Sha256::digest(c.id.as_bytes()))});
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
