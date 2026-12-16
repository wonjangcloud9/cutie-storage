//! One operator-approved local report bucket. Configuration alone never
//! authorizes exporting data to another user or a remote endpoint.
use super::*;
use serde::{Deserialize, Serialize};
mod report;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS inventory_jobs(
 source TEXT NOT NULL REFERENCES buckets(name) ON DELETE CASCADE,
 id TEXT NOT NULL, target TEXT NOT NULL REFERENCES buckets(name),
 config TEXT NOT NULL, ticket TEXT NOT NULL, due INTEGER,
 PRIMARY KEY(source,id),CHECK(source<>target));
CREATE INDEX IF NOT EXISTS inventory_due ON inventory_jobs(target,due);";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    enabled: bool,
    versions: String,
    frequency: String,
    filter: Option<String>,
    prefix: Option<String>,
    fields: Option<Vec<String>>,
}

const FIELDS: [&str; 4] = ["Size", "LastModifiedDate", "ETag", "StorageClass"];
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        && !matches!(id, "." | "..")
}
fn error(name: &'static str, status: hyper::StatusCode) -> S3Error {
    let mut err = S3Error::new(s3s::S3ErrorCode::Custom(name.into()));
    err.set_status_code(status);
    err
}
fn missing() -> S3Error {
    error("NoSuchConfiguration", hyper::StatusCode::NOT_FOUND)
}

impl Plan {
    fn validate(&self) -> S3Result<()> {
        if !matches!(self.frequency.as_str(), "Daily" | "Weekly")
            || !matches!(self.versions.as_str(), "All" | "Current")
            || self.fields.as_ref().is_some_and(|v| {
                v.is_empty()
                    || v.iter()
                        .enumerate()
                        .any(|(n, f)| !FIELDS.contains(&f.as_str()) || v[..n].contains(f))
            })
            || self.prefix.as_ref().is_some_and(|s| {
                s.len() > 512
                    || s.starts_with('/')
                    || s.split('/').any(|v| matches!(v, "." | ".."))
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
            })
            || self
                .filter
                .as_ref()
                .is_some_and(|v| v.len() > 1024 || v.contains('\0'))
        {
            return Err(s3_error!(NotImplemented));
        }
        Ok(())
    }
    fn dto(self, id: String, target: String) -> InventoryConfiguration {
        InventoryConfiguration {
            id,
            is_enabled: self.enabled,
            included_object_versions: self.versions.into(),
            filter: self.filter.map(|prefix| InventoryFilter { prefix }),
            optional_fields: self.fields.map(|v| v.into_iter().map(Into::into).collect()),
            schedule: InventorySchedule {
                frequency: self.frequency.into(),
            },
            destination: InventoryDestination {
                s3_bucket_destination: InventoryS3BucketDestination {
                    bucket: format!("arn:aws:s3:::{target}"),
                    prefix: self.prefix,
                    format: InventoryFormat::from_static("CSV"),
                    account_id: None,
                    encryption: None,
                },
            },
        }
    }
}

pub(super) async fn put(
    store: &Store,
    r: S3Request<PutBucketInventoryConfigurationInput>,
) -> S3Result<()> {
    config_xml::verify(&r, "InventoryConfiguration")?;
    let i = r.input;
    let c = i.inventory_configuration;
    let dest = c.destination.s3_bucket_destination;
    if !valid_id(&i.id) || i.id != c.id {
        return Err(s3_error!(InvalidArgument));
    }
    if dest.format.as_str() != "CSV" || dest.encryption.is_some() || dest.account_id.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let target = dest
        .bucket
        .strip_prefix("arn:aws:s3:::")
        .ok_or_else(|| s3_error!(InvalidArgument))?
        .to_string();
    let plan = Plan {
        enabled: c.is_enabled,
        versions: c.included_object_versions.as_str().into(),
        frequency: c.schedule.frequency.as_str().into(),
        filter: c.filter.map(|f| f.prefix),
        prefix: dest.prefix,
        fields: c
            .optional_fields
            .map(|v| v.into_iter().map(|f| f.as_str().to_owned()).collect()),
    };
    plan.validate()?;
    let approved = store.inventory_target.clone();
    store.run(move |db| {
        let tx = versions::begin(db)?;
        bucket(&tx, &i.bucket)?;
        if approved.as_deref()!=Some(target.as_str()) || i.bucket==target {
            return Err(s3_error!(AccessDenied));
        }
        bucket(&tx, &target)?;
        let n:i64 = tx.query_row(
            "SELECT count(*) FROM inventory_jobs WHERE source=? AND id!=?",
            params![i.bucket,i.id],
            |r|r.get(0),
        ).map_err(internal)?;
        if n>=1000 {
            return Err(error("TooManyConfigurations",hyper::StatusCode::BAD_REQUEST));
        }
        let sql = "INSERT INTO inventory_jobs(source,id,target,config,ticket,due)
            VALUES(?1,?2,?3,?4,lower(hex(randomblob(16))),CASE WHEN ?5 THEN unixepoch() END)
            ON CONFLICT(source,id) DO UPDATE SET target=excluded.target,config=excluded.config,
            ticket=excluded.ticket,due=excluded.due WHERE config<>excluded.config OR target<>excluded.target";
        let json=serde_json::to_string(&plan).map_err(internal)?;
        tx.execute(sql,params![i.bucket,i.id,target,json,plan.enabled]).map_err(write_error)?;
        tx.commit().map_err(write_error)
    }).await
}

pub(super) fn get(
    db: &Connection,
    i: GetBucketInventoryConfigurationInput,
) -> S3Result<GetBucketInventoryConfigurationOutput> {
    bucket(db, &i.bucket)?;
    if !db.table_exists(None, "inventory_jobs").map_err(internal)? {
        return Err(missing());
    }
    let (target, json): (String, String) = db
        .query_row(
            "SELECT target,config FROM inventory_jobs WHERE source=? AND id=?",
            params![i.bucket, i.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(missing)?;
    let plan: Plan = serde_json::from_str(&json).map_err(internal)?;
    Ok(GetBucketInventoryConfigurationOutput {
        inventory_configuration: Some(plan.dto(i.id, target)),
    })
}

pub(super) fn list(
    db: &Connection,
    i: ListBucketInventoryConfigurationsInput,
) -> S3Result<ListBucketInventoryConfigurationsOutput> {
    bucket(db, &i.bucket)?;
    let cursor = if let Some(token) = &i.continuation_token {
        let data = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| s3_error!(InvalidArgument))?;
        let (source, id): (String, String) =
            serde_json::from_slice(&data).map_err(|_| s3_error!(InvalidArgument))?;
        if source != i.bucket || !valid_id(&id) {
            return Err(s3_error!(InvalidArgument));
        }
        id
    } else {
        String::new()
    };
    let mut results = Vec::new();
    let mut next = None;
    if db.table_exists(None, "inventory_jobs").map_err(internal)? {
        let mut stmt=db.prepare("SELECT id,target,config FROM inventory_jobs WHERE source=? AND id>? ORDER BY id LIMIT 101").map_err(internal)?;
        let mut rows = stmt.query(params![i.bucket, cursor]).map_err(internal)?;
        while let Some(r) = rows.next().map_err(internal)? {
            let plan: Plan =
                serde_json::from_str(r.get::<_, String>(2).map_err(internal)?.as_str())
                    .map_err(internal)?;
            results.push(plan.dto(r.get(0).map_err(internal)?, r.get(1).map_err(internal)?));
        }
        if results.len() > 100 {
            results.pop();
            next = Some(
                URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&(&i.bucket, &results[99].id)).map_err(internal)?),
            );
        }
    }
    Ok(ListBucketInventoryConfigurationsOutput {
        continuation_token: i.continuation_token,
        inventory_configuration_list: Some(results),
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
    })
}
pub(super) fn delete(
    db: &mut Connection,
    i: DeleteBucketInventoryConfigurationInput,
) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    if tx
        .execute(
            "DELETE FROM inventory_jobs WHERE source=? AND id=?",
            params![i.bucket, i.id],
        )
        .map_err(write_error)?
        == 0
    {
        return Err(missing());
    }
    tx.commit().map_err(write_error)
}

// Offline checks also accept snapshots from before this optional scheduler.
pub(super) fn valid(db: &Connection, source: &str) -> rusqlite::Result<bool> {
    if !db.table_exists(None, "inventory_jobs")? {
        return Ok(true);
    }
    let mut stmt =
        db.prepare("SELECT id,target,config,ticket,due FROM inventory_jobs WHERE source=?")?;
    let mut rows = stmt.query([source])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let target: String = row.get(1)?;
        let Ok(plan) = serde_json::from_str::<Plan>(&row.get::<_, String>(2)?) else {
            return Ok(false);
        };
        let ticket: String = row.get(3)?;
        let due: Option<i64> = row.get(4)?;
        count += 1;
        if count > 1000
            || !valid_id(&id)
            || source == target
            || !s3s::path::check_bucket_name(&target)
            || ticket.len() != 32
            || !ticket.bytes().all(|v| v.is_ascii_hexdigit())
            || plan.validate().is_err()
            || plan.enabled != due.is_some()
            || due.is_some_and(|d| !(0..=253402300799).contains(&d))
        {
            return Ok(false);
        }
    }
    Ok(true)
}
