//! Daily STANDARD snapshots. Optional CSV delivery uses the same operator
//! approval and transactional publication as inventory.
use super::*;
use serde::{Deserialize, Serialize};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS analytics_jobs(
 source TEXT NOT NULL REFERENCES buckets(name) ON DELETE CASCADE,
 id TEXT NOT NULL, target TEXT REFERENCES buckets(name),
 config TEXT NOT NULL, ticket TEXT NOT NULL, due INTEGER NOT NULL,
 observed INTEGER, objects INTEGER, bytes INTEGER,
 PRIMARY KEY(source,id),CHECK(source<>target));
CREATE INDEX IF NOT EXISTS analytics_due ON analytics_jobs(target,due);";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub filter: Option<String>,
    pub prefix: Option<String>,
}

impl Plan {
    pub(super) fn validate(&self, target: Option<&str>) -> S3Result<()> {
        if inventory::invalid_prefixes(self.prefix.as_deref(), self.filter.as_deref())
            || (target.is_none() && self.prefix.is_some())
            || target.is_some_and(|v| !s3s::path::check_bucket_name(v))
        {
            return Err(s3_error!(InvalidArgument));
        }
        Ok(())
    }
    pub(super) fn dto(self, id: String, target: Option<String>) -> AnalyticsConfiguration {
        AnalyticsConfiguration {
            id,
            filter: self.filter.map(AnalyticsFilter::Prefix),
            storage_class_analysis: StorageClassAnalysis {
                data_export: target.map(|target| StorageClassAnalysisDataExport {
                    output_schema_version: StorageClassAnalysisSchemaVersion::from_static("V_1"),
                    destination: AnalyticsExportDestination {
                        s3_bucket_destination: AnalyticsS3BucketDestination {
                            bucket: format!("arn:aws:s3:::{target}"),
                            prefix: self.prefix,
                            format: AnalyticsS3ExportFileFormat::from_static("CSV"),
                            bucket_account_id: None,
                        },
                    },
                }),
            },
        }
    }
}

pub(super) async fn put(
    store: &Store,
    r: S3Request<PutBucketAnalyticsConfigurationInput>,
) -> S3Result<()> {
    config_xml::verify(&r, "AnalyticsConfiguration")?;
    let i = r.input;
    let c = i.analytics_configuration;
    if !controls::valid_config_id(&i.id) || i.id != c.id {
        return Err(s3_error!(InvalidArgument));
    }
    let filter = match c.filter {
        None => None,
        Some(AnalyticsFilter::Prefix(p)) => Some(p),
        _ => return Err(s3_error!(NotImplemented)),
    };
    let (target, prefix) = if let Some(export) = c.storage_class_analysis.data_export {
        let dest = export.destination.s3_bucket_destination;
        if export.output_schema_version.as_str() != "V_1"
            || dest.format.as_str() != "CSV"
            || dest.bucket_account_id.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let target = dest
            .bucket
            .strip_prefix("arn:aws:s3:::")
            .ok_or_else(|| s3_error!(InvalidArgument))?
            .to_owned();
        (Some(target), dest.prefix)
    } else {
        (None, None)
    };
    let plan = Plan { filter, prefix };
    plan.validate(target.as_deref())?;
    let approved = store.inventory_target.clone();
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &i.bucket)?;
            if let Some(name) = target.as_deref() {
                if approved.as_deref() != Some(name) || name == i.bucket {
                    return Err(s3_error!(AccessDenied));
                }
                bucket(&tx, name)?;
            }
            let n: i64 = tx
                .query_row(
                    "SELECT count(*) FROM analytics_jobs WHERE source=? AND id!=?",
                    params![i.bucket, i.id],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if n >= 1000 {
                return Err(controls::too_many_configs());
            }
            let sql = "INSERT INTO analytics_jobs(source,id,target,config,ticket,due)
            VALUES(?,?,?,?,lower(hex(randomblob(16))),unixepoch())
            ON CONFLICT(source,id) DO UPDATE SET target=excluded.target,config=excluded.config,
            ticket=excluded.ticket,due=excluded.due,observed=NULL,objects=NULL,bytes=NULL
            WHERE config<>excluded.config OR target IS NOT excluded.target";
            let json = serde_json::to_string(&plan).map_err(internal)?;
            tx.execute(sql, params![i.bucket, i.id, target, json])
                .map_err(write_error)?;
            tx.commit().map_err(write_error)
        })
        .await
}
pub(super) fn get(
    db: &Connection,
    i: GetBucketAnalyticsConfigurationInput,
) -> S3Result<GetBucketAnalyticsConfigurationOutput> {
    bucket(db, &i.bucket)?;
    if !db.table_exists(None, "analytics_jobs").map_err(internal)? {
        return Err(controls::missing_config());
    }
    let (target, json): (Option<String>, String) = db
        .query_row(
            "SELECT target,config FROM analytics_jobs WHERE source=? AND id=?",
            params![i.bucket, i.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(controls::missing_config)?;
    let plan: Plan = serde_json::from_str(&json).map_err(internal)?;
    Ok(GetBucketAnalyticsConfigurationOutput {
        analytics_configuration: Some(plan.dto(i.id, target)),
    })
}

pub(super) fn list(
    db: &Connection,
    i: ListBucketAnalyticsConfigurationsInput,
) -> S3Result<ListBucketAnalyticsConfigurationsOutput> {
    bucket(db, &i.bucket)?;
    let cursor = if let Some(token) = &i.continuation_token {
        let data = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| s3_error!(InvalidArgument))?;
        let (kind, source, id): (String, String, String) =
            serde_json::from_slice(&data).map_err(|_| s3_error!(InvalidArgument))?;
        if kind != "analytics" || source != i.bucket || !controls::valid_config_id(&id) {
            return Err(s3_error!(InvalidArgument));
        }
        id
    } else {
        String::new()
    };
    let mut results = Vec::new();
    let mut next = None;
    if db.table_exists(None, "analytics_jobs").map_err(internal)? {
        let mut stmt = db
            .prepare(
                "SELECT id,target,config FROM analytics_jobs
             WHERE source=? AND id>? ORDER BY id LIMIT 101",
            )
            .map_err(internal)?;
        let mut rows = stmt.query(params![i.bucket, cursor]).map_err(internal)?;
        while let Some(r) = rows.next().map_err(internal)? {
            let plan: Plan =
                serde_json::from_str(r.get::<_, String>(2).map_err(internal)?.as_str())
                    .map_err(internal)?;
            results.push(plan.dto(r.get(0).map_err(internal)?, r.get(1).map_err(internal)?));
        }
        if results.len() > 100 {
            results.pop();
            next = Some(URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&("analytics", &i.bucket, &results[99].id)).map_err(internal)?,
            ));
        }
    }
    Ok(ListBucketAnalyticsConfigurationsOutput {
        continuation_token: i.continuation_token,
        analytics_configuration_list: Some(results),
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
    })
}
pub(super) fn delete(
    db: &mut Connection,
    i: DeleteBucketAnalyticsConfigurationInput,
) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    if tx
        .execute(
            "DELETE FROM analytics_jobs WHERE source=? AND id=?",
            params![i.bucket, i.id],
        )
        .map_err(write_error)?
        == 0
    {
        return Err(controls::missing_config());
    }
    tx.commit().map_err(write_error)
}

// Offline checks also accept snapshots from before this optional scheduler.
pub(super) fn valid(db: &Connection, source: &str) -> rusqlite::Result<bool> {
    if !db.table_exists(None, "analytics_jobs")? {
        return Ok(true);
    }
    let mut stmt =
        db.prepare("SELECT id,target,config,ticket,due,observed,objects,bytes FROM analytics_jobs WHERE source=?")?;
    let mut rows = stmt.query([source])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let target: Option<String> = row.get(1)?;
        let Ok(plan) = serde_json::from_str::<Plan>(&row.get::<_, String>(2)?) else {
            return Ok(false);
        };
        let ticket: String = row.get(3)?;
        let due: Option<i64> = row.get(4)?;
        let observed: Option<i64> = row.get(5)?;
        let objects: Option<i64> = row.get(6)?;
        let bytes: Option<i64> = row.get(7)?;
        // A committed observation always contains both totals. Subsequent
        // object writes can legitimately differ from the last snapshot.
        match (observed, objects, bytes) {
            (None, None, None) => (),
            (Some(0..=253402300799), Some(n), Some(b)) if n >= 0 && b >= 0 && (n > 0 || b == 0) => {
            }
            _ => return Ok(false),
        }
        count += 1;
        if count > 1000
            || !controls::valid_config_id(&id)
            || Some(source) == target.as_deref()
            || ticket.len() != 32
            || !ticket.bytes().all(|v| v.is_ascii_hexdigit())
            || plan.validate(target.as_deref()).is_err()
            || due.is_none()
            || due.is_some_and(|d| !(0..=253402300799).contains(&d))
        {
            return Ok(false);
        }
    }
    Ok(true)
}
