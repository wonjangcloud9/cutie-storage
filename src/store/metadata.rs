//! Local S3 Metadata tables. No client-provided SQL identifiers, remote ARNs,
//! credentials or annotation bodies are used in reporting.
use super::*;

const LOCAL: &str = "arn:aws:s3tables:us-east-1:000000000000:bucket/local";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS metadata_config(
 bucket TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
 legacy_name TEXT, days INTEGER CHECK(days IS NULL OR (typeof(days)='integer' AND days BETWEEN 7 AND 2147483647)),
 inventory INTEGER NOT NULL CHECK(inventory IN (0,1)),
 annotations INTEGER NOT NULL CHECK(annotations IN (0,1)),
 CHECK(legacy_name IS NULL OR (days IS NULL AND inventory=0 AND annotations=0)));
CREATE TABLE IF NOT EXISTS metadata_journal(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 bucket TEXT NOT NULL REFERENCES metadata_config(bucket) ON DELETE CASCADE,
 key TEXT NOT NULL, version TEXT NOT NULL, recorded INTEGER NOT NULL,
 event TEXT NOT NULL CHECK(event IN ('CREATE','DELETE','DELETE_MARKER')),
 size INTEGER, etag TEXT, storage_class TEXT CHECK(storage_class IN ('STANDARD','INTELLIGENT_TIERING')),
 CHECK((event='CREATE' AND size IS NOT NULL AND size>=0 AND etag IS NOT NULL AND storage_class IS NOT NULL)
 OR (event!='CREATE' AND size IS NULL AND etag IS NULL AND storage_class IS NULL)));
CREATE INDEX IF NOT EXISTS metadata_expiry ON metadata_journal(bucket,recorded);
CREATE VIEW IF NOT EXISTS metadata_inventory AS
 SELECT o.bucket,o.key,'null' AS version,1 AS latest,0 AS delete_marker,
 o.updated,length(o.data) AS size,o.etag,o.mime,
 CASE WHEN t.bucket IS NULL THEN 'STANDARD' ELSE 'INTELLIGENT_TIERING' END AS storage_class,
 CASE WHEN t.due<=unixepoch() THEN 'ARCHIVE_ACCESS' END AS archive_status
 FROM metadata_config c JOIN objects o USING(bucket)
 LEFT JOIN object_tiers t ON t.bucket=o.bucket AND t.key=o.key
 WHERE c.inventory=1 AND NOT EXISTS (SELECT 1 FROM versioning WHERE bucket=o.bucket)
 UNION ALL
 SELECT h.bucket,h.key,h.id,h.seq=(SELECT max(seq) FROM history WHERE bucket=h.bucket AND key=h.key),
 h.etag IS NULL,h.updated,length(h.data),h.etag,h.mime,CASE WHEN h.etag IS NOT NULL THEN 'STANDARD' END,NULL
 FROM metadata_config c JOIN history h USING(bucket) WHERE c.inventory=1;
CREATE VIEW IF NOT EXISTS metadata_annotations AS
 SELECT a.bucket,a.key,coalesce(nullif(a.version,''),'null') AS version,
 a.name,a.etag,a.modified,a.algorithm,a.digest
 FROM metadata_config c JOIN annotations a USING(bucket) WHERE c.annotations=1;";

// Called in the same transaction as the completed object change. In
// particular, a staged zeroblob must never generate an extra CREATE row.
pub(super) fn record(
    db: &Connection,
    b: &str,
    key: &str,
    version: Option<&str>,
    event: &str,
) -> S3Result<()> {
    let sql =
        "INSERT INTO metadata_journal(bucket,key,version,recorded,event,size,etag,storage_class)
      SELECT c.bucket,?2,?3,unixepoch(),?4,length(o.data),o.etag,
      CASE WHEN ?4='CREATE' THEN CASE WHEN EXISTS(
        SELECT 1 FROM object_tiers WHERE bucket=?1 AND key=?2)
        THEN 'INTELLIGENT_TIERING' ELSE 'STANDARD' END END
      FROM metadata_config c LEFT JOIN objects o ON ?4='CREATE' AND o.bucket=c.bucket AND o.key=?2
      WHERE c.bucket=?1";
    db.execute(sql, params![b, key, version.unwrap_or("null"), event])
        .map_err(write_error)?;
    Ok(())
}

pub(super) fn expire(db: &mut Connection) -> S3Result<()> {
    db.execute(
        "DELETE FROM metadata_journal WHERE seq IN (
        SELECT j.seq FROM metadata_config c CROSS JOIN metadata_journal j
        WHERE c.days IS NOT NULL AND j.bucket=c.bucket AND j.recorded<=unixepoch()-c.days*86400
        LIMIT 10000)",
        [],
    )
    .map_err(write_error)?;
    Ok(())
}

fn valid_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn schema_count(db: &Connection) -> rusqlite::Result<i64> {
    db.query_row(
        "SELECT count(*) FROM sqlite_schema
        WHERE (type='table' AND name IN ('metadata_config','metadata_journal'))
           OR (type='view' AND name IN ('metadata_inventory','metadata_annotations'))",
        [],
        |r| r.get(0),
    )
}

pub(super) fn initialize(db: &Connection) -> rusqlite::Result<()> {
    // Older stores have no metadata schema. A partial schema could mean
    // journal loss: do not silently reconstruct empty tables over it.
    match schema_count(db)? {
        0 => {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.commit()
        }
        4 => {
            let mut stmt = db.prepare("SELECT legacy_name,days FROM metadata_config")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let name: Option<String> = r.get(0)?;
                let days: Option<i32> = r.get(1)?;
                if name.as_deref().is_some_and(|n| !valid_name(n))
                    || days.is_some_and(|d| d < 7 || name.is_some())
                {
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            Ok(())
        }
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

pub(super) fn valid(db: &Connection, b: &str) -> rusqlite::Result<bool> {
    match schema_count(db)? {
        0 => return Ok(true),
        4 => (),
        _ => return Ok(false),
    }
    let name: Option<String> = db
        .query_row(
            "SELECT legacy_name FROM metadata_config WHERE bucket=?",
            [b],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if name.as_deref().is_some_and(|n| !valid_name(n)) {
        return Ok(false);
    }
    db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM metadata_journal WHERE bucket=? AND
       (recorded<0 OR recorded>253402300799 OR key='' OR version=''))",
        [b],
        |r| r.get(0),
    )
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Config {
    pub legacy: Option<String>,
    pub days: Option<i32>,
    pub inventory: bool,
    pub annotations: bool,
}

fn state(s: &str) -> S3Result<bool> {
    match s {
        "ENABLED" => Ok(true),
        "DISABLED" => Ok(false),
        _ => Err(s3_error!(InvalidArgument)),
    }
}
fn expiration(r: RecordExpiration) -> S3Result<Option<i32>> {
    match (r.expiration.as_str(), r.days) {
        ("ENABLED", Some(days)) if days >= 7 => Ok(Some(days)),
        ("DISABLED", None) => Ok(None),
        _ => Err(s3_error!(InvalidArgument)),
    }
}

fn load(db: &Connection, b: &str, legacy: bool) -> S3Result<Config> {
    bucket(db, b)?;
    if !db.table_exists(None, "metadata_config").map_err(internal)? {
        return Err(controls::missing_config());
    }
    db.query_row("SELECT legacy_name,days,inventory,annotations FROM metadata_config WHERE bucket=? AND (legacy_name IS NOT NULL)=?",
        params![b,legacy],|r|Ok(Config{legacy:r.get(0)?,days:r.get(1)?,inventory:r.get(2)?,annotations:r.get(3)?}))
        .optional().map_err(internal)?.ok_or_else(controls::missing_config)
}

fn label(enabled: bool) -> &'static str {
    if enabled { "ENABLED" } else { "DISABLED" }
}
fn arn(b: &str, table: &str) -> String {
    format!("{LOCAL}/table/{b}/{table}")
}

pub(super) fn get(db: &Connection, b: &str) -> S3Result<GetBucketMetadataConfigurationOutput> {
    render(b, load(db, b, false)?)
}
pub(super) fn render(b: &str, c: Config) -> S3Result<GetBucketMetadataConfigurationOutput> {
    let destination_result = DestinationResult {
        table_bucket_arn: Some(LOCAL.into()),
        table_namespace: Some(b.to_owned()),
        table_bucket_type: Some(S3TablesBucketType::from_static("customer")),
    };
    let journal = JournalTableConfigurationResult {
        table_name: "metadata_journal".into(),
        table_arn: Some(arn(b, "metadata_journal")),
        table_status: "ACTIVE".into(),
        error: None,
        record_expiration: RecordExpiration {
            days: c.days,
            expiration: ExpirationState::from_static(label(c.days.is_some())),
        },
    };
    let inventory = InventoryTableConfigurationResult {
        configuration_state: InventoryConfigurationState::from_static(label(c.inventory)),
        table_name: c.inventory.then(|| "metadata_inventory".into()),
        table_arn: c.inventory.then(|| arn(b, "metadata_inventory")),
        table_status: c.inventory.then(|| "ACTIVE".into()),
        error: None,
    };
    let annotations = AnnotationTableConfigurationResult {
        configuration_state: AnnotationConfigurationState::from_static(label(c.annotations)),
        table_name: c.annotations.then(|| "metadata_annotations".into()),
        table_arn: c.annotations.then(|| arn(b, "metadata_annotations")),
        table_status: c.annotations.then(|| "ACTIVE".into()),
        error: None,
        role: None,
    };
    Ok(GetBucketMetadataConfigurationOutput {
        get_bucket_metadata_configuration_result: Some(GetBucketMetadataConfigurationResult {
            metadata_configuration_result: MetadataConfigurationResult {
                destination_result,
                journal_table_configuration_result: Some(journal),
                inventory_table_configuration_result: Some(inventory),
                annotation_table_configuration_result: Some(annotations),
            },
        }),
    })
}

pub(super) fn legacy(
    db: &Connection,
    b: &str,
) -> S3Result<GetBucketMetadataTableConfigurationOutput> {
    render_legacy(b, load(db, b, true)?)
}
pub(super) fn render_legacy(
    b: &str,
    c: Config,
) -> S3Result<GetBucketMetadataTableConfigurationOutput> {
    let name = c.legacy.ok_or_else(controls::missing_config)?;
    let dest = S3TablesDestinationResult {
        table_bucket_arn: LOCAL.into(),
        table_namespace: b.to_owned(),
        table_arn: arn(b, &name),
        table_name: name,
    };
    Ok(GetBucketMetadataTableConfigurationOutput {
        get_bucket_metadata_table_configuration_result: Some(
            GetBucketMetadataTableConfigurationResult {
                metadata_table_configuration_result: MetadataTableConfigurationResult {
                    s3_tables_destination_result: dest,
                },
                status: "ACTIVE".into(),
                error: None,
            },
        ),
    })
}

pub(super) enum Change {
    Create(MetadataConfiguration),
    Legacy(MetadataTableConfiguration),
    Inventory(InventoryTableConfigurationUpdates),
    Annotation(AnnotationTableConfigurationUpdates),
    Journal(JournalTableConfigurationUpdates),
    Delete { legacy: bool },
}
pub(super) fn change(db: &mut Connection, b: &str, action: Change) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, b)?;
    let create = matches!(action, Change::Create(_) | Change::Legacy(_));
    let mut c = if create {
        Config {
            legacy: None,
            days: None,
            inventory: false,
            annotations: false,
        }
    } else {
        load(&tx, b, matches!(action, Change::Delete { legacy: true }))?
    };
    if matches!(action, Change::Delete { .. }) {
        tx.execute("DELETE FROM metadata_config WHERE bucket=?", [b])
            .map_err(write_error)?;
        return tx.commit().map_err(write_error);
    }
    apply(&mut c, action)?;
    let sql = if create {
        "INSERT INTO metadata_config(bucket,legacy_name,days,inventory,annotations) VALUES(?,?,?,?,?) ON CONFLICT(bucket) DO NOTHING"
    } else {
        "UPDATE metadata_config SET legacy_name=?2,days=?3,inventory=?4,annotations=?5 WHERE bucket=?1"
    };
    if tx
        .execute(
            sql,
            params![b, c.legacy, c.days, c.inventory, c.annotations],
        )
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(OperationAborted));
    }
    tx.commit().map_err(write_error)
}

pub(super) fn apply(c: &mut Config, action: Change) -> S3Result<()> {
    match action {
        Change::Legacy(config) => {
            let dest = config.s3_tables_destination;
            if dest.table_bucket_arn != LOCAL {
                return Err(s3_error!(AccessDenied));
            }
            if !valid_name(&dest.table_name) {
                return Err(s3_error!(InvalidArgument));
            }
            c.legacy = Some(dest.table_name);
        }
        Change::Create(config) => {
            let journal = config.journal_table_configuration;
            if journal.encryption_configuration.is_some() {
                return Err(s3_error!(NotImplemented));
            }
            c.days = expiration(journal.record_expiration)?;
            if let Some(i) = config.inventory_table_configuration {
                if i.encryption_configuration.is_some() {
                    return Err(s3_error!(NotImplemented));
                }
                c.inventory = state(i.configuration_state.as_str())?;
            }
            if let Some(a) = config.annotation_table_configuration {
                if a.encryption_configuration.is_some() || a.role.is_some() {
                    return Err(s3_error!(NotImplemented));
                }
                c.annotations = state(a.configuration_state.as_str())?;
            }
        }
        Change::Inventory(i) => {
            if i.encryption_configuration.is_some() {
                return Err(s3_error!(NotImplemented));
            }
            c.inventory = state(i.configuration_state.as_str())?;
        }
        Change::Annotation(a) => {
            if a.encryption_configuration.is_some() || a.role.is_some() {
                return Err(s3_error!(NotImplemented));
            }
            c.annotations = state(a.configuration_state.as_str())?;
        }
        Change::Journal(j) => c.days = expiration(j.record_expiration)?,
        Change::Delete { .. } => return Err(s3_error!(InvalidRequest)),
    }
    Ok(())
}
