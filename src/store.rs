use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use futures_util::TryStreamExt;
use md5::{Digest, Md5};
use rusqlite::{Connection, OptionalExtension, params};
use s3s::{S3, S3Error, S3Request, S3Response, S3Result, dto::*, s3_error};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

pub(crate) mod access_log;
mod analytics;
mod annotations;
mod attributes;
mod batch;
pub(crate) mod bodies;
pub(crate) mod capacity;
mod capacity_rate;
mod checkpoint;
pub use checkpoint::validate_wal_limit;
mod controls;
mod copy;
mod crc;
mod derived;
mod directory;
use crc::Crc;
mod config_xml;
pub(crate) mod cors;
pub(crate) mod download;
mod ingest;
mod inventory;
mod lifecycle;
pub use lifecycle::sweep_period;
pub(crate) use versions::suspended as versioning_suspended;
mod metadata;
mod metrics;
mod multipart;
mod notifications;
pub(crate) mod part;
mod policy;

pub(crate) fn validate_bucket_policy(bucket: &str, text: &str) -> bool {
    policy::uses_bucket_tags(bucket, text).is_ok()
}
pub(crate) mod compat;
mod private_acl;
mod quota;
mod rename;
mod scrub;
mod select;
mod sessions;
pub use scrub::{TICK as SCRUB_TICK, rate as scrub_rate};
pub(crate) mod external_tier;
mod replication;
pub(crate) mod representation;
pub(crate) mod sealed_parts;
pub(crate) mod stripe;
mod tags;
mod tiering;
mod users;
mod versions;

// Reduce retained WAL space at a safe reset, without blocking active readers.
const RETAINED_WAL_BYTES: i64 = 16 * 1024 * 1024;
pub const MAX_BODY: usize = 768 * 1024 * 1024;
/// The S3 limit for one PUT or part. stripe-v1 stores pages, not one SQLite value.
pub const MAX_STRIPE_BODY: usize = 5 * 1024 * 1024 * 1024;
pub const LIMIT: usize = 32 * 1024 * 1024;
pub const DEFAULT_MULTIPART_MIB: i64 = 512;
// Read-only connections kept between requests. Opening one costs a file open,
// the key check and a schema parse on its first statement, which dominated
// small GETs. An idle pooled connection holds no transaction and no WAL mark.
#[derive(Default)]
pub(crate) struct Readers(Mutex<Vec<Connection>>);
const POOLED_READERS: usize = 32;

/// One read snapshot. Dropping it ends the transaction and returns the connection.
pub(crate) struct Reader {
    db: Option<Connection>,
    pool: Arc<Readers>,
}
impl std::ops::Deref for Reader {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.db.as_ref().expect("reader connection")
    }
}
impl Reader {
    #[cfg(test)]
    pub(crate) fn detached(db: Connection) -> Self {
        Self {
            db: Some(db),
            pool: Arc::default(),
        }
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        let Some(db) = self.db.take() else {
            return;
        };
        // A connection whose rollback fails is discarded, never reused.
        if !db.is_autocommit() && db.execute_batch("ROLLBACK").is_err() {
            return;
        }
        if let Ok(mut idle) = self.pool.0.lock()
            && idle.len() < POOLED_READERS
        {
            idle.push(db);
        }
    }
}

#[derive(Clone)]
pub struct Store {
    sealed_bodies: bool,
    readers: Arc<Readers>,
    scrub: Arc<scrub::State>,
    pub(crate) reserve: capacity::Reserve,
    pub(crate) copy_part_limit: usize,
    pub(crate) part_limit: usize,
    pub(crate) put_limit: usize,
    pub(crate) multipart_limit: i64,
    pub(crate) inventory_target: Option<Arc<str>>,
    metrics: metrics::Index,
    logs: access_log::Index,
    writer: Arc<Mutex<Connection>>,
    path: Arc<std::path::PathBuf>,
    key: Option<crate::security::DbKey>,
}
fn internal(e: impl std::fmt::Display) -> S3Error {
    if let Some(refused) = quota::refused(&e) {
        return refused;
    }
    eprintln!("storage error: {e}");
    if e.to_string() == stripe::LOST_PIN {
        return s3_error!(ServiceUnavailable);
    }
    s3_error!(InternalError)
}
fn write_error(e: rusqlite::Error) -> S3Error {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        eprintln!("storage error: SQLITE_FULL (check free space, quota and database size limit)");
        return s3_error!(InternalError);
    }
    internal(e)
}
pub(crate) fn minio_compat() -> bool {
    std::env::var_os("CUTIE_MINIO_COMPAT").as_deref() == Some(std::ffi::OsStr::new("1"))
}
fn write_version(id: Option<String>) -> Option<String> {
    id.filter(|v| v != "null" || !minio_compat())
}
fn time(t: i64) -> Timestamp {
    (UNIX_EPOCH + Duration::from_secs(t as u64)).into()
}
fn bucket(db: &Connection, name: &str) -> S3Result<()> {
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM buckets WHERE name=?1)",
            [name],
            |r| r.get::<_, bool>(0),
        )
        .map_err(internal)?
    {
        return Err(s3_error!(NoSuchBucket));
    }
    Ok(())
}
impl Store {
    fn sse(&self) -> Option<ServerSideEncryption> {
        self.sealed_bodies
            .then(|| ServerSideEncryption::from_static("AES256"))
    }

    fn unsupported_sse(&self, requested: Option<&ServerSideEncryption>) -> bool {
        requested.is_some_and(|s| !self.sealed_bodies || s.as_str() != "AES256")
    }

    pub fn open(
        path: std::path::PathBuf,
        key: Option<crate::security::DbKey>,
    ) -> rusqlite::Result<Self> {
        let db = Connection::open(&path)?;
        crate::security::unlock(&db, key.as_ref())?;
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(rusqlite::Error::InvalidQuery);
        }
        db.pragma_update(None, "journal_size_limit", RETAINED_WAL_BYTES)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS buckets(name TEXT PRIMARY KEY, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS objects(bucket TEXT REFERENCES buckets(name), key TEXT NOT NULL,
        updated INTEGER NOT NULL, etag TEXT NOT NULL, mime TEXT, metadata TEXT NOT NULL, data BLOB NOT NULL,
        PRIMARY KEY(bucket,key));
        CREATE TABLE IF NOT EXISTS object_checksums(
            bucket TEXT NOT NULL, key TEXT NOT NULL, crc32 TEXT, sha256 TEXT,
            PRIMARY KEY(bucket,key),
            FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE
        );")?;
        db.execute_batch(inventory::SCHEMA)?;
        db.execute_batch(rename::SCHEMA)?;
        db.execute_batch(tiering::SCHEMA)?;
        db.execute_batch(external_tier::SCHEMA)?;
        db.execute_batch(analytics::SCHEMA)?;
        db.execute_batch(cors::SCHEMA)?;
        sealed_parts::register(&db)?;
        db.execute_batch(controls::SCHEMA)?;
        db.execute_batch(access_log::SCHEMA)?;
        db.execute_batch(notifications::SCHEMA)?;
        db.execute_batch(multipart::SCHEMA)?;
        db.execute_batch(versions::SCHEMA)?;
        versions::migrate(&db)?;
        quota::install(&db)?;
        db.execute_batch(users::SCHEMA)?;
        db.execute_batch(sessions::SCHEMA)?;
        db.execute_batch(part::SCHEMA)?;
        if !bodies::locks_valid(&db, None)? {
            eprintln!(
                "inconsistent object lock metadata; verify a stopped backup with --check-all"
            );
            return Err(rusqlite::Error::InvalidQuery);
        }
        if !bodies::policies_valid(&db, None)? {
            eprintln!(
                "inconsistent bucket policy metadata; verify a stopped backup with --check-all"
            );
            return Err(rusqlite::Error::InvalidQuery);
        }
        if !bodies::bindings_valid(&db, None)? {
            eprintln!(
                "inconsistent multipart binding metadata; verify a stopped backup with --check-all"
            );
            return Err(rusqlite::Error::InvalidQuery);
        }
        if compat::public_enabled() {
            db.execute_batch(compat::SCHEMA)?;
        }
        if compat::users::enabled() {
            db.execute_batch(compat::users::SCHEMA)?;
        }
        db.execute_batch(tags::SCHEMA)?;
        db.execute_batch(annotations::SCHEMA)?;
        metadata::initialize(&db)?;
        sealed_parts::configure(&db, key.is_some())?;
        db.create_scalar_function(
            "cutie_history_writer",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
            |_| Ok(1),
        )?;
        #[cfg(test)]
        crate::recovery::limit_pages(&db)?;
        Ok(Self {
            readers: Arc::default(),
            scrub: Arc::default(),
            sealed_bodies: sealed_parts::bodies::enabled(&db)?,
            reserve: capacity::Reserve::default(),
            inventory_target: None,
            copy_part_limit: LIMIT,
            part_limit: LIMIT,
            put_limit: LIMIT,
            multipart_limit: DEFAULT_MULTIPART_MIB * 1024 * 1024,
            metrics: metrics::Index::load(&db)?,
            logs: access_log::Index::load(&db)?,
            writer: Arc::new(Mutex::new(db)),
            path: Arc::new(path),
            key,
        })
    }
    pub fn archive(
        path: std::path::PathBuf,
        key: crate::security::DbKey,
    ) -> rusqlite::Result<Self> {
        let db = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        crate::security::unlock(&db, Some(&key))?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON")?;
        let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        sealed_parts::check(&db, true)?;
        if sealed_parts::bodies::requested()? && !sealed_parts::bodies::enabled(&db)? {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if mode != "delete"
            || !bodies::locks_valid(&db, None)?
            || !bodies::policies_valid(&db, None)?
            || !bodies::bindings_valid(&db, None)?
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
            readers: Arc::default(),
            scrub: Arc::default(),
            sealed_bodies: sealed_parts::bodies::enabled(&db)?,
            reserve: capacity::Reserve::default(),
            inventory_target: None,
            copy_part_limit: LIMIT,
            part_limit: LIMIT,
            put_limit: LIMIT,
            multipart_limit: DEFAULT_MULTIPART_MIB * 1024 * 1024,
            metrics: metrics::Index::load(&db)?,
            logs: access_log::Index::default(),
            writer: Arc::new(Mutex::new(db)),
            path: Arc::new(path),
            key: Some(key),
        })
    }
    pub fn database_bytes(&self) -> std::io::Result<u64> {
        std::fs::metadata(self.path.as_ref()).map(|meta| meta.len())
    }
    pub fn wal_path(&self) -> std::path::PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push("-wal");
        name.into()
    }

    // Readers pin one WAL snapshot without holding the serialized writer.
    pub async fn snapshot<T: Send + 'static>(
        &self,
        f: impl FnOnce(Reader) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let path = self.path.clone();
        let key = self.key.clone();
        let pool = self.readers.clone();
        tokio::task::spawn_blocking(move || {
            let idle = pool.0.lock().ok().and_then(|mut idle| idle.pop());
            let db = match idle {
                Some(db) => db,
                None => {
                    let db = Connection::open_with_flags(
                        path.as_ref(),
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                    )
                    .map_err(internal)?;
                    crate::security::unlock(&db, key.as_ref()).map_err(internal)?;
                    db.execute_batch("PRAGMA cache_size=-1024")
                        .map_err(internal)?;
                    db
                }
            };
            db.execute_batch("BEGIN DEFERRED").map_err(internal)?;
            f(Reader { db: Some(db), pool })
        })
        .await
        .map_err(internal)?
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let db = self.writer.clone();
        let wal = self.wal_path();
        tokio::task::spawn_blocking(move || {
            let mut db = db.lock().map_err(internal)?;
            let result = f(&mut db);
            checkpoint::relieve(&db, &wal);
            result
        })
        .await
        .map_err(internal)?
    }
}
#[async_trait::async_trait]
impl S3 for Store {
    async fn put_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<PutBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketIntelligentTieringConfigurationOutput>> {
        config_xml::verify(&r, "IntelligentTieringConfiguration")?;
        let i = r.input;
        self.run(move |db| {
            tiering::configure(
                db,
                i.bucket,
                i.id,
                Some(i.intelligent_tiering_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<GetBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketIntelligentTieringConfigurationOutput>> {
        let i = r.input;
        let config = self
            .snapshot(move |db| tiering::lookup(&db, &i.bucket, Some(&i.id)))
            .await?;
        Ok(S3Response::new(
            GetBucketIntelligentTieringConfigurationOutput {
                intelligent_tiering_configuration: config,
            },
        ))
    }
    async fn list_bucket_intelligent_tiering_configurations(
        &self,
        r: S3Request<ListBucketIntelligentTieringConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketIntelligentTieringConfigurationsOutput>> {
        let i = r.input;
        if i.continuation_token.is_some() {
            return Err(s3_error!(InvalidArgument));
        }
        let config = self
            .snapshot(move |db| tiering::lookup(&db, &i.bucket, None))
            .await?;
        Ok(S3Response::new(
            ListBucketIntelligentTieringConfigurationsOutput {
                intelligent_tiering_configuration_list: config.map(|v| vec![v]),
                is_truncated: Some(false),
                ..Default::default()
            },
        ))
    }
    async fn delete_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<DeleteBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketIntelligentTieringConfigurationOutput>> {
        let i = r.input;
        self.run(move |db| tiering::configure(db, i.bucket, i.id, None))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn restore_object(
        &self,
        r: S3Request<RestoreObjectInput>,
    ) -> S3Result<S3Response<RestoreObjectOutput>> {
        config_xml::verify(&r, "RestoreRequest")?;
        let admin = matches!(
            r.extensions.get::<crate::security::Principal>(),
            Some(crate::security::Principal::Admin)
        );
        self.run(move |db| tiering::restore(db, r.input, admin))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_replication(
        &self,
        r: S3Request<PutBucketReplicationInput>,
    ) -> S3Result<S3Response<PutBucketReplicationOutput>> {
        config_xml::verify(&r, "ReplicationConfiguration")?;
        self.run(move |db| replication::put(db, r.input)).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_replication(
        &self,
        r: S3Request<GetBucketReplicationInput>,
    ) -> S3Result<S3Response<GetBucketReplicationOutput>> {
        self.snapshot(move |db| replication::get(&db, &r.input.bucket))
            .await
            .map(S3Response::new)
    }
    async fn delete_bucket_replication(
        &self,
        r: S3Request<DeleteBucketReplicationInput>,
    ) -> S3Result<S3Response<DeleteBucketReplicationOutput>> {
        self.run(move |db| replication::delete(db, &r.input.bucket))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_metrics_configuration(
        &self,
        r: S3Request<PutBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketMetricsConfigurationOutput>> {
        metrics::put(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_metrics_configuration(
        &self,
        r: S3Request<GetBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetricsConfigurationOutput>> {
        self.snapshot(move |db| metrics::get(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn list_bucket_metrics_configurations(
        &self,
        r: S3Request<ListBucketMetricsConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketMetricsConfigurationsOutput>> {
        self.snapshot(move |db| metrics::list(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn delete_bucket_metrics_configuration(
        &self,
        r: S3Request<DeleteBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetricsConfigurationOutput>> {
        metrics::delete(self, r.input).await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn put_bucket_analytics_configuration(
        &self,
        r: S3Request<PutBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketAnalyticsConfigurationOutput>> {
        analytics::put(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_analytics_configuration(
        &self,
        r: S3Request<GetBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketAnalyticsConfigurationOutput>> {
        self.snapshot(move |db| analytics::get(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn list_bucket_analytics_configurations(
        &self,
        r: S3Request<ListBucketAnalyticsConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketAnalyticsConfigurationsOutput>> {
        self.snapshot(move |db| analytics::list(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn delete_bucket_analytics_configuration(
        &self,
        r: S3Request<DeleteBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketAnalyticsConfigurationOutput>> {
        self.run(move |db| analytics::delete(db, r.input)).await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn create_bucket_metadata_configuration(
        &self,
        r: S3Request<CreateBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<CreateBucketMetadataConfigurationOutput>> {
        config_xml::verify(&r, "MetadataConfiguration")?;
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Create(r.input.metadata_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn create_bucket_metadata_table_configuration(
        &self,
        r: S3Request<CreateBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<CreateBucketMetadataTableConfigurationOutput>> {
        config_xml::verify(&r, "MetadataTableConfiguration")?;
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Legacy(r.input.metadata_table_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_metadata_configuration(
        &self,
        r: S3Request<GetBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetadataConfigurationOutput>> {
        self.snapshot(move |db| metadata::get(&db, &r.input.bucket))
            .await
            .map(S3Response::new)
    }
    async fn get_bucket_metadata_table_configuration(
        &self,
        r: S3Request<GetBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetadataTableConfigurationOutput>> {
        self.snapshot(move |db| metadata::legacy(&db, &r.input.bucket))
            .await
            .map(S3Response::new)
    }
    async fn delete_bucket_metadata_configuration(
        &self,
        r: S3Request<DeleteBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetadataConfigurationOutput>> {
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Delete { legacy: false },
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_bucket_metadata_table_configuration(
        &self,
        r: S3Request<DeleteBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetadataTableConfigurationOutput>> {
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Delete { legacy: true },
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_inventory_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataInventoryTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataInventoryTableConfigurationOutput>> {
        config_xml::verify(&r, "InventoryTableConfiguration")?;
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Inventory(r.input.inventory_table_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_annotation_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataAnnotationTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataAnnotationTableConfigurationOutput>> {
        config_xml::verify(&r, "AnnotationTableConfiguration")?;
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Annotation(r.input.annotation_table_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_journal_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataJournalTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataJournalTableConfigurationOutput>> {
        config_xml::verify(&r, "JournalTableConfiguration")?;
        self.run(move |db| {
            metadata::change(
                db,
                &r.input.bucket,
                metadata::Change::Journal(r.input.journal_table_configuration),
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_inventory_configuration(
        &self,
        r: S3Request<PutBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketInventoryConfigurationOutput>> {
        inventory::put(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_inventory_configuration(
        &self,
        r: S3Request<GetBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketInventoryConfigurationOutput>> {
        self.snapshot(move |db| inventory::get(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn list_bucket_inventory_configurations(
        &self,
        r: S3Request<ListBucketInventoryConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketInventoryConfigurationsOutput>> {
        self.snapshot(move |db| inventory::list(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn delete_bucket_inventory_configuration(
        &self,
        r: S3Request<DeleteBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketInventoryConfigurationOutput>> {
        self.run(move |db| inventory::delete(db, r.input)).await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn get_bucket_versioning(
        &self,
        r: S3Request<GetBucketVersioningInput>,
    ) -> S3Result<S3Response<GetBucketVersioningOutput>> {
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            versions::get_versioning(db, &i.bucket)
        })
        .await
        .map(S3Response::new)
    }
    async fn put_bucket_versioning(
        &self,
        r: S3Request<PutBucketVersioningInput>,
    ) -> S3Result<S3Response<PutBucketVersioningOutput>> {
        config_xml::verify(&r, "VersioningConfiguration")?;
        let i = r.input;
        let reserve = self.reserve.clone();
        self.run(move |db| versions::put_versioning(db, i, &reserve))
            .await
            .map(S3Response::new)
    }
    async fn list_object_versions(
        &self,
        r: S3Request<ListObjectVersionsInput>,
    ) -> S3Result<S3Response<ListObjectVersionsOutput>> {
        let exact = r
            .extensions
            .get::<crate::security::EvidencePublisher>()
            .is_some();
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            versions::list(db, i, exact)
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_lock_configuration(
        &self,
        r: S3Request<PutObjectLockConfigurationInput>,
    ) -> S3Result<S3Response<PutObjectLockConfigurationOutput>> {
        config_xml::verify(&r, "ObjectLockConfiguration")?;
        let i = r.input;
        let reserve = self.reserve.clone();
        self.run(move |db| versions::configure(db, i, &reserve))
            .await
            .map(S3Response::new)
    }
    async fn get_object_lock_configuration(
        &self,
        r: S3Request<GetObjectLockConfigurationInput>,
    ) -> S3Result<S3Response<GetObjectLockConfigurationOutput>> {
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            versions::config(db, &i.bucket)
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_retention(
        &self,
        r: S3Request<PutObjectRetentionInput>,
    ) -> S3Result<S3Response<PutObjectRetentionOutput>> {
        config_xml::verify(&r, "Retention")?;
        let i = r.input;
        let store = self.clone();
        self.run(move |db| versions::retain(db, i, &store))
            .await
            .map(S3Response::new)
    }
    async fn put_object_legal_hold(
        &self,
        r: S3Request<PutObjectLegalHoldInput>,
    ) -> S3Result<S3Response<PutObjectLegalHoldOutput>> {
        config_xml::verify(&r, "LegalHold")?;
        let i = r.input;
        let store = self.clone();
        self.run(move |db| versions::hold(db, i, &store))
            .await
            .map(S3Response::new)
    }
    async fn get_object_retention(
        &self,
        r: S3Request<GetObjectRetentionInput>,
    ) -> S3Result<S3Response<GetObjectRetentionOutput>> {
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            policy::check(db, &i.bucket, &i.key, "s3:GetObjectRetention")?;
            let (_, lock) = versions::locked(db, &i.bucket, &i.key, i.version_id.as_deref())?;
            Ok(GetObjectRetentionOutput {
                retention: Some(ObjectLockRetention {
                    retain_until_date: lock.date(),
                    mode: lock.mode.map(Into::into),
                }),
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_object_legal_hold(
        &self,
        r: S3Request<GetObjectLegalHoldInput>,
    ) -> S3Result<S3Response<GetObjectLegalHoldOutput>> {
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            policy::check(db, &i.bucket, &i.key, "s3:GetObjectLegalHold")?;
            let (_, lock) = versions::locked(db, &i.bucket, &i.key, i.version_id.as_deref())?;
            Ok(GetObjectLegalHoldOutput {
                legal_hold: Some(ObjectLockLegalHold {
                    status: Some(lock.legal()),
                }),
            })
        })
        .await
        .map(S3Response::new)
    }

    async fn create_multipart_upload(
        &self,
        r: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        multipart::create_multipart_upload(self, r)
            .await
            .map(S3Response::new)
    }
    async fn upload_part_copy(
        &self,
        r: S3Request<UploadPartCopyInput>,
    ) -> S3Result<S3Response<UploadPartCopyOutput>> {
        multipart::upload_part_copy(self, r)
            .await
            .map(S3Response::new)
    }
    async fn upload_part(
        &self,
        r: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        multipart::upload_part(self, r).await.map(S3Response::new)
    }
    async fn abort_multipart_upload(
        &self,
        r: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        multipart::abort_multipart_upload(self, r)
            .await
            .map(S3Response::new)
    }
    async fn complete_multipart_upload(
        &self,
        r: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        // The SDK output type has no SSE-C fields. Return only the validated
        // algorithm and digest after the protected upload commits successfully.
        let digest = r
            .headers
            .get("x-amz-server-side-encryption-customer-key-md5")
            .cloned();
        let mut response = S3Response::new(multipart::complete_multipart_upload(self, r).await?);
        if let Some(digest) = digest {
            response.headers.insert(
                "x-amz-server-side-encryption-customer-algorithm",
                hyper::header::HeaderValue::from_static("AES256"),
            );
            response
                .headers
                .insert("x-amz-server-side-encryption-customer-key-md5", digest);
        }
        Ok(response)
    }
    async fn list_parts(
        &self,
        r: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        multipart::list_parts(self, r).await.map(S3Response::new)
    }
    async fn list_multipart_uploads(
        &self,
        r: S3Request<ListMultipartUploadsInput>,
    ) -> S3Result<S3Response<ListMultipartUploadsOutput>> {
        multipart::list_multipart_uploads(self, r)
            .await
            .map(S3Response::new)
    }
    async fn create_session(
        &self,
        r: S3Request<CreateSessionInput>,
    ) -> S3Result<S3Response<CreateSessionOutput>> {
        let issuer = r
            .extensions
            .get::<crate::security::Policy>()
            .ok_or_else(|| s3_error!(AccessDenied))?;
        let i = r.input;
        let name = i.bucket;
        let bucket = name.clone();
        let generation = self
            .snapshot(move |db| directory::identity(&db, &name))
            .await?;
        if i.session_mode.as_ref().map(|v| v.as_str()) != Some("ReadOnly")
            || i.bucket_key_enabled.is_some()
            || i.ssekms_encryption_context.is_some()
            || i.ssekms_key_id.is_some()
            || i.server_side_encryption.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let credentials =
            issuer.issue_directory(crate::security::sts::Directory { bucket, generation })?;
        let mut out = S3Response::new(CreateSessionOutput {
            credentials,
            bucket_key_enabled: None,
            ssekms_encryption_context: None,
            ssekms_key_id: None,
            server_side_encryption: None,
        });
        out.headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        Ok(out)
    }
    async fn create_bucket(
        &self,
        r: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        let reserve = self.reserve.clone();
        let directory = directory::requested(&r.input)?;
        let allow_customer = minio_compat()
            && self.sealed_bodies
            && !directory
            && r.input.object_lock_enabled_for_bucket != Some(true)
            && std::env::var("CUTIE_NEW_BUCKET_SSE_C").as_deref() == Ok("1");
        let header_grants = r
            .headers
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-grant-"));
        // Never acknowledge protection or grants the store cannot enforce.
        if r.input.acl.as_ref().is_some_and(|v| {
            !(minio_compat() && v.as_str() == "private"
                || compat::public_enabled()
                    && matches!(
                        v.as_str(),
                        "public-read" | "public-read-write" | "authenticated-read"
                    ))
        }) || (header_grants
            && (!compat::public_enabled()
                || directory
                || r.input.acl.is_some()
                || r.input.object_ownership.is_some()))
        {
            return Err(s3_error!(NotImplemented));
        }
        let b = r.input.bucket;
        self.run(move |db| {
            let tx = versions::begin(db)?;
            if tx
                .execute("INSERT OR IGNORE INTO buckets VALUES(?,unixepoch())", [&b])
                .map_err(write_error)?
                == 0
            {
                if compat::public_enabled()
                    && !directory
                    && r.input.object_ownership.is_none()
                    && r.input.object_lock_enabled_for_bucket.is_none()
                    && r.input.create_bucket_configuration.is_none()
                {
                    if header_grants
                        || r.input.acl.is_some()
                        || controls::get::<String>(&tx, &b, "compat_acl")?.is_some()
                    {
                        return Err(s3_error!(BucketAlreadyExists));
                    }
                    return Ok(S3Response::new(CreateBucketOutput {
                        location: Some(format!("/{b}")),
                        ..Default::default()
                    }));
                }
                return Err(s3_error!(BucketAlreadyOwnedByYou));
            }
            if minio_compat()
                && let Some(location) = r
                    .input
                    .create_bucket_configuration
                    .as_ref()
                    .and_then(|c| c.location_constraint.as_ref())
            {
                controls::save(&tx, &b, "compat_location", &location.as_str())?;
            }
            if header_grants {
                compat::initial_grants(&tx, &b, &r.headers)?;
            }
            if allow_customer {
                controls::save(&tx, &b, "customer_keys", &"allowed")?;
            }
            if directory {
                directory::register(&tx, &b)?;
            }
            if let Some(mode) = r.input.object_ownership {
                controls::save(&tx, &b, "ownership", &controls::ownership(mode)?)?;
            }
            if let Some(acl) = r.input.acl.filter(|v| v.as_str() != "private") {
                compat::canned(&tx, &b, None, acl.as_str())?;
            }
            if r.input.object_lock_enabled_for_bucket == Some(true) {
                versions::enable(&tx, &b, true, &reserve)?
            }
            tx.commit().map_err(write_error)?;
            Ok(S3Response::new(CreateBucketOutput {
                location: Some(format!("/{b}")),
                ..Default::default()
            }))
        })
        .await
    }
    async fn put_bucket_policy(
        &self,
        r: S3Request<PutBucketPolicyInput>,
    ) -> S3Result<S3Response<PutBucketPolicyOutput>> {
        policy::put(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_policy(
        &self,
        r: S3Request<GetBucketPolicyInput>,
    ) -> S3Result<S3Response<GetBucketPolicyOutput>> {
        Ok(S3Response::new(GetBucketPolicyOutput {
            policy: Some(self.setting(r.input.bucket, "policy").await?),
        }))
    }
    async fn delete_bucket_policy(
        &self,
        r: S3Request<DeleteBucketPolicyInput>,
    ) -> S3Result<S3Response<DeleteBucketPolicyOutput>> {
        self.clear_setting(r.input.bucket, "policy").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_policy_status(
        &self,
        r: S3Request<GetBucketPolicyStatusInput>,
    ) -> S3Result<S3Response<GetBucketPolicyStatusOutput>> {
        let bucket = r.input.bucket;
        let public = match self.setting::<String>(bucket.clone(), "policy").await {
            Ok(document) => policy::grants_read(&bucket, &document)?,
            Err(e) if e.code().as_str() == "NoSuchBucketPolicy" => false,
            Err(e) => return Err(e),
        };
        let public = public
            || (compat::public_enabled()
                && self
                    .snapshot(move |db| {
                        Ok(compat::grants(&db, &bucket, None)?
                            .iter()
                            .any(|g| g.grantee.as_ref().is_some_and(|x| x.uri.is_some())))
                    })
                    .await?);
        Ok(S3Response::new(GetBucketPolicyStatusOutput {
            policy_status: Some(PolicyStatus {
                is_public: Some(public),
            }),
        }))
    }
    async fn put_bucket_lifecycle_configuration(
        &self,
        r: S3Request<PutBucketLifecycleConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketLifecycleConfigurationOutput>> {
        verify_xml(&r)?;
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
        external_tier::validate(&rules)?;
        lifecycle::validate_expiring(&rules)?;
        lifecycle::check_xml(&r, &rules)?;
        let i = r.input;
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
        self.set_setting(i.bucket, "lifecycle", rules).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_lifecycle_configuration(
        &self,
        r: S3Request<GetBucketLifecycleConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketLifecycleConfigurationOutput>> {
        Ok(S3Response::new(GetBucketLifecycleConfigurationOutput {
            rules: Some(self.setting(r.input.bucket, "lifecycle").await?),
            ..Default::default()
        }))
    }
    async fn delete_bucket_lifecycle(
        &self,
        r: S3Request<DeleteBucketLifecycleInput>,
    ) -> S3Result<S3Response<DeleteBucketLifecycleOutput>> {
        self.clear_setting(r.input.bucket, "lifecycle").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_tagging(
        &self,
        r: S3Request<GetBucketTaggingInput>,
    ) -> S3Result<S3Response<GetBucketTaggingOutput>> {
        Ok(S3Response::new(GetBucketTaggingOutput {
            tag_set: self.setting(r.input.bucket, "tags").await?,
        }))
    }
    async fn put_bucket_tagging(
        &self,
        r: S3Request<PutBucketTaggingInput>,
    ) -> S3Result<S3Response<PutBucketTaggingOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        if i.tagging.tag_set.is_empty() {
            return Err(s3_error!(InvalidTag));
        }
        tags::validate(&i.tagging.tag_set, 50)?;
        self.set_setting(i.bucket, "tags", i.tagging.tag_set)
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_bucket_tagging(
        &self,
        r: S3Request<DeleteBucketTaggingInput>,
    ) -> S3Result<S3Response<DeleteBucketTaggingOutput>> {
        self.clear_setting(r.input.bucket, "tags").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_ownership_controls(
        &self,
        r: S3Request<GetBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<GetBucketOwnershipControlsOutput>> {
        Ok(S3Response::new(GetBucketOwnershipControlsOutput {
            ownership_controls: Some(OwnershipControls {
                rules: vec![OwnershipControlsRule {
                    object_ownership: controls::ownership(
                        self.setting::<String>(r.input.bucket, "ownership")
                            .await?
                            .into(),
                    )?
                    .into(),
                }],
            }),
        }))
    }
    async fn put_bucket_ownership_controls(
        &self,
        r: S3Request<PutBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<PutBucketOwnershipControlsOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        let mut rules = i.ownership_controls.rules;
        if rules.len() != 1 {
            return Err(s3_error!(InvalidArgument));
        }
        let controls = controls::ownership(rules.remove(0).object_ownership)?;
        self.set_setting(i.bucket, "ownership", controls).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_bucket_ownership_controls(
        &self,
        r: S3Request<DeleteBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<DeleteBucketOwnershipControlsOutput>> {
        self.clear_setting(r.input.bucket, "ownership").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_public_access_block(
        &self,
        r: S3Request<GetPublicAccessBlockInput>,
    ) -> S3Result<S3Response<GetPublicAccessBlockOutput>> {
        Ok(S3Response::new(GetPublicAccessBlockOutput {
            public_access_block_configuration: Some(self.setting(r.input.bucket, "public").await?),
        }))
    }
    async fn put_public_access_block(
        &self,
        r: S3Request<PutPublicAccessBlockInput>,
    ) -> S3Result<S3Response<PutPublicAccessBlockOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        let v = i.public_access_block_configuration;
        if [
            v.block_public_acls,
            v.ignore_public_acls,
            v.block_public_policy,
            v.restrict_public_buckets,
        ]
        .iter()
        .any(Option::is_none)
        {
            return Err(s3_error!(InvalidArgument));
        }
        self.set_setting(i.bucket, "public", v).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_public_access_block(
        &self,
        r: S3Request<DeletePublicAccessBlockInput>,
    ) -> S3Result<S3Response<DeletePublicAccessBlockOutput>> {
        self.clear_setting(r.input.bucket, "public").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_logging(
        &self,
        r: S3Request<GetBucketLoggingInput>,
    ) -> S3Result<S3Response<GetBucketLoggingOutput>> {
        let logging_enabled = self
            .snapshot(move |db| access_log::get(&db, &r.input.bucket))
            .await?;
        Ok(S3Response::new(GetBucketLoggingOutput { logging_enabled }))
    }
    async fn put_bucket_logging(
        &self,
        r: S3Request<PutBucketLoggingInput>,
    ) -> S3Result<S3Response<PutBucketLoggingOutput>> {
        access_log::configure(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_request_payment(
        &self,
        r: S3Request<PutBucketRequestPaymentInput>,
    ) -> S3Result<S3Response<PutBucketRequestPaymentOutput>> {
        config_xml::verify(&r, "RequestPaymentConfiguration")?;
        match r.input.request_payment_configuration.payer.as_str() {
            "BucketOwner" => self.existing(r.input.bucket).await?,
            "Requester" => return Err(s3_error!(NotImplemented)),
            _ => return Err(s3_error!(InvalidArgument)),
        }
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_request_payment(
        &self,
        r: S3Request<GetBucketRequestPaymentInput>,
    ) -> S3Result<S3Response<GetBucketRequestPaymentOutput>> {
        self.existing(r.input.bucket).await?;
        Ok(S3Response::new(GetBucketRequestPaymentOutput {
            payer: Some(Payer::from_static("BucketOwner")),
        }))
    }
    async fn get_bucket_accelerate_configuration(
        &self,
        r: S3Request<GetBucketAccelerateConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketAccelerateConfigurationOutput>> {
        let name = r.input.bucket;
        let suspended = self
            .snapshot(move |db| {
                bucket(&db, &name)?;
                controls::get::<bool>(&db, &name, "accelerate_suspended")
            })
            .await?;
        Ok(S3Response::new(GetBucketAccelerateConfigurationOutput {
            status: suspended
                .filter(|v| *v)
                .map(|_| BucketAccelerateStatus::from_static("Suspended")),
            ..Default::default()
        }))
    }
    async fn put_bucket_accelerate_configuration(
        &self,
        r: S3Request<PutBucketAccelerateConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketAccelerateConfigurationOutput>> {
        config_xml::verify(&r, "AccelerateConfiguration")?;
        match r
            .input
            .accelerate_configuration
            .status
            .as_ref()
            .map(|v| v.as_str())
        {
            Some("Suspended") => {
                self.set_setting(r.input.bucket, "accelerate_suspended", true)
                    .await?
            }
            Some("Enabled") => return Err(s3_error!(NotImplemented)),
            _ => return Err(s3_error!(InvalidArgument)),
        }
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_notification_configuration(
        &self,
        r: S3Request<GetBucketNotificationConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketNotificationConfigurationOutput>> {
        self.snapshot(move |db| notifications::get(&db, &r.input.bucket))
            .await
            .map(S3Response::new)
    }
    async fn put_bucket_notification_configuration(
        &self,
        r: S3Request<PutBucketNotificationConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketNotificationConfigurationOutput>> {
        config_xml::verify_optional_checksum(&r)?;
        notifications::validate_xml(
            &r.extensions
                .get::<XmlBody>()
                .ok_or_else(|| s3_error!(InvalidRequest))?
                .0,
        )?;
        self.run(move |db| notifications::configure(db, r.input))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_abac(
        &self,
        r: S3Request<PutBucketAbacInput>,
    ) -> S3Result<S3Response<PutBucketAbacOutput>> {
        config_xml::verify(&r, "AbacStatus")?;
        let enabled = match r.input.abac_status.status.as_ref().map(|s| s.as_str()) {
            Some("Enabled") => true,
            Some("Disabled") => false,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        self.run(move |db| controls::set_abac(db, &r.input.bucket, enabled))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_abac(
        &self,
        r: S3Request<GetBucketAbacInput>,
    ) -> S3Result<S3Response<GetBucketAbacOutput>> {
        let enabled = self
            .snapshot(move |db| {
                bucket(&db, &r.input.bucket)?;
                Ok(controls::abac_tags(&db, &r.input.bucket)?.is_some())
            })
            .await?;
        Ok(S3Response::new(GetBucketAbacOutput {
            abac_status: Some(AbacStatus {
                status: Some(BucketAbacStatus::from_static(if enabled {
                    "Enabled"
                } else {
                    "Disabled"
                })),
            }),
        }))
    }
    async fn put_bucket_website(
        &self,
        r: S3Request<PutBucketWebsiteInput>,
    ) -> S3Result<S3Response<PutBucketWebsiteOutput>> {
        config_xml::verify(&r, "WebsiteConfiguration")?;
        let index = r
            .input
            .website_configuration
            .index_document
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let suffix = index.suffix;
        if suffix.is_empty()
            || suffix.len() > 1024
            || matches!(suffix.as_str(), "." | "..")
            || suffix.contains(['/', '\\'])
            || suffix.chars().any(char::is_control)
        {
            return Err(s3_error!(InvalidArgument));
        }
        self.set_setting(r.input.bucket, "website", suffix).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_website(
        &self,
        r: S3Request<GetBucketWebsiteInput>,
    ) -> S3Result<S3Response<GetBucketWebsiteOutput>> {
        let suffix = self.setting(r.input.bucket, "website").await?;
        Ok(S3Response::new(GetBucketWebsiteOutput {
            index_document: Some(IndexDocument { suffix }),
            ..Default::default()
        }))
    }
    async fn delete_bucket_website(
        &self,
        r: S3Request<DeleteBucketWebsiteInput>,
    ) -> S3Result<S3Response<DeleteBucketWebsiteOutput>> {
        self.clear_setting(r.input.bucket, "website").await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_acl(
        &self,
        r: S3Request<PutBucketAclInput>,
    ) -> S3Result<S3Response<PutBucketAclOutput>> {
        private_acl::verify(&r)?;
        let access = compat::access(&r.extensions);
        let i = r.input;
        self.run(move |db| {
            private_acl::write(
                db,
                access.as_deref(),
                &i.bucket,
                None,
                i.acl.as_ref().map(|v| v.as_str()),
                i.access_control_policy,
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_object_acl(
        &self,
        r: S3Request<PutObjectAclInput>,
    ) -> S3Result<S3Response<PutObjectAclOutput>> {
        private_acl::verify(&r)?;
        let access = compat::access(&r.extensions);
        let i = r.input;
        self.run(move |db| {
            private_acl::write(
                db,
                access.as_deref(),
                &i.bucket,
                Some((&i.key, i.version_id.as_deref())),
                i.acl.as_ref().map(|v| v.as_str()),
                i.access_control_policy,
            )
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_acl(
        &self,
        r: S3Request<GetBucketAclInput>,
    ) -> S3Result<S3Response<GetBucketAclOutput>> {
        let access = compat::access(&r.extensions);
        let (owner, grants) = self
            .snapshot(move |db| {
                bucket(&db, &r.input.bucket)?;
                compat::require(&db, &r.input.bucket, access.as_deref(), "READ_ACP")?;
                let (owner, mut grants) = private_acl::read(&db, &r.input.bucket)?;
                if compat::public_enabled()
                    && controls::get::<String>(&db, &r.input.bucket, "compat_acl")?.as_deref()
                        == Some("empty")
                {
                    grants.clear();
                }
                grants.splice(..0, compat::grants(&db, &r.input.bucket, None)?);
                Ok((owner, grants))
            })
            .await?;
        Ok(S3Response::new(GetBucketAclOutput {
            owner: Some(owner),
            grants: Some(grants),
        }))
    }
    async fn get_object_acl(
        &self,
        r: S3Request<GetObjectAclInput>,
    ) -> S3Result<S3Response<GetObjectAclOutput>> {
        let i = r.input;
        let (owner, grants) = self
            .snapshot(move |db| {
                tags::target(&db, &i.bucket, &i.key, i.version_id.as_deref())?;
                let (owner, mut grants) = private_acl::read(&db, &i.bucket)?;
                if i.version_id.is_none() {
                    let extra = compat::grants(&db, &i.bucket, Some(&i.key))?;
                    if extra.iter().any(|g| {
                        g.grantee
                            .as_ref()
                            .is_some_and(|v| v.id.is_some() && v.id == owner.id)
                    }) {
                        grants.clear();
                    }
                    grants.splice(..0, extra);
                }
                Ok((owner, grants))
            })
            .await?;
        Ok(S3Response::new(GetObjectAclOutput {
            owner: Some(owner),
            grants: Some(grants),
            ..Default::default()
        }))
    }
    async fn get_object_attributes(
        &self,
        r: S3Request<GetObjectAttributesInput>,
    ) -> S3Result<S3Response<GetObjectAttributesOutput>> {
        self.snapshot(move |db| attributes::read(&db, r.input))
            .await
            .map(S3Response::new)
    }
    async fn get_bucket_cors(
        &self,
        r: S3Request<GetBucketCorsInput>,
    ) -> S3Result<S3Response<GetBucketCorsOutput>> {
        let rules = self.cors_rules(r.input.bucket).await?;
        Ok(S3Response::new(GetBucketCorsOutput {
            cors_rules: Some(rules),
        }))
    }
    async fn put_bucket_cors(
        &self,
        r: S3Request<PutBucketCorsInput>,
    ) -> S3Result<S3Response<PutBucketCorsOutput>> {
        self.put_cors(r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_bucket_cors(
        &self,
        r: S3Request<DeleteBucketCorsInput>,
    ) -> S3Result<S3Response<DeleteBucketCorsOutput>> {
        self.delete_cors(r.input.bucket).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_object_encryption(
        &self,
        r: S3Request<UpdateObjectEncryptionInput>,
    ) -> S3Result<S3Response<UpdateObjectEncryptionOutput>> {
        sealed_parts::kms::update(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_encryption(
        &self,
        r: S3Request<PutBucketEncryptionInput>,
    ) -> S3Result<S3Response<PutBucketEncryptionOutput>> {
        self.sse().ok_or_else(|| s3_error!(NotImplemented))?;
        config_xml::verify(&r, "ServerSideEncryptionConfiguration")?;
        let [rule] = r
            .input
            .server_side_encryption_configuration
            .rules
            .as_slice()
        else {
            return Err(s3_error!(MalformedXML));
        };
        let default = rule
            .apply_server_side_encryption_by_default
            .as_ref()
            .ok_or_else(|| s3_error!(MalformedXML))?;
        // Omitted or SSE-C blocks customer keys, like new AWS buckets; NONE allows them.
        let customer_keys = match rule
            .blocked_encryption_types
            .as_ref()
            .map(|blocked| blocked.encryption_type.as_deref())
        {
            None => false,
            Some(Some([kind])) if kind.as_str() == EncryptionType::SSE_C => false,
            Some(Some([kind])) if kind.as_str() == EncryptionType::NONE => true,
            _ => return Err(s3_error!(NotImplemented)),
        };
        if rule.bucket_key_enabled == Some(true) {
            return Err(s3_error!(NotImplemented));
        }
        let rule = match default.sse_algorithm.as_str() {
            "AES256" if default.kms_master_key_id.is_none() => "AES256".to_owned(),
            "aws:kms" if minio_compat() && !customer_keys => sealed_parts::kms::requested(
                self,
                &r,
                Some(&default.sse_algorithm),
                default.kms_master_key_id.as_deref(),
            )?
            .ok_or_else(|| s3_error!(InvalidArgument))?,
            _ => return Err(s3_error!(NotImplemented)),
        };
        self.set_encryption(r.input.bucket, customer_keys, Some(rule))
            .await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn delete_bucket_encryption(
        &self,
        r: S3Request<DeleteBucketEncryptionInput>,
    ) -> S3Result<S3Response<DeleteBucketEncryptionOutput>> {
        self.sse().ok_or_else(|| s3_error!(NotImplemented))?;
        self.set_encryption(r.input.bucket, false, None).await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn get_bucket_encryption(
        &self,
        r: S3Request<GetBucketEncryptionInput>,
    ) -> S3Result<S3Response<GetBucketEncryptionOutput>> {
        let algorithm = self.sse().ok_or_else(|| s3_error!(NotImplemented))?;
        let (explicit, customer_keys, kms) = self
            .snapshot(move |db| {
                bucket(&db, &r.input.bucket)?;
                Ok((
                    controls::explicit_aes(&db, &r.input.bucket)?,
                    controls::customer_keys(&db, &r.input.bucket)?,
                    controls::default_kms(&db, &r.input.bucket)?,
                ))
            })
            .await?;
        if minio_compat() && !explicit && kms.is_none() {
            return Err(controls::config_error(
                "ServerSideEncryptionConfigurationNotFoundError",
                hyper::StatusCode::NOT_FOUND,
            ));
        }
        Ok(S3Response::new(GetBucketEncryptionOutput {
            server_side_encryption_configuration: Some(ServerSideEncryptionConfiguration {
                rules: vec![ServerSideEncryptionRule {
                    bucket_key_enabled: explicit.then_some(false),
                    blocked_encryption_types: Some(BlockedEncryptionTypes {
                        encryption_type: Some(vec![EncryptionType::from_static(
                            if customer_keys {
                                EncryptionType::NONE
                            } else {
                                EncryptionType::SSE_C
                            },
                        )]),
                    }),
                    apply_server_side_encryption_by_default: Some(ServerSideEncryptionByDefault {
                        sse_algorithm: if kms.is_some() {
                            ServerSideEncryption::from_static("aws:kms")
                        } else {
                            algorithm
                        },
                        kms_master_key_id: kms,
                    }),
                }],
            }),
        }))
    }

    async fn get_bucket_location(
        &self,
        r: S3Request<GetBucketLocationInput>,
    ) -> S3Result<S3Response<GetBucketLocationOutput>> {
        let location_constraint = self
            .run(move |db| {
                bucket(db, &r.input.bucket)?;
                if !minio_compat() {
                    return Ok(None);
                }
                Ok(
                    controls::get::<String>(db, &r.input.bucket, "compat_location")?
                        .map(Into::into),
                )
            })
            .await?;
        Ok(S3Response::new(GetBucketLocationOutput {
            location_constraint,
        }))
    }
    async fn head_bucket(
        &self,
        r: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        let access = compat::access(&r.extensions);
        let stats = compat::public_enabled()
            && access.is_none()
            && r.uri
                .query()
                .is_some_and(|q| q.split('&').any(|s| s == "read-stats=true"));
        let usage = self
            .run(move |db| {
                compat::check_list(db, &r.input.bucket)?;
                compat::require(db, &r.input.bucket, access.as_deref(), "READ")?;
                bucket(db, &r.input.bucket)?;
                if !stats {
                    return Ok(None);
                }
                db.query_row(
                    "SELECT count(*),coalesce(sum(length(data)),0) FROM objects WHERE bucket=?",
                    [r.input.bucket],
                    |r| Ok(Some((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))),
                )
                .map_err(internal)
            })
            .await?;
        let mut out = S3Response::new(HeadBucketOutput {
            bucket_region: Some("us-east-1".into()),
            ..Default::default()
        });
        if let Some((count, bytes)) = usage {
            out.headers.insert("x-rgw-object-count", count.into());
            out.headers.insert("x-rgw-bytes-used", bytes.into());
        }
        Ok(out)
    }
    async fn delete_bucket(
        &self,
        r: S3Request<DeleteBucketInput>,
    ) -> S3Result<S3Response<DeleteBucketOutput>> {
        let index = self.logs.clone();
        let metrics = self.metrics.clone();
        self.run(move |db| {
            let b = r.input.bucket;
            let tx=versions::begin(db)?;
            bucket(&tx, &b)?;
            // As in MinIO a successful bucket removal aborts pending uploads.
            // A live object, version or dependent job rolls the whole transaction back.
            if access_log::ceph::enabled(){access_log::ceph::flush(&tx,&b)?;}
            if minio_compat(){tx.execute("DELETE FROM uploads WHERE bucket=?",[&b]).map_err(write_error)?;}
            if tx
                .execute(
                    "DELETE
 FROM buckets
 WHERE name=?1 AND NOT EXISTS(SELECT 1 FROM analytics_jobs WHERE target=?1) AND NOT EXISTS(SELECT 1 FROM inventory_jobs WHERE target=?1) AND NOT EXISTS(SELECT 1 FROM notification_routes WHERE target=?1) AND NOT EXISTS(SELECT 1 FROM bucket_logs WHERE target=?1) AND NOT EXISTS(SELECT 1
 FROM objects
 WHERE bucket=?1) AND NOT EXISTS(SELECT 1 FROM history WHERE bucket=?1) AND NOT EXISTS(SELECT 1 FROM uploads WHERE bucket=?1)",
                    [&b],
                )
                .map_err(write_error)?
                == 0
            {
                return Err(s3_error!(BucketNotEmpty));
            }
            tx.commit().map_err(write_error)?;
            index.remove(&b);
            metrics.remove(&b);
            Ok(S3Response::new(Default::default()))
        })
        .await
    }
    async fn list_buckets(
        &self,
        r: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let i = r.input;
        let limit = i.max_buckets.unwrap_or(10000);
        if !(1..=10000).contains(&limit)
            || i.bucket_region.as_deref().is_some_and(|r| r != "us-east-1")
        {
            return Err(s3_error!(InvalidArgument));
        }
        let prefix = i.prefix.as_deref().unwrap_or("");
        if prefix.contains('\0') {
            return Err(s3_error!(InvalidArgument));
        }
        let last = match i.continuation_token {
            None => String::new(),
            Some(token) => {
                if token.len() > 1024 {
                    return Err(s3_error!(InvalidArgument));
                }
                let decoded = URL_SAFE_NO_PAD
                    .decode(token)
                    .ok()
                    .and_then(|v| String::from_utf8(v).ok())
                    .ok_or_else(|| s3_error!(InvalidArgument))?;
                let (bound, name) = decoded
                    .split_once('\0')
                    .ok_or_else(|| s3_error!(InvalidArgument))?;
                if bound != prefix
                    || name.is_empty()
                    || name.contains('\0')
                    || !name.starts_with(prefix)
                {
                    return Err(s3_error!(InvalidArgument));
                }
                name.to_owned()
            }
        };
        self.snapshot(move |db| {
            let prefix = i.prefix.as_deref().unwrap_or("");
            let mut stmt = db
                .prepare(
                    "SELECT name,created FROM buckets
                WHERE name>=?1 AND name>?2 AND instr(name,?1)=1
                AND NOT EXISTS(SELECT 1 FROM bucket_settings WHERE bucket=buckets.name AND kind='directory')
                ORDER BY name LIMIT ?3",
                )
                .map_err(internal)?;
            let mut buckets = stmt
                .query_map(params![prefix, last, limit + 1], |r| {
                    Ok(Bucket {
                        name: Some(r.get(0)?),
                        creation_date: Some(time(r.get(1)?)),
                        bucket_region: Some("us-east-1".into()),
                        ..Default::default()
                    })
                })
                .map_err(internal)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(internal)?;
            let mut continuation_token = None;
            if buckets.len() > limit as usize {
                buckets.pop();
                let name = buckets
                    .last()
                    .and_then(|b| b.name.as_deref())
                    .ok_or_else(|| s3_error!(InternalError))?;
                continuation_token = Some(URL_SAFE_NO_PAD.encode(format!("{prefix}\0{name}")));
            }
            Ok(S3Response::new(ListBucketsOutput {
                buckets: Some(buckets),
                prefix: i.prefix,
                continuation_token,
                owner: Some(controls::private_acl(&db)?.0),
            }))
        })
        .await
    }
    async fn get_object_annotation(
        &self,
        r: S3Request<GetObjectAnnotationInput>,
    ) -> S3Result<S3Response<GetObjectAnnotationOutput>> {
        annotations::get(self, r).await.map(S3Response::new)
    }
    async fn list_object_annotations(
        &self,
        r: S3Request<ListObjectAnnotationsInput>,
    ) -> S3Result<S3Response<ListObjectAnnotationsOutput>> {
        annotations::list(self, r).await.map(S3Response::new)
    }
    async fn put_object_annotation(
        &self,
        r: S3Request<PutObjectAnnotationInput>,
    ) -> S3Result<S3Response<PutObjectAnnotationOutput>> {
        annotations::put(self, r).await.map(S3Response::new)
    }
    async fn delete_object_annotation(
        &self,
        r: S3Request<DeleteObjectAnnotationInput>,
    ) -> S3Result<S3Response<DeleteObjectAnnotationOutput>> {
        annotations::delete(self, r).await.map(S3Response::new)
    }
    async fn get_object_tagging(
        &self,
        r: S3Request<GetObjectTaggingInput>,
    ) -> S3Result<S3Response<GetObjectTaggingOutput>> {
        let access = compat::access(&r.extensions);
        self.read_tags(r.input, access).await.map(S3Response::new)
    }
    async fn put_object_tagging(
        &self,
        r: S3Request<PutObjectTaggingInput>,
    ) -> S3Result<S3Response<PutObjectTaggingOutput>> {
        verify_xml(&r)?;
        let access = compat::access(&r.extensions);
        let i = r.input;
        let version_id = self
            .set_tags(
                i.bucket,
                i.key,
                i.version_id,
                Some(i.tagging.tag_set),
                access,
            )
            .await?;
        Ok(S3Response::new(PutObjectTaggingOutput { version_id }))
    }
    async fn delete_object_tagging(
        &self,
        r: S3Request<DeleteObjectTaggingInput>,
    ) -> S3Result<S3Response<DeleteObjectTaggingOutput>> {
        let access = compat::access(&r.extensions);
        let i = r.input;
        let version_id = self
            .set_tags(i.bucket, i.key, i.version_id, None, access)
            .await?;
        Ok(S3Response::new(DeleteObjectTaggingOutput { version_id }))
    }
    async fn rename_object(
        &self,
        r: S3Request<RenameObjectInput>,
    ) -> S3Result<S3Response<RenameObjectOutput>> {
        rename::run(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn copy_object(
        &self,
        r: S3Request<CopyObjectInput>,
    ) -> S3Result<S3Response<CopyObjectOutput>> {
        representation::unique(&r.headers)?;
        if r.headers
            .get_all("x-amz-object-annotation-directive")
            .iter()
            .count()
            > 1
            || r.uri.query().is_some_and(|q| {
                q.split('&').any(|arg| {
                    let name = percent_encoding::percent_decode_str(
                        arg.split('=').next().unwrap_or_default(),
                    )
                    .decode_utf8_lossy();
                    name.eq_ignore_ascii_case("x-amz-object-annotation-directive")
                        || name.eq_ignore_ascii_case("annotationDirective")
                })
            })
        {
            return Err(s3_error!(NotImplemented));
        }
        if r.headers.get_all("x-amz-copy-source").iter().count() != 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if r.headers.keys().any(|k| {
            k.as_str().starts_with("x-amz-object-lock-event-")
                || k.as_str() == "x-amz-copy-source-range"
        }) {
            return Err(s3_error!(NotImplemented));
        }
        let kms = sealed_parts::kms::requested(
            self,
            &r,
            r.input.server_side_encryption.as_ref(),
            r.input.ssekms_key_id.as_deref(),
        )?;
        let admin = minio_compat()
            && self.sealed_bodies
            && r.headers.contains_key("authorization")
            && matches!(
                r.extensions.get::<crate::security::Principal>(),
                Some(crate::security::Principal::Admin)
            );
        let source_store = self.clone();
        let guest = r
            .extensions
            .get::<compat::Peer>()
            .filter(|peer| peer.1.is_some())
            .cloned();
        self.run(move |db| copy::execute(db, r.input, &source_store, kms, admin, guest))
            .await
    }
    async fn put_object(
        &self,
        mut r: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let tier_restore = external_tier::token(&r, "x-amz-cutie-tier-restore")?;
        let peer = r.extensions.get::<compat::Peer>().cloned();
        let anonymous = r.extensions.get::<crate::security::Anonymous>().is_some();
        let replica = r.extensions.get::<crate::security::Replica>().copied();
        let evidence = r
            .extensions
            .get::<crate::security::EvidencePublisher>()
            .copied();
        crate::security::fields::Fields::put(&mut r)?;
        representation::unique(&r.headers)?;
        let encoding = representation::encoding(
            r.input.content_encoding.take(),
            r.trailing_headers.is_some(),
        )?;
        // SSE-C needs per-body keys to wrap and HTTPS for the key itself.
        let customer = sealed_parts::customer::parse(
            r.input.sse_customer_algorithm.take().as_deref(),
            r.input.sse_customer_key.take().as_deref(),
            r.input.sse_customer_key_md5.take().as_deref(),
        )?;
        if customer.is_some()
            && (!self.sealed_bodies
                || r.input.server_side_encryption.is_some()
                || r.input
                    .storage_class
                    .as_ref()
                    .is_some_and(|v| !minio_compat() || tiering::local_class(v.as_str()).is_err())
                || r.input.object_lock_mode.is_some()
                || r.input.object_lock_legal_hold_status.is_some())
        {
            return Err(s3_error!(
                NotImplemented,
                "SSE-C needs CUTIE_SEAL_BODIES and no other encryption, storage class or lock"
            ));
        }
        let admin_kms = minio_compat()
            && r.headers.contains_key("authorization")
            && matches!(
                r.extensions.get::<crate::security::Principal>(),
                Some(crate::security::Principal::Admin)
            );
        let kms = sealed_parts::kms::requested(
            self,
            &r,
            r.input.server_side_encryption.as_ref(),
            r.input.ssekms_key_id.as_deref(),
        )?;
        let server_side_encryption = if kms.is_some() {
            if r.input.ssekms_encryption_context.is_some()
                || r.input.bucket_key_enabled == Some(true)
            {
                return Err(s3_error!(NotImplemented));
            }
            r.input.server_side_encryption.take()
        } else {
            self.sse().filter(|_| customer.is_none())
        };
        let preconditions =
            policy::Preconditions::new(r.input.if_match.as_ref(), r.input.if_none_match.as_ref())
                .encryption(
                    r.input
                        .server_side_encryption
                        .as_ref()
                        .is_some_and(|s| s.as_str() == "AES256"),
                );
        let tags = tags::parse(r.input.tagging.as_deref())?;
        let reserve = self.reserve.clone();
        if let Some(rate) = evidence
            .and_then(|p| p.0)
            .and_then(|limits| limits.puts_per_minute)
        {
            reserve.admit_publisher(r.extensions.get::<crate::security::Principal>(), rate)?;
        }
        let large = if let Some(n) = r
            .input
            .content_length
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > LIMIT && n <= self.put_limit)
        {
            let b = r.input.bucket.clone();
            let k = r.input.key.clone();
            let incoming = tags.clone();
            let space = reserve.clone();
            Some(
                self.snapshot(move |db| {
                    bucket(&db, &b)?;
                    policy::put_object(&db, &b, &k, &incoming, preconditions)?;
                    tags::check_new(&db, &b, &k, &incoming)?;
                    space.stage(&db, Some(&b), n as u64, true)
                })
                .await?,
            )
        } else {
            None
        };
        let (mut i, data, etag) = admitted_body(self, r, self.put_limit, true).await?;
        if minio_compat() && i.content_type.is_none() {
            i.content_type = Some("application/octet-stream".into());
        }
        self.run(move |db| {
            // Reserve the write lock before checking the prior state.
            let tx = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(write_error)?;
            bucket(&tx, &i.bucket)?;
            if anonymous && (!compat::allows(&tx,&i.bucket,None,true,peer)? || versions::enabled(&tx,&i.bucket)?) {return Err(s3_error!(AccessDenied));}
            policy::put_object(&tx, &i.bucket, &i.key, &tags, preconditions)?;
            if replica.is_some() {
                versions::require_lock(&tx, &i.bucket)?;
            }
            if let Some(publisher) = evidence {
                versions::require_new_evidence(&tx, &i.bucket, &i.key)?;
                if let Some(limits) = publisher.0 {
                    reserve.admit_evidence(&tx, &i.bucket, limits, data.len() as u64)?;
                }
            }
            tags::check_new(&tx, &i.bucket, &i.key, &tags)?;
            check_write(&tx, &i.bucket, &i.key, i.if_match, i.if_none_match)?;
            // The bucket's block comes first, as in S3.
            if customer.is_some() && !controls::customer_keys(&tx, &i.bucket)? {
                return Err(s3_error!(
                    AccessDenied,
                    "the bucket blocks SSE-C; set BlockedEncryptionTypes to NONE to allow it"
                ));
            }
            if customer.is_some()
                && (versions::enabled(&tx, &i.bucket)?
                    || controls::get::<bool>(&tx, &i.bucket, "directory")?.is_some()
                    || replica.is_some()
                    || evidence.is_some())
            {
                return Err(s3_error!(
                    InvalidBucketState,
                    "SSE-C objects are supported only in buckets without versioning or directory mode"
                ));
            }
            let metadata = representation::Extra {
                encoding,
                language: i.content_language,
                expires: i.expires,
            }
            .encode(&i.metadata, &i.cache_control, &i.content_disposition)?;
            reserve.publish(&tx, Some(&i.bucket), data.len() as u64, large.as_ref())?;
            if data.len() > download::CHUNK {
                tx.execute(
                    "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,zeroblob(0))",
                    params![i.bucket, i.key, etag, i.content_type, metadata],
                )
                .map_err(write_error)?;
                size_object(&tx, data.len())?;
                data.fill(&tx, "objects")?;
            } else {
                tx.execute(
                    "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,?)",
                    params![
                        i.bucket,
                        i.key,
                        etag,
                        i.content_type,
                        metadata,
                        data.into_memory()?
                    ],
                )
                .map_err(write_error)?;
            }
            if i.storage_class
                .as_ref()
                .is_some_and(|c| c.as_str() == tiering::CLASS)
            {
                tiering::enroll(&tx, &i.bucket, &i.key)?;
            }
            // REPLACE cascades deletion of the previous object's checksum row.
            let crc = Crc::from_wire(
                i.checksum_crc32.as_deref(),
                i.checksum_crc32c.as_deref(),
                i.checksum_crc64nvme.as_deref(),
            )?;
            tx.execute(
                "INSERT INTO object_checksums(bucket,key,crc32,sha256) VALUES(?,?,?,?)",
                params![i.bucket, i.key, crc, i.checksum_sha256],
            )
            .map_err(write_error)?;
            let lock = versions::Lock::headers(
                &tx,
                &i.bucket,
                &i.key,
                i.object_lock_mode,
                i.object_lock_retain_until_date,
                i.object_lock_legal_hold_status,
            )?;
            if let (Some(publisher), Some(lock)) = (evidence, &lock) {
                lock.check_bounded_retention(
                    &tx,
                    &i.bucket,
                    publisher.0.and_then(|limits| limits.max_retention_days),
                )?;
            }
            if let (Some(replica), Some(lock)) = (replica, &lock) {
                lock.check_bounded_retention(&tx, &i.bucket, replica.retention_days)?;
            }
            let version_id = versions::record(&tx, &i.bucket, &i.key, lock)?;
            external_tier::finish(&tx,&i.bucket,&i.key,version_id.as_deref(),tier_restore.as_deref())?;
            let kms = sealed_parts::kms::finish(&tx, &i.bucket, &i.key, kms, admin_kms, i.server_side_encryption.is_some() || customer.is_some())?;
            let server_side_encryption = if kms.is_some() { Some(ServerSideEncryption::from_static("aws:kms")) } else { server_side_encryption };
            if let Some((key, _)) = &customer {
                sealed_parts::customer::protect(&tx, &i.bucket, &i.key, key)?;
            }
            tags::save(&tx, &i.bucket, &i.key, version_id.as_deref(), &tags)?;
            notifications::emit(
                &tx,
                &i.bucket,
                &i.key,
                version_id.as_deref(),
                "ObjectCreated:Put",
            )?;
            if let Some(class)=i.storage_class.as_ref().map(|v|v.as_str()).filter(|s|matches!(*s,"STANDARD_IA"|"GLACIER"|"REDUCED_REDUNDANCY")){
                tiering::assign(&tx,&i.bucket,&i.key,version_id.as_deref(),class)?;
            }
            if let Some(acl @ ("public-read" | "public-read-write" | "authenticated-read")) = i.acl.as_ref().map(|a| a.as_str()) {
                compat::canned(&tx, &i.bucket, Some(&i.key), acl)?;
            }
            let expiration=lifecycle::expiration(&tx,&i.bucket,&i.key,None)?;
            tx.commit().map_err(write_error)?;
            Ok(S3Response::new(PutObjectOutput {
                expiration,
                sse_customer_algorithm: customer.as_ref().map(|_| "AES256".into()),
                sse_customer_key_md5: customer.map(|(_, md5)| md5),
                server_side_encryption,
                ssekms_key_id:kms,
                version_id:write_version(version_id),
                e_tag: Some(ETag::Strong(etag)),
                checksum_type: Some(ChecksumType::from_static("FULL_OBJECT")),
                checksum_crc64nvme: i.checksum_crc64nvme,
                checksum_crc32c: i.checksum_crc32c,
                checksum_crc32: i.checksum_crc32,
                checksum_sha256: i.checksum_sha256,
                ..Default::default()
            }))
        })
        .await
    }
    async fn get_object_torrent(
        &self,
        r: S3Request<GetObjectTorrentInput>,
    ) -> S3Result<S3Response<GetObjectTorrentOutput>> {
        derived::torrent(self, r).await.map(S3Response::new)
    }
    async fn select_object_content(
        &self,
        r: S3Request<SelectObjectContentInput>,
    ) -> S3Result<S3Response<SelectObjectContentOutput>> {
        derived::select(self, r).await.map(S3Response::new)
    }
    async fn get_object(
        &self,
        mut r: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        if external_tier::enabled()
            && matches!(
                r.extensions.get::<crate::security::Principal>(),
                Some(crate::security::Principal::Admin)
            )
            && let Some(a) = external_tier::status(
                self,
                r.input.bucket.clone(),
                r.input.key.clone(),
                r.input.version_id.clone(),
            )
            .await?
        {
            if a.until.is_none() {
                return Err(s3_error!(InvalidObjectState));
            }
            if r.input.version_id.as_ref() == Some(&a.original) {
                r.input.version_id = Some(a.restored.ok_or_else(|| s3_error!(InvalidObjectState))?);
            }
        }
        if let Some(response) = part::response::receive(self, &r).await? {
            return Ok(response);
        }
        let checksums = crate::security::fields::Fields::checksums(&r);
        let customer = sealed_parts::customer::parse(
            r.input.sse_customer_algorithm.as_deref(),
            r.input.sse_customer_key.as_deref(),
            r.input.sse_customer_key_md5.as_deref(),
        )?
        .map(|(key, _)| key);
        let i = r.input;
        let event_only = r
            .extensions
            .get::<crate::security::EventConsumer>()
            .is_some();
        let mut response = S3Response::new(
            self.read(
                i.bucket,
                i.key,
                true,
                i.range,
                checksums || i.checksum_mode.is_some(),
                download::Conditions {
                    customer: customer.clone(),
                    guest: compat::access(&r.extensions),
                    anonymous: r.extensions.get::<crate::security::Anonymous>().is_some(),
                    directory: r
                        .extensions
                        .get::<crate::security::sts::Directory>()
                        .cloned(),
                    lock_info: matches!(
                        r.extensions.get::<crate::security::Principal>(),
                        Some(crate::security::Principal::Admin)
                    ) || (self.key.is_none()
                        && r.extensions.get::<crate::security::Anonymous>().is_none()),
                    event_only,
                    part_number: i.part_number,
                    version_id: i.version_id,
                    if_match: i.if_match,
                    if_none_match: i.if_none_match,
                    if_modified_since: i.if_modified_since,
                    if_unmodified_since: i.if_unmodified_since,
                },
            )
            .await?
            .0,
        );
        if event_only {
            response.headers.insert(
                "x-cutie-event-receipt",
                hyper::header::HeaderValue::from_static("1"),
            );
        }
        Ok(response)
    }
    async fn head_object(
        &self,
        mut r: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let mut external = None;
        if external_tier::enabled()
            && matches!(
                r.extensions.get::<crate::security::Principal>(),
                Some(crate::security::Principal::Admin)
            )
            && let Some(a) = external_tier::status(
                self,
                r.input.bucket.clone(),
                r.input.key.clone(),
                r.input.version_id.clone(),
            )
            .await?
        {
            if a.until.is_none() {
                return Ok(S3Response::new(HeadObjectOutput {
                    storage_class: Some(StorageClass::from_static("CLOUDTIER")),
                    restore: a.pending.then(|| "ongoing-request=\"true\"".to_owned()),
                    version_id: Some(a.original),
                    content_length: Some(a.bytes),
                    ..Default::default()
                }));
            }
            if r.input.version_id.as_ref() == Some(&a.original) {
                r.input.version_id = Some(a.restored.ok_or_else(|| s3_error!(InvalidObjectState))?);
            }
            external = tiering::restored(a.until)?;
        }
        let checksums = crate::security::fields::Fields::checksums(&r);
        let customer = sealed_parts::customer::parse(
            r.input.sse_customer_algorithm.as_deref(),
            r.input.sse_customer_key.as_deref(),
            r.input.sse_customer_key_md5.as_deref(),
        )?
        .map(|(key, _)| key);
        let i = r.input;
        let (o, archived) = self
            .read(
                i.bucket,
                i.key,
                false,
                i.range,
                checksums || i.checksum_mode.is_some(),
                download::Conditions {
                    customer: customer.clone(),
                    guest: compat::access(&r.extensions),
                    anonymous: r.extensions.get::<crate::security::Anonymous>().is_some(),
                    directory: r
                        .extensions
                        .get::<crate::security::sts::Directory>()
                        .cloned(),
                    lock_info: matches!(
                        r.extensions.get::<crate::security::Principal>(),
                        Some(crate::security::Principal::Admin)
                    ) || (self.key.is_none()
                        && r.extensions.get::<crate::security::Anonymous>().is_none()),
                    event_only: r
                        .extensions
                        .get::<crate::security::EventConsumer>()
                        .is_some(),
                    part_number: i.part_number,
                    version_id: i.version_id,
                    if_match: i.if_match,
                    if_none_match: i.if_none_match,
                    if_modified_since: i.if_modified_since,
                    if_unmodified_since: i.if_unmodified_since,
                },
            )
            .await?;
        // The SDK adapter maps GET overrides itself. For HEAD validate the
        // signed values before serializing and keep stored metadata untouched.
        for value in [
            &i.response_content_type,
            &i.response_content_language,
            &i.response_content_encoding,
            &i.response_content_disposition,
            &i.response_cache_control,
        ]
        .into_iter()
        .flatten()
        {
            hyper::header::HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| s3_error!(InvalidArgument))?;
        }
        let expires = if let Some(timestamp) = i.response_expires {
            let mut date = Vec::new();
            timestamp
                .format(TimestampFormat::HttpDate, &mut date)
                .map_err(|_| s3_error!(InvalidArgument))?;
            Some(String::from_utf8(date).map_err(internal)?)
        } else {
            o.expires
        };
        Ok(S3Response::new(HeadObjectOutput {
            server_side_encryption: o.server_side_encryption,
            ssekms_key_id: o.ssekms_key_id,
            sse_customer_algorithm: o.sse_customer_algorithm,
            sse_customer_key_md5: o.sse_customer_key_md5,
            restore: external.or(o.restore),
            storage_class: o.storage_class,
            archive_status: archived.then(|| ArchiveStatus::from_static("ARCHIVE_ACCESS")),
            tag_count: o.tag_count,
            expiration: o.expiration,
            version_id: o.version_id,
            object_lock_legal_hold_status: o.object_lock_legal_hold_status,
            object_lock_mode: o.object_lock_mode,
            object_lock_retain_until_date: o.object_lock_retain_until_date,
            content_length: o.content_length,
            content_range: o.content_range,
            parts_count: o.parts_count,
            checksum_type: o.checksum_type,
            checksum_crc64nvme: o.checksum_crc64nvme,
            checksum_crc32: o.checksum_crc32,
            checksum_crc32c: o.checksum_crc32c,
            checksum_sha256: o.checksum_sha256,
            content_type: i.response_content_type.or(o.content_type),
            content_language: i.response_content_language.or(o.content_language),
            content_encoding: i.response_content_encoding.or(o.content_encoding),
            expires,
            cache_control: i.response_cache_control.or(o.cache_control),
            content_disposition: i.response_content_disposition.or(o.content_disposition),
            metadata: o.metadata,
            e_tag: o.e_tag,
            last_modified: o.last_modified,
            accept_ranges: o.accept_ranges,
            ..Default::default()
        }))
    }
    async fn delete_objects(
        &self,
        req: S3Request<DeleteObjectsInput>,
    ) -> S3Result<S3Response<DeleteObjectsOutput>> {
        batch::execute(self, req).await.map(S3Response::new)
    }
    async fn delete_object(
        &self,
        r: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        // An older Cutie rejects this unknown precondition. Require an
        // explicit version, admin signature and a TLS writer for retirement.
        const ARCHIVE: &str = "x-amz-if-match-archive-version";
        let retire = r.headers.contains_key(ARCHIVE);
        let receipt = external_tier::token(&r, "x-amz-cutie-tier-receipt")?;
        if receipt.is_some() && !retire {
            return Err(s3_error!(InvalidRequest));
        }
        if retire
            && (std::env::var("CUTIE_TIER_EXPORT").as_deref() != Ok("1")
                || self.key.is_none()
                || !r.headers.contains_key("authorization")
                || !matches!(
                    r.extensions.get::<crate::security::Principal>(),
                    Some(crate::security::Principal::Admin)
                )
                || r.headers.get_all(ARCHIVE).iter().count() != 1
                || r.input
                    .version_id
                    .as_deref()
                    .is_none_or(|v| v == "null" || v.is_empty() || r.headers[ARCHIVE] != v)
                || r.input.bypass_governance_retention.is_some()
                || r.input.if_match.is_some()
                || r.input.if_match_size.is_some()
                || r.input.if_match_last_modified_time.is_some())
        {
            return Err(s3_error!(AccessDenied));
        }
        if r.input.mfa.is_some()
            || (!minio_compat()
                && (r.input.if_match_size.is_some()
                    || r.input.if_match_last_modified_time.is_some()
                    || (r.input.version_id.is_some() && r.input.if_match.is_some())))
            || r.headers.contains_key("if-none-match")
            || r.headers.contains_key("if-modified-since")
            || r.headers.contains_key("if-unmodified-since")
            || r.headers.get_all("if-match").iter().count() > 1
            || r.headers.keys().any(|k| {
                k.as_str().contains("if-match")
                    && k != "if-match"
                    && k != ARCHIVE
                    && !(minio_compat()
                        && r.headers.get_all(k).iter().count() == 1
                        && match k.as_str() {
                            "x-amz-if-match-size" => r.input.if_match_size.is_some(),
                            "x-amz-if-match-last-modified-time" => {
                                r.input.if_match_last_modified_time.is_some()
                            }
                            _ => false,
                        })
            })
        {
            return Err(s3_error!(NotImplemented));
        }
        let event_only = r
            .extensions
            .get::<crate::security::EventConsumer>()
            .is_some();
        let replica = r.extensions.get::<crate::security::Replica>().is_some();
        self.run(move |db| versions::delete(db, r.input, event_only, replica, retire, receipt))
            .await
            .map(S3Response::new)
    }
    async fn list_objects(
        &self,
        r: S3Request<ListObjectsInput>,
    ) -> S3Result<S3Response<ListObjectsOutput>> {
        if minio_compat()
            && r.input.delimiter.is_some()
            && r.uri
                .query()
                .is_some_and(|q| q.split('&').any(|v| v == "allow-unordered=true"))
        {
            return Err(s3_error!(InvalidArgument));
        }
        let i = r.input;
        list_attributes(i.optional_object_attributes.as_ref())?;
        if i.request_payer.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        // The V1 client decodes keys and markers, but consumes Prefix literally.
        let prefix = i.prefix.clone();
        let (page, next_marker) = self
            .list_page(
                ListObjectsV2Input {
                    bucket: i.bucket,
                    prefix: i.prefix,
                    max_keys: i.max_keys,
                    delimiter: i.delimiter,
                    encoding_type: i.encoding_type,
                    start_after: i.marker,
                    fetch_owner: Some(true),
                    ..Default::default()
                },
                false,
                r.extensions
                    .get::<compat::Peer>()
                    .cloned()
                    .filter(|_| r.extensions.get::<crate::security::Anonymous>().is_some()),
            )
            .await?;
        Ok(S3Response::new(ListObjectsOutput {
            name: page.name,
            prefix: if minio_compat() {
                prefix.or_else(|| Some(String::new()))
            } else {
                page.prefix
            },
            marker: Some(page.start_after.unwrap_or_default()),
            next_marker,
            delimiter: page.delimiter,
            max_keys: page.max_keys,
            encoding_type: page.encoding_type,
            is_truncated: page.is_truncated,
            contents: page.contents,
            common_prefixes: page.common_prefixes,
            ..Default::default()
        }))
    }

    async fn list_objects_v2(
        &self,
        r: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        if minio_compat()
            && r.input.delimiter.is_some()
            && r.uri
                .query()
                .is_some_and(|q| q.split('&').any(|v| v == "allow-unordered=true"))
        {
            return Err(s3_error!(InvalidArgument));
        }
        let (page, _) = self
            .list_page(
                r.input,
                r.extensions
                    .get::<crate::security::EventConsumer>()
                    .is_some(),
                r.extensions
                    .get::<compat::Peer>()
                    .cloned()
                    .filter(|_| r.extensions.get::<crate::security::Anonymous>().is_some()),
            )
            .await?;
        Ok(S3Response::new(page))
    }
}

impl Store {
    async fn list_page(
        &self,
        i: ListObjectsV2Input,
        event_only: bool,
        anonymous: Option<compat::Peer>,
    ) -> S3Result<(ListObjectsV2Output, Option<String>)> {
        list_attributes(i.optional_object_attributes.as_ref())?;
        let encode = list_encoder(i.encoding_type.as_ref())?;
        let max = i.max_keys.unwrap_or(1000).min(1000);
        if max < 0 {
            return Err(s3_error!(InvalidArgument));
        }
        let after = match &i.continuation_token {
            Some(t) => String::from_utf8(
                URL_SAFE_NO_PAD
                    .decode(t)
                    .map_err(|_| s3_error!(InvalidArgument))?,
            )
            .map_err(|_| s3_error!(InvalidArgument))?,
            None => i.start_after.clone().unwrap_or_default(),
        };
        self.snapshot(move |db| {
            bucket(&db, &i.bucket)?;
            compat::check_list(&db,&i.bucket)?;
            if anonymous.is_some() && !compat::allows(&db,&i.bucket,None,false,anonymous)?{return Err(s3_error!(AccessDenied));}
            let owner = if i.fetch_owner.unwrap_or(false) {
                Some(private_acl::read(&db,&i.bucket)?.0)
            } else {
                None
            };
            let p = i.prefix.as_deref().unwrap_or("");
            let sql = if event_only {
                if !db.table_exists(None, "notification_messages").map_err(internal)? {
                    return Err(s3_error!(AccessDenied));
                }
                "SELECT key,updated,etag,length(data),crc32,sha256 FROM notification_messages JOIN objects USING(bucket,key) LEFT JOIN object_checksums USING(bucket,key)
                 WHERE bucket=? AND key>=? AND key>? ORDER BY key"
            } else {
                "SELECT key,updated,etag,length(data),crc32,sha256 FROM objects LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=? AND key>=? AND key>? ORDER BY key"
            };
            let mut stmt = db.prepare(sql).map_err(internal)?;
            let mut rows = stmt.query(params![i.bucket, p, after]).map_err(internal)?;
            let mut contents = vec![];
            let mut prefixes = vec![];
            let mut last = String::new();
            let mut next = None;
            while max > 0
                && let Some(row) = rows.next().map_err(internal)?
            {
                let k: String = row.get(0).map_err(internal)?;
                let Some(tail) = k.strip_prefix(p) else { break };
                let group = i
                    .delimiter
                    .as_deref()
                    .filter(|d| !d.is_empty())
                    .and_then(|d| tail.find(d).map(|n| &k[..p.len() + n + d.len()]));
                let entry = group.unwrap_or(&k);
                if entry <= after.as_str() || entry == last {
                    continue;
                }
                if contents.len() + prefixes.len() == max as usize {
                    next = Some(URL_SAFE_NO_PAD.encode(&last));
                    break;
                }
                last = entry.to_owned();
                if group.is_some() {
                    prefixes.push(CommonPrefix {
                        prefix: Some(encode(entry)),
                    })
                } else {
                    let (checksum_algorithm, checksum_type) = listed_checksums(row, 4)?;
                    contents.push(Object {
                        checksum_algorithm, checksum_type,
                        owner: owner.clone(),
                        storage_class: Some(ObjectStorageClass::from_static(tiering::class(&db,&i.bucket,&k)?)),
                        key: Some(encode(&k)),
                        last_modified: Some(time(row.get(1).map_err(internal)?)),
                        e_tag: Some(ETag::Strong(row.get(2).map_err(internal)?)),
                        size: Some(row.get(3).map_err(internal)?),
                        ..Default::default()
                    })
                }
            }
            // V1 uses the last grouped prefix or key, V2 uses an opaque token.
            let marker = (next.is_some() && i.delimiter.as_ref().is_some_and(|d| !d.is_empty())).then(|| encode(&last));
            Ok((
                ListObjectsV2Output {
                    name: Some(i.bucket),
                    prefix: Some(encode(p)),
                    delimiter: i.delimiter.as_deref().filter(|d| !d.is_empty()).map(encode),
                    start_after: i.start_after.as_deref().map(encode),
                    encoding_type: i.encoding_type,
                    max_keys: Some(max),
                    key_count: Some((contents.len() + prefixes.len()) as i32),
                    is_truncated: Some(next.is_some()),
                    next_continuation_token: next,
                    continuation_token: i.continuation_token,
                    contents: Some(contents),
                    common_prefixes: Some(prefixes),
                    ..Default::default()
                },
                marker,
            ))
        })
        .await
    }
}

// Existing stores use a JSON map or null. Arrays cannot collide with user keys.
// Keep the original format when no standard response headers were supplied.
fn encode_metadata(
    user: &Option<Metadata>,
    cache: &Option<String>,
    disposition: &Option<String>,
) -> S3Result<String> {
    if cache.is_none() && disposition.is_none() {
        serde_json::to_string(user).map_err(internal)
    } else {
        serde_json::to_string(&(user, cache, disposition)).map_err(internal)
    }
}

#[derive(Clone)]
pub(crate) struct XmlBody(pub hyper::body::Bytes);

fn verify_xml<T>(req: &S3Request<T>) -> S3Result<&'static str> {
    verify_configuration(req, None)
}

fn verify_configuration<T>(
    req: &S3Request<T>,
    optional_checksum_tls: Option<bool>,
) -> S3Result<&'static str> {
    let body = &req
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let headers = &req.headers;
    if headers.keys().any(|name| {
        let h = name.as_str();
        h.contains("if-match")
            || matches!(
                h,
                "if-none-match"
                    | "if-unmodified-since"
                    | "if-modified-since"
                    | "x-amz-trailer"
                    | "content-encoding"
            )
    }) {
        return Err(s3_error!(NotImplemented));
    }
    use s3s::crypto::{Checksum, Crc32, Crc32c, Crc64Nvme, Md5, Sha256};
    if let Some(tls) = optional_checksum_tls {
        if headers.get_all("x-amz-content-sha256").iter().count() != 1 {
            return Err(s3_error!(InvalidRequest));
        }
        let hash = &headers["x-amz-content-sha256"];
        if hash == "UNSIGNED-PAYLOAD" {
            if !tls {
                return Err(s3_error!(InvalidRequest));
            }
        } else if hash.as_bytes() != format!("{:x}", sha2::Sha256::digest(body)).as_bytes() {
            return Err(s3_error!(BadDigest));
        }
    }
    // MD5 can accompany an SDK checksum. Validate both if supplied.
    let md5 = headers.get("content-md5");
    if let Some(value) = md5
        && (headers.get_all("content-md5").iter().count() != 1
            || value.as_bytes() != STANDARD.encode(Md5::checksum(body)).as_bytes())
    {
        return Err(s3_error!(BadDigest));
    }
    let mut checksums = headers.iter().filter(|(name, _)| {
        name.as_str().starts_with("x-amz-checksum-") && name.as_str() != "x-amz-checksum-algorithm"
    });
    let Some((name, value)) = checksums.next() else {
        if (md5.is_none() && optional_checksum_tls.is_none())
            || headers.contains_key("x-amz-sdk-checksum-algorithm")
            || headers.contains_key("x-amz-checksum-algorithm")
        {
            return Err(s3_error!(InvalidRequest));
        }
        return Ok(if md5.is_some() { "MD5" } else { "SigV4" });
    };
    if checksums.next().is_some() {
        return Err(s3_error!(InvalidRequest));
    }
    let (algorithm, expected) = match name.as_str() {
        "x-amz-checksum-crc32" => ("CRC32", STANDARD.encode(Crc32::checksum(body))),
        "x-amz-checksum-crc32c" => ("CRC32C", STANDARD.encode(Crc32c::checksum(body))),
        "x-amz-checksum-crc64nvme" => ("CRC64NVME", STANDARD.encode(Crc64Nvme::checksum(body))),
        "x-amz-checksum-sha256" => ("SHA256", STANDARD.encode(Sha256::checksum(body))),
        _ => return Err(s3_error!(NotImplemented)),
    };
    // The DTO only parses x-amz-checksum-algorithm. Check the SDK declaration too.
    for declaration in ["x-amz-sdk-checksum-algorithm", "x-amz-checksum-algorithm"] {
        let mut values = headers.get_all(declaration).iter();
        if let Some(declared) = values.next() {
            if values.next().is_some() {
                return Err(s3_error!(InvalidRequest));
            }
            if declared.as_bytes() != algorithm.as_bytes() {
                return Err(s3_error!(BadDigest));
            }
        }
    }
    if value.as_bytes() != expected.as_bytes() {
        return Err(s3_error!(BadDigest));
    }
    Ok(algorithm)
}

// STANDARD bodies remain online. There is no restore operation to report.
fn list_attributes(attrs: Option<&OptionalObjectAttributesList>) -> S3Result<()> {
    if let Some(attrs) = attrs
        && (attrs.len() != 1 || attrs[0].as_str() != OptionalObjectAttributes::RESTORE_STATUS)
    {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(())
}

fn listed_checksums(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> S3Result<(Option<ChecksumAlgorithmList>, Option<ChecksumType>)> {
    let crc: Option<Crc> = row.get(index).map_err(internal)?;
    let sha: Option<String> = row.get(index + 1).map_err(internal)?;
    let mut algorithms = Vec::new();
    if let Some(value) = &crc {
        algorithms.push(ChecksumAlgorithm::from_static(value.algorithm()));
    }
    if sha.is_some() {
        algorithms.push(ChecksumAlgorithm::from_static("SHA256"));
    }
    if algorithms.is_empty() {
        return Ok((None, None));
    }
    Ok((
        Some(algorithms),
        Some(stored_checksum_type(crc.as_ref(), sha.as_deref())),
    ))
}

fn stored_checksum_type(crc: Option<&Crc>, sha: Option<&str>) -> ChecksumType {
    ChecksumType::from_static(
        if crc.is_some_and(Crc::composite) || sha.is_some_and(|s| s.contains('-')) {
            "COMPOSITE"
        } else {
            "FULL_OBJECT"
        },
    )
}

// Compare and paginate raw keys. Encode only fields returned to the client.
fn list_encoder(value: Option<&EncodingType>) -> S3Result<fn(&str) -> String> {
    match value.map(EncodingType::as_str) {
        None => Ok(str::to_owned),
        Some("url") => Ok(|key| percent_encoding::utf8_percent_encode(key, URL_SET).to_string()),
        _ => Err(s3_error!(InvalidArgument)),
    }
}

const URL_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'-')
    .remove(b'_')
    .remove(b'~')
    .remove(b'.');
// A BEFORE INSERT trigger copies the proposed row, expanding a large
// zeroblob. Install a tiny placeholder, then size it before filling it.
// Both statements run inside the same writer transaction.
fn size_object(tx: &rusqlite::Transaction<'_>, size: usize) -> S3Result<i64> {
    let row = tx.last_insert_rowid();
    if tx
        .execute(
            "UPDATE objects SET data=zeroblob(?) WHERE rowid=? AND length(data)=0",
            params![size as i64, row],
        )
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(InternalError));
    }
    Ok(row)
}

trait IngestTarget: Sync {
    fn scratch_dir(&self) -> S3Result<&std::path::Path>;
    fn encrypted(&self) -> bool;
    /// A target that can store a body of this size while it arrives.
    fn intake(
        &self,
        _size: usize,
    ) -> impl Future<Output = S3Result<Option<stripe::Intake>>> + Send {
        async { Ok(None) }
    }
}
impl IngestTarget for Store {
    fn scratch_dir(&self) -> S3Result<&std::path::Path> {
        self.path.parent().ok_or_else(|| s3_error!(InternalError))
    }
    fn encrypted(&self) -> bool {
        self.sealed_bodies
    }
}
async fn admitted_body(
    store: &impl IngestTarget,
    r: S3Request<PutObjectInput>,
    cap: usize,
    default_crc: bool,
) -> S3Result<(PutObjectInput, ingest::Body, String)> {
    let size = usize::try_from(r.input.content_length.unwrap_or_default())
        .map_err(|_| s3_error!(InvalidArgument))?;
    if size > cap {
        return Err(s3_error!(EntityTooLarge));
    }
    // An unknown length cannot opt in to a larger allocation.
    bounded_body(store, r, size.max(LIMIT), default_crc).await
}

async fn bounded_body(
    store: &impl IngestTarget,
    r: S3Request<PutObjectInput>,
    limit: usize,
    default_crc: bool,
) -> S3Result<(PutObjectInput, ingest::Body, String)> {
    let mut i = r.input;
    let trailer = r
        .headers
        .get("x-amz-trailer")
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| s3_error!(InvalidRequest))?;
    if let Some(name) = trailer {
        if !matches!(
            name,
            "x-amz-checksum-crc32"
                | "x-amz-checksum-crc32c"
                | "x-amz-checksum-crc64nvme"
                | "x-amz-checksum-sha256"
        ) {
            return Err(s3_error!(NotImplemented));
        }
        if r.trailing_headers.is_none()
            || i.checksum_crc64nvme.is_some()
            || i.checksum_crc32c.is_some()
            || i.checksum_crc32.is_some()
            || i.checksum_sha256.is_some()
        {
            return Err(s3_error!(InvalidRequest));
        }
    }
    // UploadPart shares this path. Verify the declared algorithm against
    // the actual header or trailer before accepting any object bytes.
    for name in [
        "x-amz-trailer",
        "content-md5",
        "x-amz-sdk-checksum-algorithm",
        "x-amz-checksum-crc32",
        "x-amz-checksum-crc64nvme",
        "x-amz-checksum-crc32c",
        "x-amz-checksum-sha256",
    ] {
        if r.headers.get_all(name).iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
    }
    // A value that cannot be an MD5 is malformed, not a failed comparison. The
    // DTO drops an empty header, which must not turn the check off.
    if let Some(value) = r.headers.get("content-md5")
        && !STANDARD
            .decode(value.as_bytes())
            .is_ok_and(|digest| digest.len() == 16)
    {
        return Err(s3_error!(InvalidDigest));
    }
    let mut algorithms = [
        (
            i.checksum_crc32c.is_some() || trailer == Some("x-amz-checksum-crc32c"),
            "CRC32C",
        ),
        (
            i.checksum_crc32.is_some() || trailer == Some("x-amz-checksum-crc32"),
            "CRC32",
        ),
        (
            i.checksum_crc64nvme.is_some() || trailer == Some("x-amz-checksum-crc64nvme"),
            "CRC64NVME",
        ),
        (
            i.checksum_sha256.is_some() || trailer == Some("x-amz-checksum-sha256"),
            "SHA256",
        ),
    ]
    .into_iter()
    .filter_map(|(present, name)| present.then_some(name));
    let algorithm = algorithms.next();
    if algorithms.next().is_some() {
        return Err(s3_error!(InvalidRequest));
    }
    if let Some(declared) = r.headers.get("x-amz-sdk-checksum-algorithm") {
        if !matches!(
            declared.as_bytes(),
            b"CRC32" | b"CRC32C" | b"CRC64NVME" | b"SHA256"
        ) {
            return Err(s3_error!(NotImplemented));
        }
        if algorithm.is_none() {
            return Err(s3_error!(InvalidRequest));
        }
        if algorithm.map(str::as_bytes) != Some(declared.as_bytes()) {
            return Err(s3_error!(BadDigest));
        }
    }
    if i.content_length.unwrap_or(0) > limit as i64 {
        return Err(s3_error!(EntityTooLarge));
    }
    if (i.if_match.is_some() && i.if_none_match.is_some())
        || (!minio_compat() && matches!(i.if_none_match, Some(ETagCondition::ETag(_))))
    {
        return Err(s3_error!(InvalidRequest));
    }
    if i.server_side_encryption
        .as_ref()
        .is_some_and(|s| !store.encrypted() || s.as_str() != "AES256")
        || i.sse_customer_algorithm.is_some()
        || i.acl.as_ref().is_some_and(|a| {
            a.as_str() != "bucket-owner-full-control"
                && !(minio_compat() && a.as_str() == "private")
                && !(compat::public_enabled()
                    && matches!(
                        a.as_str(),
                        "public-read" | "public-read-write" | "authenticated-read"
                    ))
        })
        || (i.content_encoding.is_some()
            && !(trailer.is_some() && i.content_encoding.as_deref() == Some("aws-chunked")))
        || i.write_offset_bytes.is_some()
        || r.headers.keys().any(|k| {
            let h = k.as_str();
            h.starts_with("x-amz-grant-")
                || (h.starts_with("x-amz-checksum-")
                    && !matches!(
                        h,
                        "x-amz-checksum-crc32"
                            | "x-amz-checksum-crc32c"
                            | "x-amz-checksum-crc64nvme"
                            | "x-amz-checksum-sha256"
                    ))
        })
    {
        return Err(s3_error!(NotImplemented));
    }
    // The SigV4 decoder installs a handle only for a transformed stream.
    // In signed, trailer-free mode the header is a protocol marker, not a
    // hex digest. receive() must exhaust and authenticate the terminal frame.
    let signed_chunks = r.trailing_headers.is_some()
        && trailer.is_none()
        && r.headers
            .get("x-amz-content-sha256")
            .is_some_and(|h| h == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD");
    let (data, hashes) = ingest::receive(store, &mut i, limit, algorithm).await?;
    // The decoder exposes trailers only after the entire body has been consumed.
    if let Some(name) = trailer {
        let headers = r
            .trailing_headers
            .and_then(|handle| handle.take())
            .ok_or_else(|| s3_error!(BadDigest))?;
        if headers.get_all(name).iter().count() != 1 {
            return Err(s3_error!(BadDigest));
        }
        let value = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| s3_error!(BadDigest))?
            .to_owned();
        if name == "x-amz-checksum-crc32" {
            i.checksum_crc32 = Some(value);
        } else if name == "x-amz-checksum-crc32c" {
            i.checksum_crc32c = Some(value);
        } else if name == "x-amz-checksum-crc64nvme" {
            i.checksum_crc64nvme = Some(value);
        } else {
            i.checksum_sha256 = Some(value);
        }
    }
    let md5 = hashes.md5.finalize();
    let sha = hashes.sha.finalize();
    if r.extensions
        .get::<crate::security::EvidencePublisher>()
        .is_some()
        && i.key != format!("cutie-evidence/v1/{sha:x}.json")
    {
        return Err(s3_error!(BadDigest));
    }
    let (crc32, crc32c, nvme) = Crc::fields(hashes.crc.map(crc::Stream::finish));
    if i.content_md5
        .as_ref()
        .is_some_and(|v| v != &STANDARD.encode(md5))
        || (i.checksum_crc32.is_some() && i.checksum_crc32 != crc32)
        || (i.checksum_crc32c.is_some() && i.checksum_crc32c != crc32c)
        || (i.checksum_crc64nvme.is_some() && i.checksum_crc64nvme != nvme)
        || i.checksum_sha256
            .as_ref()
            .is_some_and(|v| v != &STANDARD.encode(sha))
    {
        return Err(s3_error!(BadDigest));
    }
    if let Some(h) = r.headers.get("x-amz-content-sha256")
        && trailer.is_none()
        && !signed_chunks
        && h != "UNSIGNED-PAYLOAD"
        && h.as_bytes() != format!("{sha:x}").as_bytes()
    {
        return Err(s3_error!(BadDigest));
    }
    // A generated checksum protects storage, not the sender's intent.
    if default_crc && algorithm.is_none() {
        i.checksum_crc64nvme = nvme;
    }
    Ok((i, data, format!("{md5:x}")))
}
// s3s cannot serialize extra XML fields on S3Error. Mark only a failed
// destination create so a copy-source failure is never reported as a collision.
pub(crate) const CREATE_CONFLICT: &str = "x-cutie-internal-create-conflict";

fn check_write(
    tx: &Connection,
    bucket: &str,
    key: &str,
    if_match: Option<ETagCondition>,
    if_none_match: Option<ETagCondition>,
) -> S3Result<()> {
    if (if_match.is_some() && if_none_match.is_some())
        || (!minio_compat() && matches!(if_none_match, Some(ETagCondition::ETag(_))))
    {
        return Err(s3_error!(InvalidRequest));
    }
    if if_none_match.is_some() || if_match.is_some() {
        let current: Option<String> = tx
            .query_row(
                "SELECT etag FROM objects WHERE bucket=? AND key=?",
                params![bucket, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(internal)?;
        if let (Some(ETagCondition::ETag(expected)), Some(tag)) = (&if_none_match, &current)
            && ETag::Strong(tag.clone()).weak_cmp(expected)
        {
            return Err(s3_error!(PreconditionFailed));
        }
        if matches!(if_none_match, Some(ETagCondition::Any)) && current.is_some() {
            let mut headers = hyper::HeaderMap::new();
            headers.insert(
                CREATE_CONFLICT,
                hyper::header::HeaderValue::from_static("1"),
            );
            let mut err = s3_error!(PreconditionFailed);
            err.set_headers(headers);
            return Err(err);
        }
        if let Some(condition) = if_match {
            let tag = current.ok_or_else(|| s3_error!(NoSuchKey))?;
            if let ETagCondition::ETag(expected) = condition
                && !ETag::Strong(tag).strong_cmp(&expected)
            {
                return Err(s3_error!(PreconditionFailed));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod reader_pool {
    use super::*;

    #[test]
    fn a_returned_reader_never_keeps_its_snapshot() {
        let pool = Arc::new(Readers::default());
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE t(x); BEGIN DEFERRED; SELECT * FROM t")
            .unwrap();
        drop(Reader {
            db: Some(db),
            pool: pool.clone(),
        });
        let idle = pool.0.lock().unwrap();
        assert_eq!(idle.len(), 1);
        assert!(idle[0].is_autocommit());
    }

    #[test]
    fn the_pool_is_bounded() {
        let pool = Arc::new(Readers::default());
        for _ in 0..POOLED_READERS + 5 {
            drop(Reader {
                db: Some(Connection::open_in_memory().unwrap()),
                pool: pool.clone(),
            });
        }
        // Sequential drops reuse nothing here, so the cap is what limits growth.
        assert_eq!(pool.0.lock().unwrap().len(), POOLED_READERS);
    }
}
