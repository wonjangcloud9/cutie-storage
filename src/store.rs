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
mod annotations;
mod attributes;
mod batch;
pub(crate) mod bodies;
pub(crate) mod capacity;
mod checkpoint;
mod controls;
mod copy;
mod crc;
use crc::Crc;
mod config_xml;
pub(crate) mod cors;
pub(crate) mod download;
mod inventory;
mod lifecycle;
mod metrics;
mod multipart;
mod notifications;
pub(crate) mod part;
mod policy;
mod tags;
mod versions;

// Reduce retained WAL space at a safe reset, without blocking active readers.
const RETAINED_WAL_BYTES: i64 = 16 * 1024 * 1024;
pub const MAX_COPY_PART: usize = 768 * 1024 * 1024;
pub const MAX_PART: usize = 64 * 1024 * 1024;
pub const LIMIT: usize = 32 * 1024 * 1024;
// One large allocation at a time, including any queued blocking transaction.
// A client disconnect must not free this slot while its detached write runs.
static LARGE_PUT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub const DEFAULT_MULTIPART_MIB: i64 = 512;
#[derive(Clone)]
pub struct Store {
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
    eprintln!("storage error: {e}");
    s3_error!(InternalError)
}
fn write_error(e: rusqlite::Error) -> S3Error {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        eprintln!("storage error: SQLITE_FULL (check free space, quota and database size limit)");
        return s3_error!(InternalError);
    }
    internal(e)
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
        db.execute_batch(cors::SCHEMA)?;
        db.execute_batch(controls::SCHEMA)?;
        db.execute_batch(access_log::SCHEMA)?;
        db.execute_batch(notifications::SCHEMA)?;
        db.execute_batch(multipart::SCHEMA)?;
        db.execute_batch(versions::SCHEMA)?;
        db.execute_batch(part::SCHEMA)?;
        if !bodies::locks_valid(&db, None)? {
            eprintln!(
                "inconsistent object lock metadata; verify a stopped backup with --check-all"
            );
            return Err(rusqlite::Error::InvalidQuery);
        }
        db.execute_batch(tags::SCHEMA)?;
        db.execute_batch(annotations::SCHEMA)?;
        db.create_scalar_function(
            "cutie_history_writer",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
            |_| Ok(1),
        )?;
        #[cfg(test)]
        crate::recovery::limit_pages(&db)?;
        Ok(Self {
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
        if mode != "delete" || !bodies::locks_valid(&db, None)? {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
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
        f: impl FnOnce(Connection) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let path = self.path.clone();
        let key = self.key.clone();
        tokio::task::spawn_blocking(move || {
            let db = Connection::open_with_flags(
                path.as_ref(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(internal)?;
            crate::security::unlock(&db, key.as_ref()).map_err(internal)?;
            db.execute_batch("PRAGMA cache_size=-1024; BEGIN DEFERRED")
                .map_err(internal)?;
            f(db)
        })
        .await
        .map_err(internal)?
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let db = self.writer.clone();
        tokio::task::spawn_blocking(move || f(&mut *db.lock().map_err(internal)?))
            .await
            .map_err(internal)?
    }
}
#[async_trait::async_trait]
impl S3 for Store {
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
        let i = r.input;
        self.snapshot(move |db| {
            let db = &db;
            versions::list(db, i)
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
        multipart::complete_multipart_upload(self, r)
            .await
            .map(S3Response::new)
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
    async fn create_bucket(
        &self,
        r: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        let reserve = self.reserve.clone();
        // Never acknowledge protection or grants the store cannot enforce.
        if r.input.acl.is_some()
            || r.headers
                .keys()
                .any(|k| k.as_str().starts_with("x-amz-grant-"))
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
                return Err(s3_error!(BucketAlreadyOwnedByYou));
            }
            if let Some(mode) = r.input.object_ownership {
                controls::save(&tx, &b, "ownership", &controls::ownership(mode)?)?;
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
        self.setting::<String>(r.input.bucket, "policy").await?;
        Ok(S3Response::new(GetBucketPolicyStatusOutput {
            policy_status: Some(PolicyStatus {
                is_public: Some(false),
            }),
        }))
    }
    async fn put_bucket_lifecycle_configuration(
        &self,
        r: S3Request<PutBucketLifecycleConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketLifecycleConfigurationOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        let rules = i
            .lifecycle_configuration
            .ok_or_else(|| s3_error!(MalformedXML))?
            .rules;
        lifecycle::validate(&rules)?;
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
        self.existing(r.input.bucket).await?;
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
    async fn get_bucket_abac(
        &self,
        r: S3Request<GetBucketAbacInput>,
    ) -> S3Result<S3Response<GetBucketAbacOutput>> {
        self.existing(r.input.bucket).await?;
        Ok(S3Response::new(GetBucketAbacOutput {
            abac_status: Some(AbacStatus {
                status: Some(BucketAbacStatus::from_static("Disabled")),
            }),
        }))
    }
    async fn get_bucket_acl(
        &self,
        r: S3Request<GetBucketAclInput>,
    ) -> S3Result<S3Response<GetBucketAclOutput>> {
        let (owner, grants) = self
            .snapshot(move |db| {
                bucket(&db, &r.input.bucket)?;
                controls::private_acl(&db)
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
                controls::private_acl(&db)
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
    async fn get_bucket_location(
        &self,
        r: S3Request<GetBucketLocationInput>,
    ) -> S3Result<S3Response<GetBucketLocationOutput>> {
        self.run(move |db| bucket(db, &r.input.bucket)).await?;
        // A single logical us-east-1 region uses an empty LocationConstraint.
        Ok(S3Response::new(Default::default()))
    }
    async fn head_bucket(
        &self,
        r: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        self.run(move |db| bucket(db, &r.input.bucket)).await?;
        Ok(S3Response::new(HeadBucketOutput {
            bucket_region: Some("us-east-1".into()),
            ..Default::default()
        }))
    }
    async fn delete_bucket(
        &self,
        r: S3Request<DeleteBucketInput>,
    ) -> S3Result<S3Response<DeleteBucketOutput>> {
        let index = self.logs.clone();
        let metrics = self.metrics.clone();
        self.run(move |db| {
            let b = r.input.bucket;
            bucket(db, &b)?;
            if db
                .execute(
                    "DELETE
 FROM buckets
 WHERE name=?1 AND NOT EXISTS(SELECT 1 FROM inventory_jobs WHERE target=?1) AND NOT EXISTS(SELECT 1 FROM notification_routes WHERE target=?1) AND NOT EXISTS(SELECT 1 FROM bucket_logs WHERE target=?1) AND NOT EXISTS(SELECT 1
 FROM objects
 WHERE bucket=?1) AND NOT EXISTS(SELECT 1 FROM history WHERE bucket=?1) AND NOT EXISTS(SELECT 1 FROM uploads WHERE bucket=?1)",
                    [&b],
                )
                .map_err(write_error)?
                == 0
            {
                return Err(s3_error!(BucketNotEmpty));
            }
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
                WHERE name>=?1 AND name>?2 AND instr(name,?1)=1 ORDER BY name LIMIT ?3",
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
        self.read_tags(r.input).await.map(S3Response::new)
    }
    async fn put_object_tagging(
        &self,
        r: S3Request<PutObjectTaggingInput>,
    ) -> S3Result<S3Response<PutObjectTaggingOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        let version_id = self
            .set_tags(i.bucket, i.key, i.version_id, Some(i.tagging.tag_set))
            .await?;
        Ok(S3Response::new(PutObjectTaggingOutput { version_id }))
    }
    async fn delete_object_tagging(
        &self,
        r: S3Request<DeleteObjectTaggingInput>,
    ) -> S3Result<S3Response<DeleteObjectTaggingOutput>> {
        let i = r.input;
        let version_id = self.set_tags(i.bucket, i.key, i.version_id, None).await?;
        Ok(S3Response::new(DeleteObjectTaggingOutput { version_id }))
    }
    async fn copy_object(
        &self,
        r: S3Request<CopyObjectInput>,
    ) -> S3Result<S3Response<CopyObjectOutput>> {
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
        let source_store = self.clone();
        self.run(move |db| copy::execute(db, r.input, &source_store))
            .await
    }
    async fn put_object(
        &self,
        r: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let tags = tags::parse(r.input.tagging.as_deref())?;
        let reserve = self.reserve.clone();
        let (mut i, data, etag, large) = admitted_body(r, self.put_limit).await?;
        self.run(move |db| {
            let _admission = large;
            // A server-generated digest protects subsequent reads and copies. It
            // cannot validate what the sender intended to transmit.
            if i.checksum_crc32.is_none()
                && i.checksum_crc32c.is_none()
                && i.checksum_crc64nvme.is_none()
                && i.checksum_sha256.is_none()
            {
                i.checksum_crc64nvme = Some(crc::nvme(&data));
            }
            // Reserve the write lock before checking the prior state.
            let tx = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(write_error)?;
            bucket(&tx, &i.bucket)?;
            policy::write(&tx, &i.bucket, &i.key, "s3:PutObject", &tags)?;
            tags::check_new(&tx, &i.bucket, &i.key, &tags)?;
            check_write(&tx, &i.bucket, &i.key, i.if_match, i.if_none_match)?;
            let metadata = encode_metadata(&i.metadata, &i.cache_control, &i.content_disposition)?;
            reserve.body(&tx, Some(&i.bucket), data.len() as u64)?;
            if data.len() > download::CHUNK {
                tx.execute(
                    "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,zeroblob(0))",
                    params![i.bucket, i.key, etag, i.content_type, metadata],
                )
                .map_err(write_error)?;
                size_object(&tx, data.len())?;
                fill_large_blob(&tx, "objects", &data)?;
            } else {
                tx.execute(
                    "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,?)",
                    params![i.bucket, i.key, etag, i.content_type, metadata, data],
                )
                .map_err(write_error)?;
            }
            drop(data);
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
            let version_id = versions::record(&tx, &i.bucket, &i.key, lock)?;
            tags::save(&tx, &i.bucket, &i.key, version_id.as_deref(), &tags)?;
            notifications::emit(
                &tx,
                &i.bucket,
                &i.key,
                version_id.as_deref(),
                "ObjectCreated:Put",
            )?;
            tx.commit().map_err(write_error)?;
            Ok(S3Response::new(PutObjectOutput {
                version_id,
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
    async fn get_object(
        &self,
        r: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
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
                i.checksum_mode.is_some(),
                download::Conditions {
                    lock_info: matches!(
                        r.extensions.get::<crate::security::Principal>(),
                        Some(crate::security::Principal::Admin)
                    ) || self.key.is_none(),
                    event_only,
                    part_number: i.part_number,
                    version_id: i.version_id,
                    if_match: i.if_match,
                    if_none_match: i.if_none_match,
                    if_modified_since: i.if_modified_since,
                    if_unmodified_since: i.if_unmodified_since,
                },
            )
            .await?,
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
        r: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let i = r.input;
        let o = self
            .read(
                i.bucket,
                i.key,
                false,
                i.range,
                i.checksum_mode.is_some(),
                download::Conditions {
                    lock_info: matches!(
                        r.extensions.get::<crate::security::Principal>(),
                        Some(crate::security::Principal::Admin)
                    ) || self.key.is_none(),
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
            tag_count: o.tag_count,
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
        if r.input.mfa.is_some()
            || r.input.if_match_size.is_some()
            || r.input.if_match_last_modified_time.is_some()
            || (r.input.version_id.is_some() && r.input.if_match.is_some())
            || r.headers.contains_key("if-none-match")
            || r.headers.contains_key("if-modified-since")
            || r.headers.contains_key("if-unmodified-since")
            || r.headers.get_all("if-match").iter().count() > 1
            || r.headers
                .keys()
                .any(|k| k.as_str().contains("if-match") && k != "if-match")
        {
            return Err(s3_error!(NotImplemented));
        }
        let event_only = r
            .extensions
            .get::<crate::security::EventConsumer>()
            .is_some();
        self.run(move |db| versions::delete(db, r.input, event_only))
            .await
            .map(S3Response::new)
    }
    async fn list_objects(
        &self,
        r: S3Request<ListObjectsInput>,
    ) -> S3Result<S3Response<ListObjectsOutput>> {
        let i = r.input;
        if i.optional_object_attributes.is_some() || i.request_payer.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let (page, next_marker) = self
            .list_page(
                ListObjectsV2Input {
                    bucket: i.bucket,
                    prefix: i.prefix,
                    max_keys: i.max_keys,
                    delimiter: i.delimiter,
                    encoding_type: i.encoding_type,
                    start_after: i.marker,
                    ..Default::default()
                },
                false,
            )
            .await?;
        Ok(S3Response::new(ListObjectsOutput {
            name: page.name,
            prefix: page.prefix,
            marker: page.start_after,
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
        let (page, _) = self
            .list_page(
                r.input,
                r.extensions
                    .get::<crate::security::EventConsumer>()
                    .is_some(),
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
    ) -> S3Result<(ListObjectsV2Output, Option<String>)> {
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
            let p = i.prefix.as_deref().unwrap_or("");
            let encode = |v: &str| {
                if i.encoding_type.is_some() {
                    percent_encoding::utf8_percent_encode(v, URL_SET).to_string()
                } else {
                    v.to_owned()
                }
            };
            let sql = if event_only {
                if !db.table_exists(None, "notification_messages").map_err(internal)? {
                    return Err(s3_error!(AccessDenied));
                }
                "SELECT key,updated,etag,length(data) FROM notification_messages JOIN objects USING(bucket,key)
                 WHERE bucket=? AND key>=? AND key>? ORDER BY key"
            } else {
                "SELECT key,updated,etag,length(data) FROM objects WHERE bucket=? AND key>=? AND key>? ORDER BY key"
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
                    contents.push(Object {
                        storage_class: Some(ObjectStorageClass::from_static("STANDARD")),
                        key: Some(encode(&k)),
                        last_modified: Some(time(row.get(1).map_err(internal)?)),
                        e_tag: Some(ETag::Strong(row.get(2).map_err(internal)?)),
                        size: Some(row.get(3).map_err(internal)?),
                        ..Default::default()
                    })
                }
            }
            // V1 uses the last grouped prefix or key, V2 uses an opaque token.
            let marker = (next.is_some() && i.delimiter.is_some()).then(|| encode(&last));
            Ok((
                ListObjectsV2Output {
                    name: Some(i.bucket),
                    prefix: Some(encode(p)),
                    delimiter: i.delimiter.as_deref().map(encode),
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

#[derive(serde::Deserialize)]
struct StoredMetadata(Option<Metadata>, Option<String>, Option<String>);

fn decode_metadata(value: &str) -> S3Result<StoredMetadata> {
    if value.starts_with('[') {
        serde_json::from_str(value).map_err(internal)
    } else {
        Ok(StoredMetadata(
            serde_json::from_str(value).map_err(internal)?,
            None,
            None,
        ))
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

// Called immediately after inserting a zeroblob, inside the same transaction.
fn fill_large_blob(tx: &Connection, table: &str, data: &[u8]) -> S3Result<()> {
    let mut output = tx
        .blob_open("main", table, "data", tx.last_insert_rowid(), false)
        .map_err(write_error)?;
    for (index, chunk) in data.chunks(download::CHUNK).enumerate() {
        output
            .write_at(chunk, index * download::CHUNK)
            .map_err(write_error)?;
        #[cfg(test)]
        if index == 0 {
            crate::recovery::interrupt(if table == "objects" {
                "large-put"
            } else {
                "large-part"
            });
        }
    }
    output.close().map_err(write_error)?;
    Ok(())
}

type LargePermit = Option<tokio::sync::SemaphorePermit<'static>>;

fn admit_write(size: usize, cap: usize) -> S3Result<LargePermit> {
    if size > cap {
        return Err(s3_error!(EntityTooLarge));
    }
    if size > LIMIT {
        return Ok(Some(
            LARGE_PUT.try_acquire().map_err(|_| s3_error!(SlowDown))?,
        ));
    }
    Ok(None)
}

async fn admitted_body(
    r: S3Request<PutObjectInput>,
    cap: usize,
) -> S3Result<(PutObjectInput, Vec<u8>, String, LargePermit)> {
    let size = usize::try_from(r.input.content_length.unwrap_or_default())
        .map_err(|_| s3_error!(InvalidArgument))?;
    let permit = admit_write(size, cap)?;
    // An unknown length cannot opt in to a larger allocation.
    let (i, data, etag) = bounded_body(r, size.max(LIMIT)).await?;
    Ok((i, data, etag, permit))
}

async fn bounded_body(
    r: S3Request<PutObjectInput>,
    limit: usize,
) -> S3Result<(PutObjectInput, Vec<u8>, String)> {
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
        || matches!(i.if_none_match, Some(ETagCondition::ETag(_)))
    {
        return Err(s3_error!(InvalidRequest));
    }
    if i.server_side_encryption.is_some()
        || i.sse_customer_algorithm.is_some()
        || i.acl
            .as_ref()
            .is_some_and(|a| a.as_str() != "bucket-owner-full-control")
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
    let mut data = Vec::new();
    if limit > LIMIT {
        data.try_reserve_exact(limit)
            .map_err(|_| s3_error!(SlowDown))?;
    }
    if let Some(mut stream) = i.body.take() {
        while let Some(part) = stream
            .try_next()
            .await
            .map_err(|_| s3_error!(IncompleteBody))?
        {
            if data.len() + part.len() > limit {
                return Err(s3_error!(EntityTooLarge));
            }
            // Grow small requests normally. Once a full chunk has arrived,
            // avoid doubling a partly filled Vec past the declared length.
            if data.len() < download::CHUNK
                && data.len() + part.len() >= download::CHUNK
                && limit <= LIMIT
                && let Some(len) = i.content_length.and_then(|n| usize::try_from(n).ok())
                && len > download::CHUNK
                && len <= limit
                && len >= data.len() + part.len()
            {
                data.try_reserve_exact(len - data.len())
                    .map_err(|_| s3_error!(SlowDown))?;
            }
            data.extend_from_slice(&part)
        }
    }
    if i.content_length.is_some_and(|n| n != data.len() as i64) {
        return Err(s3_error!(IncompleteBody));
    }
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
    // Hash large buffers away from the async worker pool. Keep ownership
    // of the allocation and its admission permit together through cancellation.
    let large = data.len() > LIMIT;
    let verify = || {
        let md5 = Md5::digest(&data);
        let sha = sha2::Sha256::digest(&data);
        if i.content_md5
            .as_ref()
            .is_some_and(|v| v != &STANDARD.encode(md5))
            || i.checksum_crc32c
                .as_ref()
                .is_some_and(|v| *v != crc::castagnoli(&data))
            || i.checksum_crc64nvme
                .as_ref()
                .is_some_and(|v| *v != crc::nvme(&data))
            || i.checksum_crc32
                .as_ref()
                .is_some_and(|v| v != &STANDARD.encode(crc32fast::hash(&data).to_be_bytes()))
            || i.checksum_sha256
                .as_ref()
                .is_some_and(|v| v != &STANDARD.encode(sha))
        {
            return Err(s3_error!(BadDigest));
        }
        if let Some(h) = r.headers.get("x-amz-content-sha256")
            && trailer.is_none()
            && h != "UNSIGNED-PAYLOAD"
            && h.as_bytes() != format!("{sha:x}").as_bytes()
        {
            return Err(s3_error!(BadDigest));
        }
        let etag = format!("{md5:x}");
        Ok((i, data, etag))
    };
    if large {
        tokio::task::block_in_place(verify)
    } else {
        verify()
    }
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
        || matches!(if_none_match, Some(ETagCondition::ETag(_)))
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
        if if_none_match.is_some() && current.is_some() {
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
