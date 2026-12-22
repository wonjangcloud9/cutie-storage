use super::crc::Mode;
use super::*;
use rusqlite::TransactionBehavior;

const MIN_PART: i64 = 5 * 1024 * 1024;
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS upload_sequence(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 value INTEGER NOT NULL CHECK(typeof(value)='integer' AND value>0));
CREATE TABLE IF NOT EXISTS uploads(
 id TEXT PRIMARY KEY, bucket TEXT NOT NULL REFERENCES buckets(name), key TEXT NOT NULL,
 created INTEGER NOT NULL, mime TEXT, metadata TEXT NOT NULL, algorithm TEXT);
CREATE INDEX IF NOT EXISTS uploads_by_key ON uploads(bucket,key,id);
CREATE TABLE IF NOT EXISTS upload_protection(
 upload TEXT PRIMARY KEY REFERENCES uploads(id) ON DELETE CASCADE, envelope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS upload_owners(
 upload TEXT PRIMARY KEY REFERENCES uploads(id) ON DELETE CASCADE, principal TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS upload_parts(
 upload TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
 number INTEGER NOT NULL, updated INTEGER NOT NULL, etag TEXT NOT NULL,
 crc32 TEXT, sha256 TEXT, data BLOB NOT NULL, PRIMARY KEY(upload,number));";

// A missing owner on a pre-upgrade upload grants access only to the administrator.
fn principal<T>(store: &Store, request: &S3Request<T>) -> S3Result<Option<String>> {
    use crate::security::Principal;
    match request.extensions.get::<Principal>() {
        Some(Principal::Admin) => Ok(None),
        Some(Principal::User(name)) => Ok(Some(name.clone())),
        None if store.key.is_none() => Ok(None),
        None => Err(s3_error!(AccessDenied)),
    }
}

// Preserve the signed initiation choice across requests and restarts.
// A server-issued suffix follows the monotonic sequence and random bytes.
// Never infer it from an unverified client input. The entire ID is bound
// to the owner and covered by each sealed part's authentication data.
const EXPLICIT_AES: &str = "-aes256";

pub(super) fn explicit_upload(id: &str) -> bool {
    id.strip_prefix('u')
        .and_then(|s| s.strip_suffix(EXPLICIT_AES))
        .is_some_and(|hex| {
            hex.len() == 56
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

fn session(
    db: &Connection,
    id: &str,
    b: &str,
    k: &str,
    owner: Option<&str>,
) -> S3Result<(Option<Mode>, bool)> {
    db.query_row(
        "SELECT algorithm,id FROM uploads WHERE id=? AND bucket=? AND key=?
         AND (?4 IS NULL OR EXISTS(SELECT 1 FROM upload_owners WHERE upload=uploads.id AND principal=?4))",
        params![id, b, k, owner],
        |r| Ok((r.get(0)?,explicit_upload(&r.get::<_,String>(1)?))),
    )
    .optional()
    .map_err(internal)?
    .ok_or_else(|| s3_error!(NoSuchUpload))
}
pub(super) async fn create_multipart_upload(
    store: &Store,
    mut r: S3Request<CreateMultipartUploadInput>,
) -> S3Result<CreateMultipartUploadOutput> {
    let server_side_encryption = store.sse();
    let mut protection = sealed_parts::upload::Protection::parse(store, &r)?;
    let replica = r.extensions.get::<crate::security::Replica>().copied();
    let owner = principal(store, &r)?;
    crate::security::fields::Fields::initiate(&mut r)?;
    representation::unique(&r.headers)?;
    let i = r.input;
    let mode = Mode::select(i.checksum_algorithm.as_ref(), i.checksum_type.as_ref())?;
    let kind = mode.map(Mode::kind);
    if i.acl
        .as_ref()
        .is_some_and(|a| a.as_str() != "bucket-owner-full-control")
        || (protection.arn.is_none() && store.unsupported_sse(i.server_side_encryption.as_ref()))
        || i.ssekms_encryption_context.is_some()
        || i.bucket_key_enabled == Some(true)
        || r.headers
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-grant-"))
    {
        return Err(s3_error!(NotImplemented));
    }
    let class = tiering::requested(i.storage_class.as_ref())?;
    let reserve = store.reserve.clone();
    store
        .run(move |db| {
            bucket(db, &i.bucket)?;
            // Keep the cursor ordered even when all previous uploads were aborted.
            // 'u' sorts after legacy hex IDs, which remain valid across upgrades.
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(write_error)?;
            let explicit = i
                .server_side_encryption
                .as_ref()
                .is_some_and(|s| s.as_str() == "AES256");
            protection.prepare(&tx, &i.bucket, explicit)?;
            if replica.is_some() {
                versions::require_lock(&tx, &i.bucket)?;
                if mode != Some(Mode::Sha256)
                    || server_side_encryption.is_none()
                    || i.server_side_encryption.is_none()
                {
                    return Err(s3_error!(AccessDenied));
                }
            }

            let tags = tags::parse(i.tagging.as_deref())?;
            policy::put_object(
                &tx,
                &i.bucket,
                &i.key,
                &tags,
                policy::Preconditions::staging().encryption(explicit),
            )?;
            reserve.body(&tx, None, 0)?;
            let sequence: i64 = tx
                .query_row(
                    "INSERT INTO upload_sequence(singleton,value) VALUES(1,1)
                 ON CONFLICT(singleton) DO UPDATE SET value=value+1 RETURNING value",
                    [],
                    |r| r.get(0),
                )
                .map_err(write_error)?;
            let id: String = tx
                .query_row(
                    "INSERT INTO uploads
 VALUES(printf('u%016x',?) || lower(hex(randomblob(20))) || ?,?,?,unixepoch(),?,?,?) RETURNING id",
                    params![
                        sequence,
                        if protection.active() {
                            "-enc1"
                        } else if explicit {
                            EXPLICIT_AES
                        } else {
                            ""
                        },
                        i.bucket,
                        i.key,
                        i.content_type,
                        representation::Extra {
                            encoding: representation::encoding(i.content_encoding, false)?,
                            language: i.content_language,
                            expires: i.expires,
                        }
                        .encode(
                            &i.metadata,
                            &i.cache_control,
                            &i.content_disposition
                        )?,
                        mode
                    ],
                    |r| r.get(0),
                )
                .map_err(write_error)?;
            protection.create(&tx, &id)?;
            if let Some(class) = class {
                if controls::get::<bool>(&tx, &i.bucket, "directory")?.is_some() {
                    return Err(s3_error!(InvalidBucketState));
                }
                tiering::stage(&tx, &id, class)?;
            }
            tags::check_new(&tx, &i.bucket, &i.key, &tags)?;
            if !tags.is_empty() {
                tx.execute(
                    "INSERT INTO upload_tags VALUES(?,?)",
                    params![id, serde_json::to_string(&tags).map_err(internal)?],
                )
                .map_err(write_error)?;
            }
            if let Some(name) = owner {
                tx.execute(
                    "INSERT INTO upload_owners(upload,principal) VALUES(?,?)",
                    params![id, name],
                )
                .map_err(write_error)?;
            }
            if let Some(lock) = versions::Lock::headers(
                &tx,
                &i.bucket,
                &i.key,
                i.object_lock_mode,
                i.object_lock_retain_until_date,
                i.object_lock_legal_hold_status,
            )? {
                if let Some(scope) = replica {
                    lock.check_bounded_retention(&tx, &i.bucket, scope.retention_days)?;
                }
                lock.stage(&tx, &i.bucket, &id)?;
            }
            if let Some(limits) = replica.and_then(|r| r.staging) {
                capacity::replay::admit_upload(&tx, &i.bucket, limits)?;
            }
            tx.commit().map_err(write_error)?;
            Ok(CreateMultipartUploadOutput {
                server_side_encryption: protection.algorithm(server_side_encryption),
                sse_customer_algorithm: protection.key().map(|_| "AES256".into()),
                sse_customer_key_md5: protection.customer.map(|v| v.1),
                ssekms_key_id: protection.arn,
                bucket: Some(i.bucket),
                key: Some(i.key),
                upload_id: Some(id),
                checksum_algorithm: i.checksum_algorithm,
                checksum_type: kind,
                ..Default::default()
            })
        })
        .await
}

pub(super) async fn upload_part(
    store: &Store,
    r: S3Request<UploadPartInput>,
) -> S3Result<UploadPartOutput> {
    let server_side_encryption = store.sse();
    let mut protection = sealed_parts::upload::Protection::parse(store, &r)?;
    let reserve = store.reserve.clone();
    let limit = store.multipart_limit;
    let owner = principal(store, &r)?;
    let replay = r.extensions.get::<crate::security::Replica>().copied();
    let number = r.input.part_number;
    if !(1..=10000).contains(&number) {
        return Err(s3_error!(InvalidArgument));
    }
    let id = r.input.upload_id.clone();
    // Reuse PutObject's bounded body decoder and checksum validation.
    let mut input = PutObjectInput::builder()
        .bucket(r.input.bucket.clone())
        .key(r.input.key.clone())
        .build()
        .map_err(internal)?;
    let mut req = r.map_input(|p| {
        input.body = p.body;
        input.content_length = p.content_length;
        input.content_md5 = p.content_md5;
        input.checksum_crc32 = p.checksum_crc32;
        input.checksum_crc64nvme = p.checksum_crc64nvme;
        input.checksum_crc32c = p.checksum_crc32c;
        input.checksum_sha256 = p.checksum_sha256;
        input.checksum_algorithm = p.checksum_algorithm;
        input
    });
    crate::security::fields::Fields::put(&mut req)?;
    let permit = if let Some(n) = req
        .input
        .content_length
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n > LIMIT && n <= store.part_limit)
    {
        let (b, k, upload, actor) = (
            req.input.bucket.clone(),
            req.input.key.clone(),
            id.clone(),
            owner.clone(),
        );
        let space = reserve.clone();
        Some(
            store
                .snapshot(move |db| {
                    let (_, explicit) = session(&db, &upload, &b, &k, actor.as_deref())?;
                    policy::put_object(
                        &db,
                        &b,
                        &k,
                        &tags::staged(&db, &upload)?,
                        policy::Preconditions::staging().encryption(explicit),
                    )?;
                    check_capacity(&db, &upload, number, n, limit)?;
                    space.stage(&db, None, n as u64, true)
                })
                .await?,
        )
    } else {
        None
    };
    let (i, data, etag) = admitted_body(store, req, store.part_limit, false).await?;
    store
        .run(move |db| {
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(write_error)?;
            let (mode, explicit) = session(&tx, &id, &i.bucket, &i.key, owner.as_deref())?;
            protection.check(&tx, &id)?;
            let algorithm = mode.map(Mode::algorithm);
            policy::put_object(
                &tx,
                &i.bucket,
                &i.key,
                &tags::staged(&tx, &id)?,
                policy::Preconditions::staging().encryption(explicit),
            )?;
            let crc = Crc::from_wire(
                i.checksum_crc32.as_deref(),
                i.checksum_crc32c.as_deref(),
                i.checksum_crc64nvme.as_deref(),
            )?;
            let supplied = crc
                .as_ref()
                .map(Crc::algorithm)
                .or(i.checksum_sha256.as_ref().map(|_| "SHA256"));
            if algorithm.is_some() && algorithm != supplied {
                return Err(s3_error!(InvalidRequest));
            }
            let total = check_capacity(&tx, &id, number, data.len(), limit)?;
            if let Some(scope) = replay {
                if let Some(limits) = scope.staging {
                    capacity::replay::admit_part(
                        &tx,
                        &i.bucket,
                        &id,
                        number,
                        data.len() as u64,
                        limits,
                    )?;
                }
                reserve.relay_part(&tx, data.len() as u64, total, permit.as_ref())?;
            } else {
                reserve.publish(&tx, None, data.len() as u64, permit.as_ref())?;
            }
            save_part(&tx, &id, number, &etag, (&crc, &i.checksum_sha256), data)?;
            let row = tx.last_insert_rowid();
            protection.seal(&tx, row)?;
            if !protection.active()
                && server_side_encryption.is_some()
                && controls::explicit_aes(&tx, &i.bucket)?
            {
                sealed_parts::readback(&tx, "upload_parts", row)?;
            }
            tx.commit().map_err(write_error)?;
            Ok(UploadPartOutput {
                server_side_encryption: protection.algorithm(server_side_encryption),
                sse_customer_algorithm: protection.key().map(|_| "AES256".into()),
                sse_customer_key_md5: protection.customer.map(|v| v.1),
                ssekms_key_id: protection.arn,
                e_tag: Some(ETag::Strong(etag)),
                checksum_crc32: i.checksum_crc32,
                checksum_crc64nvme: i.checksum_crc64nvme,
                checksum_crc32c: i.checksum_crc32c,
                checksum_sha256: i.checksum_sha256,
                ..Default::default()
            })
        })
        .await
}

fn check_capacity(
    tx: &Connection,
    id: &str,
    number: i32,
    size: usize,
    limit: i64,
) -> S3Result<u64> {
    let held: i64 = tx
        .query_row(
            "SELECT coalesce(sum(length(data)),0) FROM upload_parts
 WHERE upload=? AND number<>?",
            params![id, number],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if held + size as i64 > limit {
        return Err(s3_error!(EntityTooLarge));
    }
    Ok(held as u64 + size as u64)
}

fn save_part(
    tx: &Connection,
    id: &str,
    number: i32,
    etag: &str,
    (crc, sha): (&Option<Crc>, &Option<String>),
    data: ingest::Body,
) -> S3Result<i64> {
    if data.len() > download::CHUNK {
        let updated = tx.query_row(
            "INSERT OR REPLACE INTO upload_parts VALUES(?,?,unixepoch(),?,?,?,zeroblob(?)) RETURNING updated",
            params![id, number, etag, crc, sha, data.len() as i64],
            |r| r.get(0),
        ).map_err(write_error)?;
        data.fill(tx, "upload_parts")?;
        return Ok(updated);
    }
    let updated = tx
        .query_row(
            "INSERT OR REPLACE INTO upload_parts
 VALUES(?,?,unixepoch(),?,?,?,?) RETURNING updated",
            params![id, number, etag, crc, sha, data.into_memory()?],
            |r| r.get(0),
        )
        .map_err(write_error)?;
    Ok(updated)
}

pub(super) fn copy_range(range: Option<&str>, size: usize) -> S3Result<std::ops::Range<usize>> {
    let Some(range) = range else {
        return Ok(0..size);
    };
    let invalid = || s3_error!(InvalidArgument);
    let (first, last) = range
        .strip_prefix("bytes=")
        .and_then(|r| r.split_once('-'))
        .ok_or_else(invalid)?;
    let parse = |value: &str| {
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        value.parse::<usize>().map_err(|_| invalid())
    };
    let (first, last) = (parse(first)?, parse(last)?);
    if minio_compat() && first <= last && last >= size {
        return Err(s3_error!(InvalidRange));
    }
    if first > last || last >= size {
        return Err(invalid());
    }
    if size <= MIN_PART as usize {
        return Err(s3_error!(InvalidRequest));
    }
    Ok(first..last + 1)
}

pub(super) async fn upload_part_copy(
    store: &Store,
    r: S3Request<UploadPartCopyInput>,
) -> S3Result<UploadPartCopyOutput> {
    let server_side_encryption = store.sse();
    let mut protection = sealed_parts::upload::Protection::parse(store, &r)?;
    let reserve = store.reserve.clone();
    let limit = store.multipart_limit;
    let owner = principal(store, &r)?;
    let i = r.input;
    if !(1..=10000).contains(&i.part_number)
        || r.headers.get_all("x-amz-copy-source").iter().count() != 1
        || r.headers.get_all("x-amz-copy-source-range").iter().count() > 1
    {
        return Err(s3_error!(InvalidArgument));
    }
    if i.request_payer.is_some()
        || r.headers
            .keys()
            .any(|h| h.as_str().starts_with("x-amz-object-lock-"))
    {
        return Err(s3_error!(NotImplemented));
    }
    let source_key = sealed_parts::customer::parse(
        i.copy_source_sse_customer_algorithm.as_deref(),
        i.copy_source_sse_customer_key.as_deref(),
        i.copy_source_sse_customer_key_md5.as_deref(),
    )?
    .map(|v| v.0);
    if source_key.is_some() && !protection.admin {
        return Err(s3_error!(AccessDenied));
    }
    let CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = i.copy_source
    else {
        return Err(s3_error!(NotImplemented));
    };
    let part_limit = store.copy_part_limit;
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let (mode, explicit) = session(&tx, &i.upload_id, &i.bucket, &i.key, owner.as_deref())?;
            protection.check(&tx,&i.upload_id)?;
            let algorithm = mode.map(Mode::algorithm);
            policy::put_object(&tx, &i.bucket, &i.key, &tags::staged(&tx, &i.upload_id)?,policy::Preconditions::staging().encryption(explicit))?;
            let source = copy::resolve(
                &tx,
                &bucket,
                &key,
                version_id.as_deref(),
                download::Conditions {
 guest:None,anonymous: false,
 customer: source_key.clone(),
                    directory:None,
                    event_only: false,
                    lock_info: false,
                    if_match: i.copy_source_if_match,
                    if_none_match: i.copy_source_if_none_match,
                    if_modified_since: i.copy_source_if_modified_since,
                    if_unmodified_since: i.copy_source_if_unmodified_since,
                    part_number: None,
                    version_id: None,
                },
                protection.admin,
            )?;
            let range = copy_range(i.copy_source_range.as_deref(), source.size)?;
            if range.len() > part_limit {
                return Err(s3_error!(EntityTooLarge));
            }
            check_capacity(&tx, &i.upload_id, i.part_number, range.len(), limit)?;
            let admission = if range.len() > LIMIT {
                Some(reserve.stage(&tx, None, range.len() as u64, false)?)
            } else {
                None
            };
            reserve.publish(&tx, None, range.len() as u64, admission.as_ref())?;
            let copy::PartDigest {tag, crc, sha: checksum_sha256} =
                sealed_parts::customer::scope(source_key.as_ref(),||source.verify_part(&tx, &bucket, &key, &range, algorithm))?;
            let updated = tx.query_row(
                "INSERT OR REPLACE INTO upload_parts VALUES(?,?,unixepoch(),?,?,?,zeroblob(?)) RETURNING updated",
                params![i.upload_id, i.part_number, tag, crc, checksum_sha256, range.len() as i64],
                |r| r.get::<_,i64>(0),
            ).map_err(write_error)?;
            sealed_parts::customer::scope(source_key.as_ref(),||source.fill_part(&tx,range,tx.last_insert_rowid()))?;
            let row = tx.last_insert_rowid();
            protection.seal(&tx,row)?;
            if !protection.active() && server_side_encryption.is_some() && controls::explicit_aes(&tx, &i.bucket)? {
                sealed_parts::readback(&tx, "upload_parts", row)?;
            }
            #[cfg(test)]
            crate::recovery::interrupt("part-copy");
            tx.commit().map_err(write_error)?;
            let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) = Crc::fields(crc);
            Ok(UploadPartCopyOutput {
                server_side_encryption: protection.algorithm(server_side_encryption),
                sse_customer_algorithm:protection.key().map(|_|"AES256".into()),
                sse_customer_key_md5:protection.customer.map(|v|v.1),
                ssekms_key_id:protection.arn,
                copy_source_version_id: source.version.map(|v| v.id),
                copy_part_result: Some(CopyPartResult {
                    e_tag: Some(ETag::Strong(tag)),
                    last_modified: Some(time(updated)),
                    checksum_crc32,
                    checksum_crc32c,
                    checksum_crc64nvme,
                    checksum_sha256,
                    ..Default::default()
                }),
                ..Default::default()
            })
        })
        .await
}

pub(super) async fn abort_multipart_upload(
    store: &Store,
    r: S3Request<AbortMultipartUploadInput>,
) -> S3Result<AbortMultipartUploadOutput> {
    let owner = principal(store, &r)?;
    let i = r.input;
    if i.if_match_initiated_time.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            session(&tx, &i.upload_id, &i.bucket, &i.key, owner.as_deref())?;
            policy::check(&tx, &i.bucket, &i.key, "s3:AbortMultipartUpload")?;
            tx.execute("DELETE FROM uploads WHERE id=?", [&i.upload_id])
                .map_err(write_error)?;
            tx.commit().map_err(write_error)?;
            Ok(Default::default())
        })
        .await
}

pub(super) async fn list_parts(
    store: &Store,
    r: S3Request<ListPartsInput>,
) -> S3Result<ListPartsOutput> {
    let owner = principal(store, &r)?;
    let i = r.input;
    let marker = i.part_number_marker.unwrap_or(0);
    let max = i.max_parts.unwrap_or(1000).min(1000);
    if max < 0 || marker < 0 {
        return Err(s3_error!(InvalidArgument));
    }
    store
        .run(move |db| {
            let (mode, _) = session(db, &i.upload_id, &i.bucket, &i.key, owner.as_deref())?;
            policy::check(db, &i.bucket, &i.key, "s3:ListMultipartUploadParts")?;
            let algorithm = mode.map(Mode::algorithm);
            let mut query = db
                .prepare(
                    "SELECT number,updated,etag,length(data),crc32,sha256 FROM upload_parts
            WHERE upload=? AND number>? ORDER BY number LIMIT ?",
                )
                .map_err(internal)?;
            let mut parts = query
                .query_map(params![i.upload_id, marker, max + 1], |r| {
                    let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) =
                        Crc::fields(r.get(4)?);
                    Ok(Part {
                        part_number: Some(r.get(0)?),
                        last_modified: Some(time(r.get(1)?)),
                        e_tag: Some(ETag::Strong(r.get(2)?)),
                        size: Some(r.get(3)?),
                        checksum_crc32,
                        checksum_crc32c,
                        checksum_crc64nvme,
                        checksum_sha256: r.get(5)?,
                        ..Default::default()
                    })
                })
                .map_err(internal)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(internal)?;
            let more = max > 0 && parts.len() > max as usize;
            parts.truncate(max as usize);
            Ok(ListPartsOutput {
                owner: Some(controls::private_acl(db)?.0),
                storage_class: Some(StorageClass::from_static(
                    tiering::staged(db, &i.upload_id)?.unwrap_or("STANDARD"),
                )),
                bucket: Some(i.bucket),
                key: Some(i.key),
                upload_id: Some(i.upload_id),
                part_number_marker: Some(marker),
                next_part_number_marker: parts.last().filter(|_| more).and_then(|p| p.part_number),
                max_parts: Some(max),
                is_truncated: Some(more),
                parts: Some(parts),
                checksum_type: mode.map(Mode::kind),
                checksum_algorithm: algorithm.map(ChecksumAlgorithm::from_static),
                ..Default::default()
            })
        })
        .await
}

pub(super) async fn list_multipart_uploads(
    store: &Store,
    r: S3Request<ListMultipartUploadsInput>,
) -> S3Result<ListMultipartUploadsOutput> {
    let owner = principal(store, &r)?;
    let i = r.input;
    let encode = list_encoder(i.encoding_type.as_ref())?;
    let max = i.max_uploads.unwrap_or(1000).min(1000);
    if max < 0 {
        return Err(s3_error!(InvalidArgument));
    }
    store
        .snapshot(move |db| {
            bucket(&db, &i.bucket)?;
            let prefix = i.prefix.as_deref().unwrap_or("");
            // A bare key marker skips all uploads for that key. An empty ID
            // starts before every real upload at the prefix itself.
            let (key, id) = match i.key_marker.as_deref() {
                Some(marker) if marker >= prefix => (marker, i.upload_id_marker.as_deref()),
                _ => (prefix, Some("")),
            };
            let canonical = controls::private_acl(&db)?.0;
            // Scope rows before grouping. A hidden upload must not leak through
            // a prefix, a continuation marker or the truncation flag.
            let mut query = db.prepare(
                "SELECT key,id,created,algorithm FROM uploads
                 WHERE bucket=?1 AND (key,id)>(?2,?3)
                 AND (?4 IS NULL OR EXISTS(SELECT 1 FROM upload_owners WHERE upload=uploads.id AND principal=?4))
                 ORDER BY key,id",
            ).map_err(internal)?;
            let mut rows = query.query(params![i.bucket, key, id, owner]).map_err(internal)?;
            let mut items = Vec::new();
            let mut groups = Vec::new();
            let mut last = String::new();
            let mut last_id = None;
            let mut more = false;
            while max > 0 && let Some(row) = rows.next().map_err(internal)? {
                let name: String = row.get(0).map_err(internal)?;
                let Some(tail) = name.strip_prefix(prefix) else { break; };
                let group = i.delimiter.as_deref().filter(|d| !d.is_empty())
                    .and_then(|d| tail.find(d).map(|n| &name[..prefix.len() + n + d.len()]));
                if group.is_some_and(|g| g == last || g <= i.key_marker.as_deref().unwrap_or("")) {
                    continue;
                }
                if items.len() + groups.len() == max as usize {
                    more = true;
                    break;
                }
                if let Some(g) = group {
                    last = g.to_owned();
                    last_id = None;
                    groups.push(CommonPrefix { prefix: Some(encode(g)) });
                    continue;
                }
                let mode: Option<Mode> = row.get(3).map_err(internal)?;
                last = name;
                let id: String = row.get(1).map_err(internal)?;
                let class = tiering::staged(&db, &id)?.unwrap_or("STANDARD");
                last_id = Some(id);
                items.push(MultipartUpload {
                    key: Some(encode(&last)),
                    upload_id: last_id.clone(),
                    owner: Some(canonical.clone()),
                    storage_class: Some(StorageClass::from_static(class)),
                    initiated: Some(time(row.get(2).map_err(internal)?)),
                    checksum_type: mode.map(Mode::kind),
                    checksum_algorithm: mode.map(|m| ChecksumAlgorithm::from_static(m.algorithm())),
                    ..Default::default()
                });
            }
            Ok(ListMultipartUploadsOutput {
                bucket: Some(i.bucket),
                prefix: i.prefix.as_deref().map(encode),
                delimiter: i.delimiter.as_deref().map(encode),
                key_marker: i.key_marker.as_deref().map(encode),
                upload_id_marker: i.upload_id_marker,
                next_key_marker: more.then(|| encode(&last)),
                next_upload_id_marker: if more { last_id } else { None },
                common_prefixes: Some(groups),
                encoding_type: i.encoding_type,
                max_uploads: Some(max),
                is_truncated: Some(more),
                uploads: Some(items),
                ..Default::default()
            })
        })
        .await
}

// Stored part ETags are raw lowercase MD5 hex. Derive the composite before
// allocating the object so an ETag update cannot rewrite the assembled BLOB.
// The copy loop still checks each part against the requested ETag.
pub(super) fn part_digest(tag: &str) -> S3Result<[u8; 16]> {
    if tag.len() != 32 || !tag.is_ascii() {
        return Err(s3_error!(BadDigest));
    }
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&tag[2 * i..2 * i + 2], 16).map_err(|_| s3_error!(BadDigest))?;
    }
    Ok(bytes)
}

// An administrator retry can acknowledge an unchanged, live multipart upload.
// The foreign keys remove this evidence on overwrite. Never assemble a new body.
fn replay(
    db: &Connection,
    i: &CompleteMultipartUploadInput,
    parts: &[CompletedPart],
) -> S3Result<CompleteMultipartUploadOutput> {
    let missing = || s3_error!(NoSuchUpload);
    if i.upload_id.ends_with("-enc1")
        || i.if_match.is_some()
        || i.if_none_match.is_some()
        || versions::enabled(db, &i.bucket)?
    {
        return Err(missing());
    }
    let mut stmt = db
        .prepare(
            "SELECT c.number,c.etag,p.crc32,p.sha256 FROM completed_parts c
 JOIN object_parts p ON p.bucket=c.bucket AND p.key=c.live AND p.number=c.number
 WHERE c.upload=? AND c.bucket=? AND c.live=? ORDER BY c.number",
        )
        .map_err(internal)?;
    let mut rows = stmt
        .query(params![i.upload_id, i.bucket, i.key])
        .map_err(internal)?;
    for part in parts {
        let row = rows.next().map_err(internal)?.ok_or_else(missing)?;
        let crc: Option<Crc> = row.get(2).map_err(internal)?;
        let sha: Option<String> = row.get(3).map_err(internal)?;
        if part.part_number != Some(row.get(0).map_err(internal)?)
            || part.e_tag != Some(ETag::Strong(row.get(1).map_err(internal)?))
            || part.checksum_sha1.is_some()
            || part.checksum_sha256.is_some() && part.checksum_sha256 != sha
            || Crc::from_wire(
                part.checksum_crc32.as_deref(),
                part.checksum_crc32c.as_deref(),
                part.checksum_crc64nvme.as_deref(),
            )?
            .is_some_and(|v| Some(v) != crc)
        {
            return Err(missing());
        }
    }
    if rows.next().map_err(internal)?.is_some() {
        return Err(missing());
    }
    policy::read(db, &i.bucket, &i.key, None)?;
    policy::put_object(
        db,
        &i.bucket,
        &i.key,
        &tags::load(db, &i.bucket, &i.key, None)?,
        policy::Preconditions::staging().encryption(explicit_upload(&i.upload_id)),
    )?;
    let (etag,size,crc,sha)=db.query_row("SELECT etag,length(data),crc32,sha256 FROM objects LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=? AND key=?",params![i.bucket,i.key],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,Option<Crc>>(2)?,r.get::<_,Option<String>>(3)?))).map_err(internal)?;
    let kind = (crc.is_some() || sha.is_some())
        .then(|| stored_checksum_type(crc.as_ref(), sha.as_deref()));
    if i.mpu_object_size.is_some_and(|s| s != size)
        || i.checksum_type.is_some() && i.checksum_type != kind
        || i.checksum_sha256.is_some() && i.checksum_sha256 != sha
        || Crc::from_wire(
            i.checksum_crc32.as_deref(),
            i.checksum_crc32c.as_deref(),
            i.checksum_crc64nvme.as_deref(),
        )?
        .is_some_and(|v| Some(v) != crc)
    {
        return Err(missing());
    }
    let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) = Crc::fields(crc);
    Ok(CompleteMultipartUploadOutput {
        bucket: Some(i.bucket.clone()),
        key: Some(i.key.clone()),
        e_tag: Some(ETag::Strong(etag)),
        checksum_type: kind,
        checksum_sha256: sha,
        checksum_crc32,
        checksum_crc32c,
        checksum_crc64nvme,
        ..Default::default()
    })
}

pub(super) async fn complete_multipart_upload(
    store: &Store,
    r: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<CompleteMultipartUploadOutput> {
    let server_side_encryption = store.sse();
    let mut protection = sealed_parts::upload::Protection::parse(store, &r)?;
    let reserve = store.reserve.clone();
    let tier_restore = external_tier::token(&r, "x-amz-cutie-tier-restore")?;
    let limit = store.multipart_limit;
    let replica = r.extensions.get::<crate::security::Replica>().copied();
    let owner = principal(store, &r)?;
    let mut i = r.input;
    if r.headers.keys().any(|h| {
        h.as_str().starts_with("x-amz-checksum-") && r.headers.get_all(h).iter().count() > 1
    }) {
        return Err(s3_error!(InvalidRequest));
    }
    if r.headers.keys().any(|h| {
        h.as_str().starts_with("x-amz-checksum-")
            && !matches!(
                h.as_str(),
                "x-amz-checksum-crc32"
                    | "x-amz-checksum-crc32c"
                    | "x-amz-checksum-crc64nvme"
                    | "x-amz-checksum-sha256"
                    | "x-amz-checksum-type"
            )
    }) {
        return Err(s3_error!(NotImplemented));
    }
    let parts = i
        .multipart_upload
        .take()
        .and_then(|m| m.parts)
        .filter(|p| !p.is_empty() && p.len() <= 10000)
        .ok_or_else(|| s3_error!(MalformedXML))?;
    #[cfg(test)]
    let db_key = store.key.clone();
    use std::time::Instant;
    let start = Instant::now();
    let ((output, phases), deferred) = store
        .run_completion(move |db, checkpoint| {
            let acquired = Instant::now();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(write_error)?;
            let (mode, explicit) = match session(&tx, &i.upload_id, &i.bucket, &i.key, owner.as_deref()){
             Err(e) if minio_compat() && owner.is_none() && replica.is_none() && tier_restore.is_none() && protection.customer.is_none() && protection.arn.is_none() && e.code()==&s3s::S3ErrorCode::NoSuchUpload =>{
             let mut output=replay(&tx,&i,&parts)?;
             output.server_side_encryption=server_side_encryption;
             return Ok((output,serde_json::json!({"retry":true})));
             }
             r=>r?,
            };
            protection.check(&tx,&i.upload_id)?;
            let algorithm = mode.map(Mode::algorithm);
            let staged_tags = tags::staged(&tx, &i.upload_id)?;
            policy::put_object(&tx, &i.bucket, &i.key, &staged_tags,policy::Preconditions::new(i.if_match.as_ref(),i.if_none_match.as_ref()).encryption(explicit))?;
            check_write(&tx, &i.bucket, &i.key, i.if_match, i.if_none_match)?;
            let mut total = 0i64;
            let mut previous = 0;
            let count = parts.len();
            let mut layout = Vec::new();
            tags::check_new(&tx,&i.bucket,&i.key,&staged_tags)?;
            let lock = versions::Lock::staged(&tx, &i.upload_id)?;
            if let Some(scope) = replica {
                versions::require_lock(&tx, &i.bucket)?;
                if mode != Some(Mode::Sha256) || !explicit || server_side_encryption.is_none() {
                    return Err(s3_error!(AccessDenied));
                }
                if let Some(value) = &lock {
                    value.check_bounded_retention(&tx, &i.bucket, scope.retention_days)?;
                }
            }
            if let Some(staged) = &lock {
                if staged.hold {
                    policy::check(&tx, &i.bucket, &i.key, "s3:PutObjectLegalHold")?;
                }
                if staged.mode.is_some() {
                    policy::check(&tx, &i.bucket, &i.key, "s3:PutObjectRetention")?;
                }
            }
            let mut tags = Md5::new();
            for (idx, p) in parts.iter().enumerate() {
                let number = p.part_number.ok_or_else(|| s3_error!(InvalidPart))?;
                if number <= previous || (algorithm.is_some() && number != idx as i32 + 1) {
                    return Err(s3_error!(InvalidPartOrder));
                }
                previous = number;
                let (tag, size, crc, sha, part_row) = tx
                    .query_row(
                        "SELECT etag,length(data),crc32,sha256,rowid FROM upload_parts
 WHERE upload=? AND number=?",
                        params![i.upload_id, number],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, Option<Crc>>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, i64>(4)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(internal)?
                    .ok_or_else(|| s3_error!(InvalidPart))?;
                tags.update(part_digest(&tag)?);
                if p.e_tag.as_ref() != Some(&ETag::Strong(tag))
                    || (p.checksum_crc32.is_some()
                        || p.checksum_crc32c.is_some()
                        || p.checksum_crc64nvme.is_some())
                        && Crc::from_wire(
                            p.checksum_crc32.as_deref(),
                            p.checksum_crc32c.as_deref(),
                            p.checksum_crc64nvme.as_deref(),
                        )
                        .map_err(|_| s3_error!(InvalidPart))?
                            != crc
                    || (p.checksum_sha256.is_some() && p.checksum_sha256 != sha)
                {
                    return Err(s3_error!(InvalidPart));
                }
                if p.checksum_sha1.is_some()
                    || p.checksum_md5.is_some()
                    || p.checksum_sha512.is_some()
                    || p.checksum_xxhash128.is_some()
                    || p.checksum_xxhash3.is_some()
                    || p.checksum_xxhash64.is_some()
                {
                    return Err(s3_error!(NotImplemented));
                }
                if idx + 1 < count && size < MIN_PART {
                    return Err(s3_error!(EntityTooSmall));
                }
                layout.push((number, total, size, crc, sha, part_row));
                total += size;
            }
            // Clients such as the CLI can use UploadPartCopy without a checksum
            // declaration. Preserve their original numbering and generate a full
            // checksum only when no client part digests would be displaced.
            let generate = mode.is_none()
                && layout
                    .iter()
                    .all(|(_, _, _, crc, sha, _)| crc.is_none() && sha.is_none());
            let mode = if generate { Some(Mode::Nvme) } else { mode };
            let kind = mode.map(Mode::kind);
            if i.checksum_type
                .as_ref()
                .is_some_and(|t| Some(t) != kind.as_ref())
            {
                return Err(s3_error!(InvalidRequest));
            }
            if total > limit {
                return Err(s3_error!(EntityTooLarge));
            }
            if i.mpu_object_size.is_some_and(|expected| expected != total) {
                return Err(s3_error!(InvalidRequest));
            }

            reserve.body(&tx, Some(&i.bucket), total as u64)?;
            let tag = format!("{:x}-{count}", tags.finalize());
            let validated = Instant::now();
            // No reader can see the placeholder or a partially assembled object.
            tx.execute(
                "INSERT OR REPLACE INTO objects(bucket,key,updated,etag,mime,metadata,data)
              VALUES(?3,?4,unixepoch(),?1,(SELECT mime FROM uploads WHERE id=?2),(SELECT metadata FROM uploads WHERE id=?2),zeroblob(0))",
                params![tag, i.upload_id,i.bucket,i.key],
            )
            .map_err(write_error)?;
            let rowid = size_object(&tx,total as usize)?;
            let allocated = Instant::now();
            let mut checksums = Vec::new();
            let mut whole = mode
                .filter(|m| m.full())
                .and_then(|m| crc::Stream::new(m.algorithm()));
            {
                let mut blob = tx
                    .blob_open("main", "objects", "data", rowid, false)
                    .map_err(write_error)?;
                let mut offset = 0;
                // Recheck staged bytes against the stored digests even when the
                // completion request supplies only ETags. Roll back on any mismatch.
                let mut buf = vec![0; 256 * 1024];
                for (part, (_, _, size, crc, sha, part_row)) in parts.into_iter().zip(&mut layout) {
                    let input = sealed_parts::customer::scope(protection.key(),||sealed_parts::Reader::open(&tx, "upload_parts", *part_row))
                        .map_err(internal)?;
                    let mut md5 = Md5::new();
                    let mut crc_hash = if generate {
                        crc::Stream::new("CRC64NVME")
                    } else {
                        crc.as_ref().and_then(|c| crc::Stream::new(c.algorithm()))
                    };
                    let mut sha_hash = sha2::Sha256::new();
                    let mut pos = 0;
                    while pos < *size as usize {
                        let n = buf.len().min(*size as usize - pos);
                        let chunk = &mut buf[..n];
                        input.read_at_exact(chunk, pos).map_err(internal)?;
                        md5.update(&*chunk);
                        if let Some(hash) = &mut crc_hash {
                            hash.update(chunk);
                        }
                        if let Some(hash) = &mut whole {
                            hash.update(chunk);
                        }
                        if sha.is_some() {
                            sha_hash.update(&*chunk);
                        }
                        blob.write_at(chunk, offset).map_err(write_error)?;
                        pos += n;
                        offset += n;
                    }
                    let md5 = md5.finalize();
                    let sha_bytes = sha_hash.finalize();
                    let computed = crc_hash.map(crc::Stream::finish);
                    if generate {
                        *crc = computed;
                    } else if computed != *crc {
                        return Err(s3_error!(BadDigest));
                    }
                    if part.e_tag != Some(ETag::Strong(format!("{md5:x}")))
                        || sha
                            .as_ref()
                            .is_some_and(|s| *s != STANDARD.encode(sha_bytes))
                    {
                        return Err(s3_error!(BadDigest));
                    }
                    match mode {
                        Some(Mode::Sha256) if sha.is_some() && crc.is_none() => {
                            checksums.extend(sha_bytes)
                        }
                        Some(m)
                            if sha.is_none()
                                && crc.as_ref().map(Crc::algorithm) == Some(m.algorithm()) =>
                        {
                            if !m.full() {
                                let value = match crc {
                                    Some(Crc::Crc32(s) | Crc::Castagnoli(s)) => s,
                                    _ => return Err(s3_error!(BadDigest)),
                                };
                                checksums.extend(
                                    STANDARD.decode(value).map_err(|_| s3_error!(BadDigest))?,
                                );
                            }
                        }
                        None => {}
                        _ => return Err(s3_error!(BadDigest)),
                    }
                    #[cfg(test)]
                    if offset < total as usize {
                        crate::recovery::interrupt("mid-copy");
                    }
                }
                blob.close().map_err(write_error)?;
            }
            let crc = match mode {
                Some(Mode::Crc32) => Some(Crc::Crc32(format!(
                    "{}-{count}",
                    STANDARD.encode(crc32fast::hash(&checksums).to_be_bytes())
                ))),
                Some(Mode::Castagnoli) => Some(Crc::Castagnoli(format!(
                    "{}-{count}",
                    crc::castagnoli(&checksums)
                ))),
                _ => whole.map(crc::Stream::finish),
            };
            let sha = (mode == Some(Mode::Sha256)).then(|| {
                format!(
                    "{}-{count}",
                    STANDARD.encode(sha2::Sha256::digest(&checksums))
                )
            });
            if ((i.checksum_crc32.is_some()
                || i.checksum_crc32c.is_some()
                || i.checksum_crc64nvme.is_some())
                && Crc::from_wire(
                    i.checksum_crc32.as_deref(),
                    i.checksum_crc32c.as_deref(),
                    i.checksum_crc64nvme.as_deref(),
                )? != crc)
                || (i.checksum_sha256.is_some() && i.checksum_sha256 != sha)
            {
                return Err(s3_error!(BadDigest));
            }
            let assembled = Instant::now();
            if mode.is_some() {
                tx.execute(
                    "INSERT INTO object_checksums(bucket,key,crc32,sha256)
 VALUES(?,?,?,?)",
                    params![i.bucket, i.key, crc, sha],
                )
                .map_err(write_error)?;
            }
            for (number, start, size, crc, sha, _) in layout {
                tx.execute(
                    "INSERT INTO object_parts(bucket,key,number,start,size,crc32,sha256)
                    VALUES(?,?,?,?,?,?,?)",
                    params![i.bucket, i.key, number, start, size, crc, sha],
                )
                .map_err(write_error)?;
            }
            let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) = Crc::fields(crc);
            let indexed = Instant::now();
            let version_id = versions::record(&tx, &i.bucket, &i.key, lock)?;
            external_tier::finish(&tx,&i.bucket,&i.key,version_id.as_deref(),tier_restore.as_deref())?;
            if protection.active() {
                if controls::default_kms(&tx,&i.bucket)?.is_some_and(|arn| Some(&arn)!=protection.arn.as_ref()) {return Err(s3_error!(AccessDenied));}
                sealed_parts::kms::finish(&tx,&i.bucket,&i.key,protection.arn.clone(),protection.admin,protection.key().is_some())?;
                if let Some(key)=protection.key(){
                    if !controls::customer_keys(&tx,&i.bucket)? {return Err(s3_error!(AccessDenied));}
                    sealed_parts::customer::protect(&tx,&i.bucket,&i.key,key)?;
                }
            }
            if let Some(class) = tiering::staged(&tx, &i.upload_id)? {
                tiering::assign(&tx, &i.bucket, &i.key, version_id.as_deref(), class)?;
            }
            // Bind only the selected parts, before staged rows are removed.
            // The reference follows the completed version, including a later
            // unversioned-to-null-version transition.
            let inserted = tx
                .execute(
                    "INSERT INTO completed_parts(upload,number,bucket,live,seq,etag)
                 SELECT ?1,p.number,p.bucket,CASE WHEN ?4 IS NULL THEN p.key END,h.seq,u.etag
                 FROM object_parts p JOIN upload_parts u ON u.upload=?1 AND u.number=p.number
                 LEFT JOIN history h ON h.bucket=p.bucket AND h.key=p.key AND h.id=?4
                 WHERE p.bucket=?2 AND p.key=?3",
                    params![i.upload_id, i.bucket, i.key, version_id],
                )
                .map_err(write_error)?;
            if inserted != count {
                return Err(s3_error!(InternalError));
            }
            #[cfg(test)]
            crate::recovery::external::mirror(
                &tx,
                db_key.as_ref(),
                version_id.as_deref(),
                &i.bucket,
                &i.key,
            )
            .map_err(internal)?;
            tags::save(&tx, &i.bucket, &i.key, version_id.as_deref(), &staged_tags)?;
            notifications::emit(
                &tx,
                &i.bucket,
                &i.key,
                version_id.as_deref(),
                "ObjectCreated:CompleteMultipartUpload",
            )?;
            let recorded = Instant::now();
            tx.execute("DELETE FROM uploads WHERE id=?", [i.upload_id])
                .map_err(write_error)?;
            #[cfg(test)]
            crate::recovery::interrupt("before-commit");
            let cleaned = Instant::now();
            checkpoint.commit(tx, total)?;
            let committed = Instant::now();
            #[cfg(test)]
            crate::recovery::interrupt("after-commit");
            let phases = serde_json::json!({
                "queue":(acquired-start).as_millis(),
                "validation":(validated-acquired).as_millis(),
                "allocation":(allocated-validated).as_millis(),
                "assembly":(assembled-allocated).as_millis(),
                "index":(indexed-assembled).as_millis(),
                "history":(recorded-indexed).as_millis(),
                "cleanup":(cleaned-recorded).as_millis(),
                "commit":(committed-cleaned).as_millis(),
                "total":(committed-start).as_millis(),
            });
            Ok((
                CompleteMultipartUploadOutput {
                server_side_encryption: protection.algorithm(server_side_encryption),
                ssekms_key_id:protection.arn,
                version_id:write_version(version_id),
                    bucket: Some(i.bucket),
                    key: Some(i.key),
                    e_tag: Some(ETag::Strong(tag)),
                    checksum_crc32,
                    checksum_crc32c,
                    checksum_crc64nvme,
                    checksum_sha256: sha,
                    checksum_type: kind,
                    ..Default::default()
                },
                phases,
            ))
        })
        .await?;
    let _ = crate::audit::CURRENT.try_with(|event| event.multipart(phases, deferred));
    Ok(output)
}
