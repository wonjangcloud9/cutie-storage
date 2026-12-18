//! An annotation belongs to either a live, unversioned row or a history
//! sequence. Each reference cascades from its parent, never a replacement.
use super::*;
use crate::security::Principal;
use sha2::Sha256;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS annotations(
 bucket TEXT NOT NULL,key TEXT NOT NULL,version TEXT NOT NULL,name TEXT NOT NULL,
 live TEXT,seq INTEGER REFERENCES history(seq) ON DELETE CASCADE,
 payload TEXT NOT NULL, etag TEXT NOT NULL,modified INTEGER NOT NULL,
 algorithm TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(bucket,key,version,name),
 FOREIGN KEY(live,key) REFERENCES objects(bucket,key) ON DELETE CASCADE,
 CHECK((version='' AND live IS NOT NULL AND live=bucket AND seq IS NULL)
 OR (version<>'' AND live IS NULL AND seq IS NOT NULL)));
CREATE INDEX IF NOT EXISTS annotations_live ON annotations(live,key);
CREATE INDEX IF NOT EXISTS annotations_seq ON annotations(seq);";

pub(super) fn error(code: &'static str, status: hyper::StatusCode) -> S3Error {
    let mut e = S3Error::new(s3s::S3ErrorCode::Custom(code.into()));
    e.set_status_code(status);
    e
}

pub(super) fn validate(name: &str, prefix: bool) -> S3Result<()> {
    use hyper::StatusCode;
    if name.len() > 512 {
        return Err(error(
            if prefix {
                "InvalidPrefix"
            } else {
                "AnnotationNameTooLong"
            },
            StatusCode::BAD_REQUEST,
        ));
    }
    let lower = name.to_ascii_lowercase();
    if (!prefix && name.is_empty())
        || lower.starts_with("aws")
        || lower.starts_with("s3")
        || !name
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || "_.-".contains(c))
    {
        return Err(error(
            if prefix {
                "InvalidPrefix"
            } else {
                "InvalidAnnotationName"
            },
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(())
}

pub(super) fn options<T>(r: &S3Request<T>, version: Option<&str>, payer: bool) -> S3Result<()> {
    if version.is_some()
        && r.extensions.get::<crate::security::Replica>().is_none()
        && matches!(r.extensions.get::<Principal>(), Some(Principal::User(_)))
    {
        return Err(s3_error!(AccessDenied));
    }
    if payer
        || r.headers.contains_key("x-amz-bypass-governance-retention")
        || r.headers.get_all("x-amz-object-if-match").iter().count() > 1
        || [
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
        ]
        .iter()
        .any(|h| r.headers.contains_key(*h))
    {
        return Err(s3_error!(NotImplemented));
    }
    Ok(())
}

struct Parent {
    id: String,
    seq: Option<i64>,
}
impl Parent {
    fn response_id(&self) -> Option<String> {
        self.seq.map(|_| self.id.clone())
    }
}

fn parent(
    db: &Connection,
    b: &str,
    k: &str,
    id: Option<&str>,
    write: bool,
    condition: Option<&str>,
) -> S3Result<Parent> {
    if write {
        policy::write(db, b, k, "s3:PutObject", &vec![])?;
    }
    policy::read(db, b, k, id)?;
    let version = tags::target(db, b, k, id)?;
    if write
        && version
            .as_ref()
            .and_then(|v| v.lock.as_ref())
            .is_some_and(|l| l.hold || l.until.is_some_and(|t| t > versions::now()))
    {
        return Err(s3_error!(AccessDenied));
    }
    if let Some(expected) = condition {
        let tag: String = match &version {
            Some(v) => db.query_row("SELECT etag FROM history WHERE seq=?", [v.seq], |r| {
                r.get(0)
            }),
            None => db.query_row(
                "SELECT etag FROM objects WHERE bucket=? AND key=?",
                [b, k],
                |r| r.get(0),
            ),
        }
        .map_err(internal)?;
        if expected != tag && expected != format!("\"{tag}\"") {
            return Err(s3_error!(PreconditionFailed));
        }
    }
    Ok(Parent {
        seq: version.as_ref().map(|v| v.seq),
        id: version.map(|v| v.id).unwrap_or_default(),
    })
}

pub(super) fn copy(
    db: &Connection,
    source: (&str, &str, Option<&str>),
    target: (&str, &str, Option<&str>),
    include: bool,
) -> S3Result<()> {
    let (b, k, id) = target;
    if source == target {
        if !include {
            db.execute(
                "DELETE FROM annotations WHERE bucket=? AND key=? AND version=?",
                params![b, k, id.unwrap_or("")],
            )
            .map_err(write_error)?;
        }
        return Ok(());
    }
    if include {
        let (sb, sk, sid) = source;
        // Materializing INSERT ... SELECT from the same table can spool up
        // to 1,000 MiB of payloads. Keep only the parent rowids in memory.
        let mut stmt = db
            .prepare(
                "SELECT rowid FROM annotations
             WHERE bucket=? AND key=? AND version=? LIMIT 1001",
            )
            .map_err(internal)?;
        let rows = stmt
            .query_map(params![sb, sk, sid.unwrap_or("")], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(internal)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(internal)?;
        if rows.len() > 1000 {
            return Err(s3_error!(InternalError));
        }
        if rows.is_empty() {
            return Ok(());
        }
        let seq = if let Some(id) = id {
            Some(
                db.query_row(
                    "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
                    params![b, k, id],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(internal)?,
            )
        } else {
            None
        };
        let mut read = db
            .prepare(
                "SELECT name,payload,etag,modified,algorithm,digest
             FROM annotations WHERE rowid=?",
            )
            .map_err(internal)?;
        let mut insert = db
            .prepare("INSERT INTO annotations VALUES(?,?,?,?,?,?,?,?,?,?,?)")
            .map_err(write_error)?;
        for rowid in rows {
            let (name, payload, tag, modified, alg, checksum): (
                String,
                String,
                String,
                i64,
                String,
                String,
            ) = read
                .query_row([rowid], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })
                .map_err(internal)?;
            if !valid_body(payload.as_bytes(), &tag, &alg, &checksum) {
                return Err(s3_error!(BadDigest));
            }
            insert
                .execute(params![
                    b,
                    k,
                    id.unwrap_or(""),
                    name,
                    id.is_none().then_some(b),
                    seq,
                    payload,
                    tag,
                    modified,
                    alg,
                    checksum
                ])
                .map_err(write_error)?;
        }
    }
    Ok(())
}

pub(super) fn digest(algorithm: &str, bytes: &[u8]) -> S3Result<String> {
    match algorithm {
        "CRC32" => Ok(STANDARD.encode(crc32fast::hash(bytes).to_be_bytes())),
        "CRC32C" => Ok(crc::castagnoli(bytes)),
        "CRC64NVME" => Ok(crc::nvme(bytes)),
        "SHA256" => Ok(STANDARD.encode(Sha256::digest(bytes))),
        _ => Err(s3_error!(NotImplemented)),
    }
}

pub(super) async fn put(
    store: &Store,
    mut r: S3Request<PutObjectAnnotationInput>,
) -> S3Result<PutObjectAnnotationOutput> {
    options(
        &r,
        r.input.version_id.as_deref(),
        r.input.request_payer.is_some(),
    )?;
    validate(&r.input.annotation_name, false)?;
    let name = std::mem::take(&mut r.input.annotation_name);
    let version = r.input.version_id.take();
    let condition = r.input.object_if_match.take();
    let mut input = PutObjectInput::builder()
        .bucket(r.input.bucket.clone())
        .key(r.input.key.clone())
        .build()
        .map_err(internal)?;
    input.content_encoding = r
        .headers
        .get("content-encoding")
        .map(|v| v.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| s3_error!(InvalidRequest))?;
    let req = r.map_input(|i| {
        input.body = i.annotation_payload;
        input.checksum_crc32 = i.checksum_crc32;
        input.checksum_crc32c = i.checksum_crc32c;
        input.checksum_crc64nvme = i.checksum_crc64nvme;
        input.checksum_sha256 = i.checksum_sha256;
        input.content_md5 = i.content_md5;
        input
    });
    let (i, data, tag) = bounded_body(store, req, 1024 * 1024, false).await?;
    let data = data.into_memory()?;
    if data.is_empty() {
        return Err(s3_error!(InvalidRequest));
    }
    let payload = String::from_utf8(data).map_err(|_| {
        error(
            "UnsupportedMediaType",
            hyper::StatusCode::UNSUPPORTED_MEDIA_TYPE,
        )
    })?;
    let bytes = payload.as_bytes();
    let algorithm = if i.checksum_sha256.is_some() {
        "SHA256"
    } else if i.checksum_crc32c.is_some() {
        "CRC32C"
    } else if i.checksum_crc64nvme.is_some() {
        "CRC64NVME"
    } else {
        "CRC32"
    };
    let checksum = digest(algorithm, bytes)?;
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let (b, k, n) = (&i.bucket, &i.key, &name);
            let p = parent(&tx, b, k, version.as_deref(), true, condition.as_deref())?;
            let count: i64 = tx
                .query_row(
                    "SELECT count(*) FROM annotations
            WHERE bucket=? AND key=? AND version=? AND name<>?",
                    params![b, k, p.id, n],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            if count >= 1000 {
                return Err(error(
                    "AnnotationLimitExceeded",
                    hyper::StatusCode::BAD_REQUEST,
                ));
            }
            tx.execute(
                "INSERT OR REPLACE INTO annotations VALUES(?,?,?,?,?,?,?,?,unixepoch(),?,?)",
                params![
                    b,
                    k,
                    p.id,
                    n,
                    p.seq.is_none().then_some(b),
                    p.seq,
                    payload,
                    tag,
                    algorithm,
                    checksum
                ],
            )
            .map_err(write_error)?;
            tx.commit().map_err(write_error)?;
            Ok(PutObjectAnnotationOutput {
                key: Some(i.key),
                annotation_name: Some(name),
                object_version_id: p.response_id(),
                e_tag: Some(ETag::Strong(tag)),
                checksum_crc32: (algorithm == "CRC32").then(|| checksum.clone()),
                checksum_crc32c: (algorithm == "CRC32C").then(|| checksum.clone()),
                checksum_crc64nvme: (algorithm == "CRC64NVME").then(|| checksum.clone()),
                checksum_sha256: (algorithm == "SHA256").then_some(checksum),
                checksum_type: Some(ChecksumType::from_static("FULL_OBJECT")),
                ..Default::default()
            })
        })
        .await
}

pub(super) async fn get(
    store: &Store,
    r: S3Request<GetObjectAnnotationInput>,
) -> S3Result<GetObjectAnnotationOutput> {
    options(
        &r,
        r.input.version_id.as_deref(),
        r.input.request_payer.is_some(),
    )?;
    let i = r.input;
    validate(&i.annotation_name, false)?;
    if i.checksum_mode
        .as_ref()
        .is_some_and(|m| m.as_str() != "ENABLED")
    {
        return Err(s3_error!(InvalidArgument));
    }
    store
        .snapshot(move |db| {
            let p = parent(&db, &i.bucket, &i.key, i.version_id.as_deref(), false, None)?;
            let (payload, tag, modified, alg, checksum): (String, String, i64, String, String) = db
                .query_row(
                    "SELECT payload,etag,modified,algorithm,digest FROM annotations
             WHERE bucket=? AND key=? AND version=? AND name=?",
                    params![i.bucket, i.key, p.id, i.annotation_name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(internal)?
                .ok_or_else(|| error("NoSuchAnnotation", hyper::StatusCode::NOT_FOUND))?;
            if !valid_body(payload.as_bytes(), &tag, &alg, &checksum) {
                return Err(s3_error!(InternalError));
            }
            let enabled = i.checksum_mode.is_some();
            Ok(GetObjectAnnotationOutput {
                content_length: Some(payload.len() as i64),
                annotation_payload: Some(StreamingBlob::from_bytes(payload.into())),
                last_modified: Some(time(modified)),
                e_tag: Some(ETag::Strong(tag)),
                object_version_id: p.response_id(),
                checksum_crc32: (enabled && alg == "CRC32").then(|| checksum.clone()),
                checksum_crc32c: (enabled && alg == "CRC32C").then(|| checksum.clone()),
                checksum_crc64nvme: (enabled && alg == "CRC64NVME").then(|| checksum.clone()),
                checksum_sha256: (enabled && alg == "SHA256").then_some(checksum),
                checksum_type: enabled.then(|| ChecksumType::from_static("FULL_OBJECT")),
                ..Default::default()
            })
        })
        .await
}

pub(super) fn valid_body(bytes: &[u8], tag: &str, alg: &str, checksum: &str) -> bool {
    (1..=1024 * 1024).contains(&bytes.len())
        && format!("{:x}", Md5::digest(bytes)) == tag
        && digest(alg, bytes).is_ok_and(|d| d == checksum)
}

pub(super) fn valid(db: &Connection, bucket: &str) -> rusqlite::Result<bool> {
    if !db.table_exists(None, "annotations")? {
        return Ok(true);
    }
    let mut stmt=db.prepare("SELECT a.name,a.payload,a.etag,a.algorithm,a.digest FROM annotations a
        LEFT JOIN history h ON a.seq=h.seq WHERE a.bucket=? AND (a.seq IS NULL OR (a.version=h.id AND a.bucket=h.bucket AND a.key=h.key AND h.etag IS NOT NULL))")?;
    let mut rows = stmt.query([bucket])?;
    let mut count = 0i64;
    while let Some(row) = rows.next()? {
        let body: String = row.get(1)?;
        if validate(&row.get::<_, String>(0)?, false).is_err()
            || !valid_body(
                body.as_bytes(),
                &row.get::<_, String>(2)?,
                &row.get::<_, String>(3)?,
                &row.get::<_, String>(4)?,
            )
        {
            return Ok(false);
        }
        count += 1;
    }
    Ok(count
        == db.query_row(
            "SELECT count(*) FROM annotations WHERE bucket=?",
            [bucket],
            |r| r.get::<_, i64>(0),
        )?)
}

pub(super) async fn delete(
    store: &Store,
    r: S3Request<DeleteObjectAnnotationInput>,
) -> S3Result<DeleteObjectAnnotationOutput> {
    options(
        &r,
        r.input.version_id.as_deref(),
        r.input.request_payer.is_some(),
    )?;
    let i = r.input;
    validate(&i.annotation_name, false)?;
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let p = parent(
                &tx,
                &i.bucket,
                &i.key,
                i.version_id.as_deref(),
                true,
                i.object_if_match.as_deref(),
            )?;
            tx.execute(
                "DELETE FROM annotations WHERE bucket=? AND key=? AND version=? AND name=?",
                params![i.bucket, i.key, p.id, i.annotation_name],
            )
            .map_err(write_error)?;
            tx.commit().map_err(write_error)?;
            Ok(DeleteObjectAnnotationOutput {
                object_version_id: p.response_id(),
                ..Default::default()
            })
        })
        .await
}

pub(super) async fn list(
    store: &Store,
    r: S3Request<ListObjectAnnotationsInput>,
) -> S3Result<ListObjectAnnotationsOutput> {
    options(
        &r,
        r.input.version_id.as_deref(),
        r.input.request_payer.is_some(),
    )?;
    let i = r.input;
    let max = i.max_annotation_results.unwrap_or(1000);
    if !(1..=1000).contains(&max) {
        return Err(s3_error!(InvalidArgument));
    }
    validate(i.annotation_prefix.as_deref().unwrap_or(""), true)?;
    store
        .snapshot(move |db| {
            let p = parent(&db, &i.bucket, &i.key, i.version_id.as_deref(), false, None)?;
            let prefix = i.annotation_prefix.as_deref().unwrap_or("");
            let marker = match &i.continuation_token {
                Some(token) => {
                    let value = URL_SAFE_NO_PAD
                        .decode(token)
                        .ok()
                        .and_then(|raw| String::from_utf8(raw).ok())
                        .ok_or_else(|| s3_error!(InvalidArgument))?;
                    if !value.starts_with(prefix) || validate(&value, false).is_err() {
                        return Err(s3_error!(InvalidArgument));
                    }
                    value
                }
                None => String::new(),
            };
            let mut stmt = db
                .prepare(
                    "SELECT name,octet_length(payload),etag,modified,algorithm
            FROM annotations WHERE bucket=? AND key=? AND version=?
            AND name>? AND instr(name,?)=1 ORDER BY name LIMIT ?",
                )
                .map_err(internal)?;
            let mut entries = stmt
                .query_map(
                    params![i.bucket, i.key, p.id, marker, prefix, max + 1],
                    |row| {
                        Ok(AnnotationEntry {
                            annotation_name: row.get(0)?,
                            size: row.get(1)?,
                            e_tag: Some(ETag::Strong(row.get(2)?)),
                            last_modified: time(row.get(3)?),
                            checksum_algorithm: Some(vec![row.get::<_, String>(4)?.into()]),
                            replication_status: None,
                        })
                    },
                )
                .map_err(internal)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(internal)?;
            let more = entries.len() > max as usize;
            entries.truncate(max as usize);
            Ok(ListObjectAnnotationsOutput {
                annotation_count: Some(entries.len() as i32),
                max_annotation_results: Some(max),
                next_continuation_token: entries
                    .last()
                    .filter(|_| more)
                    .map(|e| URL_SAFE_NO_PAD.encode(&e.annotation_name)),
                annotations: Some(entries),
                bucket: Some(i.bucket),
                key: Some(i.key),
                object_version_id: p.response_id(),
                annotation_prefix: i.annotation_prefix,
                continuation_token: i.continuation_token,
                ..Default::default()
            })
        })
        .await
}
