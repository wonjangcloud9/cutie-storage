use super::*;
use crate::store::annotations::{digest, error, options, valid_body, validate};
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Note {
    payload: String,
    tag: String,
    modified: i64,
    algorithm: String,
    checksum: String,
}

fn target<'a>(
    c: &'a mut Catalog,
    key: &str,
    version: Option<&str>,
    write: bool,
    condition: Option<&str>,
) -> S3Result<&'a mut Info> {
    governance::check_read(c, key, version)?;
    if write {
        governance::check(c, key, "s3:PutObject")?;
    }
    let entry = lookup(c, key, version)?;
    if write {
        entry.info.can_delete(false)?;
    }
    if let Some(v) = condition
        && v != entry.etag
        && v != format!("\"{}\"", entry.etag)
    {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(&mut entry.info)
}
pub(super) async fn put(
    store: &Engine,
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
        .task(move |l| {
            l.update(&i.bucket, |c| {
                let p = target(c, &i.key, version.as_deref(), true, condition.as_deref())?;
                if p.notes.len() >= 1000 && !p.notes.contains_key(&name) {
                    return Err(error(
                        "AnnotationLimitExceeded",
                        hyper::StatusCode::BAD_REQUEST,
                    ));
                }
                p.notes.insert(
                    name.clone(),
                    Note {
                        payload: payload.clone(),
                        tag: tag.clone(),
                        modified: now() as i64,
                        algorithm: algorithm.into(),
                        checksum: checksum.clone(),
                    },
                );
                Ok(PutObjectAnnotationOutput {
                    key: Some(i.key.clone()),
                    annotation_name: Some(name.clone()),
                    object_version_id: p.version.clone(),
                    e_tag: Some(ETag::Strong(tag.clone())),
                    checksum_crc32: (algorithm == "CRC32").then(|| checksum.clone()),
                    checksum_crc32c: (algorithm == "CRC32C").then(|| checksum.clone()),
                    checksum_crc64nvme: (algorithm == "CRC64NVME").then(|| checksum.clone()),
                    checksum_sha256: (algorithm == "SHA256").then_some(checksum.clone()),
                    checksum_type: Some(ChecksumType::from_static("FULL_OBJECT")),
                    ..Default::default()
                })
            })
        })
        .await
}
pub(super) async fn get(
    store: &Engine,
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
        .task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let p = target(c, &i.key, i.version_id.as_deref(), false, None)?;
                let Note {
                    payload,
                    tag,
                    modified,
                    algorithm: alg,
                    checksum,
                } = p
                    .notes
                    .get(&i.annotation_name)
                    .cloned()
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
                    object_version_id: p.version.clone(),
                    checksum_crc32: (enabled && alg == "CRC32").then(|| checksum.clone()),
                    checksum_crc32c: (enabled && alg == "CRC32C").then(|| checksum.clone()),
                    checksum_crc64nvme: (enabled && alg == "CRC64NVME").then(|| checksum.clone()),
                    checksum_sha256: (enabled && alg == "SHA256").then_some(checksum),
                    checksum_type: enabled.then(|| ChecksumType::from_static("FULL_OBJECT")),
                    ..Default::default()
                })
            })
        })
        .await
}
pub(super) async fn delete(
    store: &Engine,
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
        .task(move |l| {
            l.update(&i.bucket, |c| {
                let p = target(
                    c,
                    &i.key,
                    i.version_id.as_deref(),
                    true,
                    i.object_if_match.as_deref(),
                )?;
                p.notes.remove(&i.annotation_name);
                Ok(DeleteObjectAnnotationOutput {
                    object_version_id: p.version.clone(),
                    ..Default::default()
                })
            })
        })
        .await
}
pub(super) async fn list(
    store: &Engine,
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
        .task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let p = target(c, &i.key, i.version_id.as_deref(), false, None)?;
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
                let mut entries: Vec<_> = p
                    .notes
                    .iter()
                    .filter(|(name, _)| name.starts_with(prefix) && **name > marker)
                    .take(max as usize + 1)
                    .map(|(name, note)| AnnotationEntry {
                        annotation_name: name.clone(),
                        size: note.payload.len() as i64,
                        e_tag: Some(ETag::Strong(note.tag.clone())),
                        last_modified: time(note.modified),
                        checksum_algorithm: Some(vec![note.algorithm.clone().into()]),
                        replication_status: None,
                    })
                    .collect();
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
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key),
                    object_version_id: p.version.clone(),
                    annotation_prefix: i.annotation_prefix,
                    continuation_token: i.continuation_token,
                    ..Default::default()
                })
            })
        })
        .await
}
