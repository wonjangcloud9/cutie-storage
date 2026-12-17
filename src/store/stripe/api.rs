use super::*;
use crate::security::fields::Fields;
use base64::Engine as _;
fn aes() -> Option<ServerSideEncryption> {
    Some(ServerSideEncryption::from_static("AES256"))
}
fn check_write(
    c: &Catalog,
    key: &str,
    yes: Option<ETagCondition>,
    no: Option<ETagCondition>,
) -> S3Result<()> {
    if yes.is_some() && no.is_some() || matches!(no, Some(ETagCondition::ETag(_))) {
        return Err(s3_error!(InvalidRequest));
    }
    let old = c.objects.get(key);
    if no.is_some() && old.is_some()
        || yes.is_some_and(|cond| {
            old.is_none_or(|e| match cond {
                ETagCondition::Any => false,
                ETagCondition::ETag(tag) => !tag.strong_cmp(&ETag::Strong(e.etag.clone())),
            })
        })
    {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(())
}
fn reject_features(h: &hyper::HeaderMap) -> S3Result<()> {
    representation::unique(h)?;
    if h.keys().any(|k| {
        let s = k.as_str();
        s.starts_with("x-amz-object-lock")
            || s.starts_with("x-amz-grant-")
            || s.starts_with("x-amz-server-side-encryption-")
            || s.starts_with("x-amz-copy-source")
            || matches!(
                s,
                "x-amz-acl"
                    | "x-amz-tagging"
                    | "x-amz-cutie-transform-token"
                    | "x-amz-bypass-governance-retention"
                    | "expires"
            )
    }) || h
        .get("x-amz-storage-class")
        .is_some_and(|v| v != "STANDARD")
        || h.get("x-amz-server-side-encryption")
            .is_some_and(|v| v != "AES256")
    {
        return Err(s3_error!(NotImplemented));
    }
    Ok(())
}
macro_rules! headers {
    ($i:ident) => {{
        if $i.object_lock_mode.is_some()
            || $i.object_lock_legal_hold_status.is_some()
            || $i.object_lock_retain_until_date.is_some()
            || $i.tagging.is_some()
            || $i.acl.is_some()
            || $i.expires.is_some()
            || $i
                .storage_class
                .as_ref()
                .is_some_and(|c| c.as_str() != "STANDARD")
        {
            return Err(s3_error!(NotImplemented));
        }
        Headers {
            mime: $i.content_type,
            meta: $i.metadata,
            cache: $i.cache_control,
            disposition: $i.content_disposition,
            encoding: $i.content_encoding,
            language: $i.content_language,
        }
    }};
}
impl Engine {
    async fn lookup(
        &self,
        b: String,
        k: String,
        conditions: download::Conditions,
        range: Option<Range>,
    ) -> S3Result<(Entry, std::ops::Range<u64>, Option<String>)> {
        if conditions.part_number.is_some() || conditions.version_id.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let entry = self
            .task(move |l| {
                l.bucket(&b, false, |c| {
                    c.objects
                        .get(&k)
                        .cloned()
                        .ok_or_else(|| s3_error!(NoSuchKey))
                })
            })
            .await?;
        let n = entry.len();
        conditions.check(&ETag::Strong(entry.etag.clone()), &entry.modified())?;
        let span = match &range {
            Some(r) => download::byte_span(r, n)?,
            None => 0..n,
        };
        let value = range.map(|_| format!("bytes {}-{}/{n}", span.start, span.end - 1));
        Ok((entry, span, value))
    }
}
macro_rules! fetch {
    ($s:ident,$r:ident,$output:ident) => {{
        reject_features(&$r.headers)?;
        let i = $r.input;
        let (e, span, content_range) = $s
            .lookup(
                i.bucket,
                i.key,
                download::Conditions {
                    directory: None,
                    event_only: false,
                    lock_info: false,
                    part_number: i.part_number,
                    version_id: i.version_id,
                    if_match: i.if_match,
                    if_none_match: i.if_none_match,
                    if_modified_since: i.if_modified_since,
                    if_unmodified_since: i.if_unmodified_since,
                },
                i.range,
            )
            .await?;
        let result = $output {
            last_modified: Some(e.modified()),
            e_tag: Some(ETag::Strong(e.etag.clone())),
            content_length: Some((span.end - span.start) as i64),
            content_range,
            accept_ranges: Some("bytes".into()),
            content_type: e.headers.mime.clone(),
            metadata: e.headers.meta.clone(),
            cache_control: e.headers.cache.clone(),
            content_disposition: e.headers.disposition.clone(),
            content_encoding: e.headers.encoding.clone(),
            content_language: e.headers.language.clone(),
            server_side_encryption: aes(),
            ..Default::default()
        };
        (result, e, span)
    }};
}
#[async_trait::async_trait]
impl S3 for Engine {
    async fn create_bucket(
        &self,
        r: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        reject_features(&r.headers)?;
        if r.input.object_lock_enabled_for_bucket == Some(true)
            || r.input.create_bucket_configuration.is_some()
            || r.input.object_ownership.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let name = bucket_file(&r.input.bucket)?;
            let _lock = l.gate.lock().map_err(internal)?;
            let mut index: BTreeSet<String> = l.load("buckets").map_err(internal)?;
            if !index.insert(r.input.bucket) {
                return Err(s3_error!(BucketAlreadyOwnedByYou));
            }
            l.record(&name, &l.create_catalog().map_err(internal)?)
                .map_err(internal)?;
            l.record("buckets", &index).map_err(internal)?;
            Ok(S3Response::new(CreateBucketOutput::default()))
        })
        .await
    }
    async fn head_bucket(
        &self,
        r: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |_| {
                Ok(S3Response::new(HeadBucketOutput::default()))
            })
        })
        .await
    }
    async fn list_buckets(
        &self,
        r: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let i = r.input;
        if i.max_buckets.is_some() || i.continuation_token.is_some() || i.bucket_region.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let index: BTreeSet<String> = l.load("buckets").map_err(internal)?;
            let buckets = index
                .into_iter()
                .filter(|b| b.starts_with(i.prefix.as_deref().unwrap_or("")))
                .map(|b| Bucket {
                    name: Some(b),
                    ..Default::default()
                })
                .collect();
            Ok(S3Response::new(ListBucketsOutput {
                buckets: Some(buckets),
                ..Default::default()
            }))
        })
        .await
    }
    async fn delete_bucket(
        &self,
        r: S3Request<DeleteBucketInput>,
    ) -> S3Result<S3Response<DeleteBucketOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                if !c.objects.is_empty() || !c.uploads.is_empty() {
                    return Err(s3_error!(BucketNotEmpty));
                }
                let mut index: BTreeSet<String> = l.load("buckets").map_err(internal)?;
                index.remove(&r.input.bucket);
                l.record("buckets", &index).map_err(internal)?;
                Ok(S3Response::new(DeleteBucketOutput::default()))
            })
        })
        .await
    }
    async fn put_object(
        &self,
        mut r: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        Fields::put(&mut r)?;
        reject_features(&r.headers)?;
        let encoding = representation::encoding(
            r.input.content_encoding.take(),
            r.trailing_headers.is_some(),
        )?;
        let bucket = r.input.bucket.clone();
        let generation = self
            .task(move |l| l.bucket(&bucket, false, |c| Ok(c.generation.clone())))
            .await?;
        let (mut i, data, etag) = admitted_body(self, r, self.put_limit, true).await?;
        i.content_encoding = encoding;
        let headers = headers!(i);
        self.task(move |l| {
            let part = l.stage(
                data,
                etag.clone(),
                i.checksum_crc32.clone(),
                i.checksum_sha256.clone(),
            )?;
            l.bucket(&i.bucket, true, |c| {
                if c.generation != generation {
                    return Err(s3_error!(NoSuchBucket));
                }
                check_write(c, &i.key, i.if_match, i.if_none_match)?;
                c.objects.insert(
                    i.key,
                    Entry {
                        headers,
                        etag: etag.clone(),
                        updated: now(),
                        parts: vec![part],
                    },
                );
                Ok(S3Response::new(PutObjectOutput {
                    e_tag: Some(ETag::Strong(etag)),
                    server_side_encryption: aes(),
                    checksum_crc32: i.checksum_crc32,
                    checksum_crc32c: i.checksum_crc32c,
                    checksum_crc64nvme: i.checksum_crc64nvme,
                    checksum_sha256: i.checksum_sha256,
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn get_object(
        &self,
        r: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        let (mut output, e, span) = fetch!(self, r, GetObjectOutput);
        output.body = Some(self.layout.clone().stream(e, span).ready().await?);
        Ok(S3Response::new(output))
    }
    async fn head_object(
        &self,
        r: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        Ok(S3Response::new(fetch!(self, r, HeadObjectOutput).0))
    }
    async fn delete_object(
        &self,
        r: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        reject_features(&r.headers)?;
        let i = r.input;
        if i.version_id.is_some()
            || i.if_match_size.is_some()
            || i.if_match_last_modified_time.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            l.bucket(&i.bucket, true, |c| {
                check_write(c, &i.key, i.if_match, None)?;
                c.objects.remove(&i.key);
                Ok(S3Response::new(DeleteObjectOutput::default()))
            })
        })
        .await
    }
    async fn list_objects_v2(
        &self,
        r: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        let i = r.input;
        if i.delimiter.is_some() || i.fetch_owner == Some(true) {
            return Err(s3_error!(NotImplemented));
        }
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
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let mut entries = c.objects.iter().filter(|(k, _)| {
                    k.as_str() > after.as_str() && k.starts_with(i.prefix.as_deref().unwrap_or(""))
                });
                let mut last = None;
                let contents: Vec<_> = entries
                    .by_ref()
                    .take(max as usize)
                    .map(|(k, e)| {
                        last = Some(URL_SAFE_NO_PAD.encode(k));
                        Object {
                            key: Some(encode(k)),
                            e_tag: Some(ETag::Strong(e.etag.clone())),
                            last_modified: Some(e.modified()),
                            size: Some(e.len() as i64),
                            ..Default::default()
                        }
                    })
                    .collect();
                let next = last.filter(|_| entries.next().is_some());
                Ok(S3Response::new(ListObjectsV2Output {
                    name: Some(i.bucket.clone()),
                    prefix: i.prefix.as_deref().map(encode),
                    max_keys: Some(max),
                    key_count: Some(contents.len() as i32),
                    is_truncated: Some(next.is_some()),
                    continuation_token: i.continuation_token,
                    next_continuation_token: next,
                    encoding_type: i.encoding_type,
                    contents: Some(contents),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn create_multipart_upload(
        &self,
        mut r: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        Fields::initiate(&mut r)?;
        reject_features(&r.headers)?;
        let i = r.input;
        let algorithm = i.checksum_algorithm.as_ref().map(|a| a.as_str().to_owned());
        if !matches!(algorithm.as_deref(), None | Some("CRC32" | "SHA256"))
            || i.checksum_type
                .as_ref()
                .is_some_and(|t| t.as_str() != "COMPOSITE")
        {
            return Err(s3_error!(NotImplemented));
        }
        let headers = headers!(i);
        self.task(move |l| {
            l.bucket(&i.bucket, true, |c| {
                let id = id().map_err(internal)?;
                c.uploads.insert(
                    id.clone(),
                    Upload {
                        key: i.key.clone(),
                        headers,
                        algorithm,
                        parts: Default::default(),
                    },
                );
                Ok(S3Response::new(CreateMultipartUploadOutput {
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key),
                    upload_id: Some(id),
                    server_side_encryption: aes(),
                    checksum_algorithm: i.checksum_algorithm,
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn upload_part(
        &self,
        r: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        reject_features(&r.headers)?;
        let number = r.input.part_number;
        if !(1..=10000).contains(&number) {
            return Err(s3_error!(InvalidArgument));
        }
        let upload = r.input.upload_id.clone();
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
            input.checksum_sha256 = p.checksum_sha256;
            input.checksum_algorithm = p.checksum_algorithm;
            input.checksum_crc32c = p.checksum_crc32c;
            input.checksum_crc64nvme = p.checksum_crc64nvme;
            input
        });
        Fields::put(&mut req)?;
        let (bucket, key, session) = (
            req.input.bucket.clone(),
            req.input.key.clone(),
            upload.clone(),
        );
        self.task(move |l| {
            l.bucket(&bucket, false, |c| {
                if c.uploads.get(&session).is_none_or(|u| u.key != key) {
                    return Err(s3_error!(NoSuchUpload));
                }
                Ok(())
            })
        })
        .await?;
        let (i, data, etag) = admitted_body(self, req, self.part_limit, false).await?;
        if i.checksum_crc32c.is_some() || i.checksum_crc64nvme.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let part = l.stage(
                data,
                etag.clone(),
                i.checksum_crc32.clone(),
                i.checksum_sha256.clone(),
            )?;
            l.bucket(&i.bucket, true, |c| {
                let u = c
                    .uploads
                    .get_mut(&upload)
                    .filter(|u| u.key == i.key)
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                if matches!(u.algorithm.as_deref(), Some("CRC32")) && part.crc.is_none()
                    || matches!(u.algorithm.as_deref(), Some("SHA256")) && part.sha.is_none()
                {
                    return Err(s3_error!(InvalidRequest));
                }
                u.parts.insert(number, part);
                Ok(S3Response::new(UploadPartOutput {
                    e_tag: Some(ETag::Strong(etag)),
                    server_side_encryption: aes(),
                    checksum_crc32: i.checksum_crc32,
                    checksum_sha256: i.checksum_sha256,
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn abort_multipart_upload(
        &self,
        r: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let i = r.input;
        if i.if_match_initiated_time.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            l.bucket(&i.bucket, true, |c| {
                c.uploads
                    .remove(&i.upload_id)
                    .filter(|u| u.key == i.key)
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                Ok(S3Response::new(AbortMultipartUploadOutput::default()))
            })
        })
        .await
    }
    async fn list_parts(
        &self,
        r: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        let i = r.input;
        let after = i.part_number_marker.unwrap_or(0);
        let max = i.max_parts.unwrap_or(1000).min(1000);
        if after < 0 || max < 1 {
            return Err(s3_error!(InvalidArgument));
        }
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let u = c
                    .uploads
                    .get(&i.upload_id)
                    .filter(|u| u.key == i.key)
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                let mut entries = u.parts.iter().filter(|(n, _)| **n > after);
                let parts: Vec<_> = entries
                    .by_ref()
                    .take(max as usize)
                    .map(|(n, p)| Part {
                        part_number: Some(*n),
                        e_tag: Some(ETag::Strong(p.etag.clone())),
                        size: Some(p.size as i64),
                        checksum_crc32: p.crc.clone(),
                        checksum_sha256: p.sha.clone(),
                        ..Default::default()
                    })
                    .collect();
                let more = entries.next().is_some();
                let next = parts.last().and_then(|p| p.part_number).filter(|_| more);
                Ok(S3Response::new(ListPartsOutput {
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key),
                    upload_id: Some(i.upload_id),
                    is_truncated: Some(more),
                    next_part_number_marker: next,
                    max_parts: Some(max),
                    parts: Some(parts),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn complete_multipart_upload(
        &self,
        r: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        reject_features(&r.headers)?;
        if r.headers
            .keys()
            .any(|h| h.as_str().starts_with("x-amz-checksum-"))
        {
            return Err(s3_error!(NotImplemented));
        }
        let i = r.input;
        let requested = i
            .multipart_upload
            .and_then(|m| m.parts)
            .filter(|p| !p.is_empty() && p.len() <= 10000)
            .ok_or_else(|| s3_error!(InvalidPart))?;
        self.task(move |l| {
            l.bucket(&i.bucket, true, |c| {
                check_write(c, &i.key, i.if_match, i.if_none_match)?;
                let mut u = c
                    .uploads
                    .remove(&i.upload_id)
                    .filter(|u| u.key == i.key)
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                let mut parts = vec![];
                let mut md5 = Md5::new();
                let mut previous = 0;
                for (index, p) in requested.iter().enumerate() {
                    let n = p.part_number.ok_or_else(|| s3_error!(InvalidPart))?;
                    if n <= previous || u.algorithm.is_some() && n != index as i32 + 1 {
                        return Err(s3_error!(InvalidPartOrder));
                    }
                    previous = n;
                    let part = u.parts.remove(&n).ok_or_else(|| s3_error!(InvalidPart))?;
                    if p.e_tag.as_ref() != Some(&ETag::Strong(part.etag.clone()))
                        || p.checksum_crc32.is_some() && p.checksum_crc32 != part.crc
                        || p.checksum_sha256.is_some() && p.checksum_sha256 != part.sha
                    {
                        return Err(s3_error!(InvalidPart));
                    }
                    if p.checksum_crc32c.is_some()
                        || p.checksum_crc64nvme.is_some()
                        || p.checksum_sha1.is_some()
                        || p.checksum_md5.is_some()
                        || p.checksum_sha512.is_some()
                        || p.checksum_xxhash128.is_some()
                        || p.checksum_xxhash3.is_some()
                        || p.checksum_xxhash64.is_some()
                    {
                        return Err(s3_error!(NotImplemented));
                    }
                    if index + 1 < requested.len() && part.size < 5 * 1024 * 1024 {
                        return Err(s3_error!(EntityTooSmall));
                    }
                    md5.update(multipart::part_digest(&part.etag)?);
                    parts.push(part);
                }
                let etag = format!("{:x}-{}", md5.finalize(), parts.len());
                let entry = Entry {
                    headers: u.headers,
                    updated: now(),
                    etag: etag.clone(),
                    parts,
                };
                if i.mpu_object_size.is_some_and(|n| n != entry.len() as i64) {
                    return Err(s3_error!(InvalidArgument));
                }
                c.objects.insert(i.key.clone(), entry);
                Ok(S3Response::new(CompleteMultipartUploadOutput {
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key),
                    e_tag: Some(ETag::Strong(etag)),
                    server_side_encryption: aes(),
                    ..Default::default()
                }))
            })
        })
        .await
    }
}
