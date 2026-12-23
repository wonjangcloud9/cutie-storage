use super::*;
use s3s::Body;
impl Engine {
    pub(in crate::store) async fn existing(&self, b: String) -> S3Result<()> {
        self.task(move |l| l.bucket(&b, false, |_| Ok(()))).await
    }
    pub(in crate::store) async fn callback_source(&self, b: String, k: String) -> S3Result<()> {
        self.lookup(
            b,
            k,
            download::Conditions {
                customer: None,
                guest: None,
                anonymous: false,
                directory: None,
                event_only: false,
                lock_info: false,
                part_number: None,
                version_id: None,
                if_match: None,
                if_none_match: None,
                if_modified_since: None,
                if_unmodified_since: None,
            },
            None,
        )
        .await
        .and_then(|(e, ..)| e.info.accessible())
    }
    pub(in crate::store) async fn directories(&self, page: directory::Page) -> S3Result<String> {
        use ::time::format_description::well_known::Rfc3339;
        const START: &str = concat!(
            "<ListDirectoryBucketsOutput xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            "<Buckets>"
        );
        self.task(move |l| {
            let index: BTreeSet<String> = l.load("buckets").map_err(internal)?;
            let mut xml = String::from(START);
            let mut count = 0;
            let mut last = String::new();
            let mut more = false;
            for bucket in index {
                if bucket <= page.last {
                    continue;
                }
                let Some(created) = l.bucket(&bucket, false, |c| Ok(c.features.directory))? else {
                    continue;
                };
                if count == page.max {
                    more = true;
                    break;
                }
                let created = ::time::OffsetDateTime::from_unix_timestamp(created as i64)
                    .map_err(internal)?
                    .format(&Rfc3339)
                    .map_err(internal)?;
                xml +=
                    &format!("<Bucket><Name>{bucket}</Name><CreationDate>{created}</CreationDate>");
                xml += "<BucketRegion>us-east-1</BucketRegion></Bucket>";
                last = bucket;
                count += 1;
            }
            xml += "</Buckets>";
            if more {
                let token = URL_SAFE_NO_PAD.encode(format!("dir:{last}"));
                xml += &format!("<ContinuationToken>{token}</ContinuationToken>");
            }
            xml += "</ListDirectoryBucketsOutput>";
            Ok(xml)
        })
        .await
    }
    pub(in crate::store) async fn part(
        &self,
        b: String,
        k: String,
        upload: String,
        n: i32,
        range: Option<Range>,
        checksums: bool,
    ) -> S3Result<S3Response<Body>> {
        let pin = self.stream_pin().await?;
        let (part, version, staged) = self
            .task(move |l| {
                l.bucket(&b, false, |c| {
                    let (part, version, staged) =
                        if let Some(u) = c.uploads.get(&upload).filter(|u| u.key == k) {
                            governance::check(c, &k, "s3:GetIncompleteUpload")?;
                            governance::check_read(c, &k, None)?;
                            let parts = l.parts(&upload, u).map_err(internal)?;
                            (parts.get(&n).cloned(), None, true)
                        } else {
                            let e = c
                                .objects
                                .get(&k)?
                                .into_iter()
                                .chain(c.features.history.get(&k)?.into_iter().flatten())
                                .find(|e| e.info.upload.as_deref() == Some(upload.as_str()))
                                .ok_or_else(|| s3_error!(NoSuchUpload))?;
                            e.info.accessible()?;
                            governance::check_read(c, &k, e.info.version.as_deref())?;
                            let part = e
                                .info
                                .numbers
                                .iter()
                                .position(|v| *v == n)
                                .and_then(|idx| e.parts.get(idx))
                                .cloned();
                            (part, e.info.version.clone(), false)
                        };
                    let part = part.ok_or_else(|| s3_error!(InvalidPart))?;
                    // This operation has no headers for a customer key.
                    if part.needs_customer() {
                        return Err(s3_error!(InvalidRequest));
                    }
                    // The stream checks every page before it sends it.
                    l.known_pages(&part).map_err(internal)?;
                    Ok((part, version, staged))
                })
            })
            .await?;
        let mut out = S3Response::new(Body::empty());
        let mut set = |name: &'static str, v: String| -> S3Result<()> {
            out.headers.insert(name, v.parse().map_err(internal)?);
            Ok(())
        };
        set("accept-ranges", "bytes".into())?;
        set("etag", format!("\"{}\"", part.etag))?;
        set(
            "x-amz-multipart-upload-status",
            if staged { "IN_PROGRESS" } else { "COMPLETED" }.into(),
        )?;
        if let Some(v) = version {
            set("x-amz-version-id", v)?
        }
        let span = if let Some(range) = range {
            let span = download::byte_span(&range, part.size)?;
            set(
                "content-range",
                format!("bytes {}-{}/{}", span.start, span.end - 1, part.size),
            )?;
            out.status = Some(hyper::StatusCode::PARTIAL_CONTENT);
            span
        } else {
            if checksums {
                if let Some(v) = part.crc.clone() {
                    set("x-amz-checksum-crc32", v)?
                }
                if let Some(v) = part.sha.clone() {
                    set("x-amz-checksum-sha256", v)?
                }
            }
            0..part.size
        };
        set("content-length", (span.end - span.start).to_string())?;
        let entry = Entry {
            info: Info::default(),
            headers: Headers::default(),
            etag: part.etag.clone(),
            updated: now(),
            parts: vec![part],
        };
        out.output = self
            .layout
            .clone()
            .stream(entry, pin, span, None)
            .ready()
            .await?
            .into();
        Ok(out)
    }
}

fn condition(v: Option<String>) -> S3Result<Option<ETagCondition>> {
    v.map(|s| {
        ETagCondition::parse_http_header(s.as_bytes()).map_err(|_| s3_error!(InvalidArgument))
    })
    .transpose()
}

fn check(c: &Catalog, k: &str, conds: download::Conditions, required: bool) -> S3Result<()> {
    if let Some(e) = c.objects.get(k)? {
        if e.info.class() != "STANDARD" {
            return Err(s3_error!(InvalidObjectState));
        }
        conds.check_copy(&ETag::Strong(e.etag.clone()), &e.modified())
    } else if required {
        Err(s3_error!(NoSuchKey))
    } else if conds.if_match.is_some() || conds.if_modified_since.is_some() {
        Err(s3_error!(PreconditionFailed))
    } else {
        Ok(())
    }
}
pub(super) async fn rename(
    engine: &Engine,
    r: S3Request<RenameObjectInput>,
) -> S3Result<S3Response<RenameObjectOutput>> {
    let mut hash = Sha256::new();
    hash.update(r.input.key.as_bytes());
    for h in [
        "x-amz-rename-source",
        "x-amz-rename-source-if-match",
        "x-amz-rename-source-if-none-match",
        "x-amz-rename-source-if-modified-since",
        "x-amz-rename-source-if-unmodified-since",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "x-amz-client-token",
    ] {
        if r.headers.get_all(h).iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if let Some(v) = r.headers.get(h) {
            hash.update([0]);
            hash.update(h.as_bytes());
            hash.update([0]);
            hash.update(v.as_bytes());
        }
    }
    let request = format!("{:x}", hash.finalize());
    let i = r.input;
    engine
        .task(move |l| {
            l.update(&i.bucket, |c| {
                if c.features.directory.is_none() {
                    return Err(s3_error!(NotImplemented));
                }
                if c.features.versioned || c.features.governance.policy.is_some() {
                    return Err(s3_error!(AccessDenied));
                }
                let k = percent_encoding::percent_decode_str(
                    i.rename_source
                        .strip_prefix('/')
                        .unwrap_or(&i.rename_source),
                )
                .decode_utf8()
                .map_err(|_| s3_error!(InvalidArgument))?;
                let k = k.as_ref();
                let dest = &i.key;
                if k == dest
                    || [k, dest].iter().any(|v| {
                        v.is_empty() || v.len() > 1024 || v.ends_with('/') || v.contains('\0')
                    })
                {
                    return Err(s3_error!(InvalidArgument));
                }
                if let Some(token) = i.client_token.clone() {
                    if token.is_empty()
                        || token.len() > 64
                        || !token.bytes().all(|x| x.is_ascii_graphic())
                    {
                        return Err(s3_error!(InvalidArgument));
                    }
                    let id = format!("{:x}", Sha256::digest(token.as_bytes()));
                    let current = now();
                    c.features.renames.retain(|_, (_, until)| *until > current);
                    if let Some((prev, _)) = c.features.renames.get(&id) {
                        if *prev == request {
                            return Ok(S3Response::new(Default::default()));
                        }
                        return Err(annotations::error(
                            "IdempotencyParameterMismatch",
                            hyper::StatusCode::BAD_REQUEST,
                        ));
                    }
                    c.features
                        .renames
                        .insert(id, (request.clone(), current + 86400));
                }
                check(
                    c,
                    k,
                    download::Conditions {
                        customer: None,
                        guest: None,
                        anonymous: false,
                        directory: None,
                        event_only: false,
                        lock_info: false,
                        part_number: None,
                        version_id: None,
                        if_match: condition(i.source_if_match.clone())?,
                        if_none_match: condition(i.source_if_none_match.clone())?,
                        if_modified_since: i.source_if_modified_since.clone(),
                        if_unmodified_since: i.source_if_unmodified_since.clone(),
                    },
                    true,
                )?;
                check(
                    c,
                    dest,
                    download::Conditions {
                        customer: None,
                        guest: None,
                        anonymous: false,
                        directory: None,
                        event_only: false,
                        lock_info: false,
                        part_number: None,
                        version_id: None,
                        if_match: i.destination_if_match.clone(),
                        if_none_match: i.destination_if_none_match.clone(),
                        if_modified_since: i.destination_if_modified_since.clone(),
                        if_unmodified_since: i.destination_if_unmodified_since.clone(),
                    },
                    false,
                )?;
                let e = c.objects.remove(k)?.ok_or_else(|| s3_error!(NoSuchKey))?;
                c.objects.insert(i.key.clone(), e)?;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
}
