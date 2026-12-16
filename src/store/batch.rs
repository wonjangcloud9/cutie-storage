//! Multi-object deletion. Only expected, pre-mutation policy failures are
//! item errors. Any storage failure rolls the entire request back.
use super::*;

#[derive(Clone)]
pub(crate) struct DeleteBody(pub hyper::body::Bytes);

fn verify(req: &S3Request<DeleteObjectsInput>) -> S3Result<()> {
    let body = &req
        .extensions
        .get::<DeleteBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let mut checked = false;
    let mut algorithm = None;
    for (name, value) in &req.headers {
        let expected = match name.as_str() {
            "content-md5" => STANDARD.encode(Md5::digest(body)),
            "x-amz-checksum-crc32" => {
                algorithm = Some("CRC32");
                STANDARD.encode(crc32fast::hash(body).to_be_bytes())
            }
            "x-amz-checksum-sha256" => {
                algorithm = Some("SHA256");
                STANDARD.encode(sha2::Sha256::digest(body))
            }
            h if h.starts_with("x-amz-checksum-")
                || h.contains("if-match")
                || matches!(
                    h,
                    "if-none-match"
                        | "if-unmodified-since"
                        | "if-modified-since"
                        | "x-amz-trailer"
                        | "content-encoding"
                ) =>
            {
                return Err(s3_error!(NotImplemented));
            }
            _ => continue,
        };
        if req.headers.get_all(name).iter().count() != 1 || value.as_bytes() != expected.as_bytes()
        {
            return Err(s3_error!(BadDigest));
        }
        checked = true;
    }
    if !checked
        || (req.headers.contains_key("x-amz-checksum-crc32")
            && req.headers.contains_key("x-amz-checksum-sha256"))
        || req
            .input
            .checksum_algorithm
            .as_ref()
            .is_some_and(|a| Some(a.as_str()) != algorithm)
    {
        return Err(s3_error!(InvalidRequest));
    }
    Ok(())
}

pub(super) async fn execute(
    store: &Store,
    req: S3Request<DeleteObjectsInput>,
) -> S3Result<DeleteObjectsOutput> {
    verify(&req)?;
    let i = req.input;
    if i.mfa.is_some() || i.request_payer.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let count = i.delete.objects.len();
    if !(1..=1000).contains(&count) {
        return Err(s3_error!(MalformedXML));
    }
    for item in &i.delete.objects {
        if item.key.is_empty() || item.key.len() > 1024 || item.version_id.as_deref() == Some("") {
            return Err(s3_error!(InvalidArgument));
        }
        if item.size.is_some()
            || item.last_modified_time.is_some()
            || (item.version_id.is_some() && item.e_tag.is_some())
        {
            return Err(s3_error!(NotImplemented));
        }
    }
    let result = store.run(move |db| apply(db, i)).await?;
    let failed = result.errors.as_ref().map_or(0, Vec::len);
    let _ = crate::audit::CURRENT.try_with(|event| event.batch(count, failed));
    Ok(result)
}

fn apply(db: &mut Connection, i: DeleteObjectsInput) -> S3Result<DeleteObjectsOutput> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    let mut deleted = vec![];
    let mut errors = vec![];
    for item in i.delete.objects {
        let input = DeleteObjectInput {
            bucket: i.bucket.clone(),
            key: item.key.clone(),
            version_id: item.version_id.clone(),
            if_match: item.e_tag.map(|tag| match tag {
                ETag::Strong(value) if value == "*" => ETagCondition::Any,
                other => ETagCondition::ETag(other),
            }),
            bypass_governance_retention: i.bypass_governance_retention,
            ..Default::default()
        };
        match versions::delete_one(&tx, input) {
            Ok(out) if i.delete.quiet != Some(true) => deleted.push(DeletedObject {
                key: Some(item.key),
                version_id: item.version_id,
                delete_marker: out.delete_marker,
                delete_marker_version_id: out.delete_marker.and(out.version_id),
            }),
            Ok(_) => (),
            Err(err) => {
                let code = err.code().as_str();
                let message = match code {
                    "AccessDenied" => "Access Denied",
                    "PreconditionFailed" => "The object did not match the supplied ETag",
                    "NoSuchVersion" => "No such version",
                    _ => return Err(err),
                };
                errors.push(Error {
                    key: Some(item.key),
                    version_id: item.version_id,
                    code: Some(code.into()),
                    message: Some(message.into()),
                });
            }
        }
        #[cfg(test)]
        crate::recovery::interrupt("batch-delete");
    }
    tx.commit().map_err(write_error)?;
    Ok(DeleteObjectsOutput {
        deleted: (!deleted.is_empty()).then_some(deleted),
        errors: (!errors.is_empty()).then_some(errors),
        ..Default::default()
    })
}
