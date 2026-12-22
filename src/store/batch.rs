//! Multi-object deletion. Only expected, pre-mutation policy failures are
//! item errors. Any storage failure rolls the entire request back.
use super::*;

pub(super) async fn execute(
    store: &Store,
    req: S3Request<DeleteObjectsInput>,
) -> S3Result<DeleteObjectsOutput> {
    let algorithm = verify_xml(&req)?;
    validate_document(&req)?;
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
        if !minio_compat()
            && (item.size.is_some()
                || item.last_modified_time.is_some()
                || (item.version_id.is_some() && item.e_tag.is_some()))
        {
            return Err(s3_error!(NotImplemented));
        }
    }
    let result = store.run(move |db| apply(db, i)).await?;
    let failed = result.errors.as_ref().map_or(0, Vec::len);
    let _ = crate::audit::CURRENT.try_with(|event| event.batch(count, failed, algorithm));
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
            if_match_size: item.size,
            if_match_last_modified_time: item.last_modified_time,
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

// A misspelled or repeated VersionId / ETag must not turn a guarded
// deletion into an unconditional one. Compare the signed XML shape with
// the decoded request before acquiring the writer lock.
pub(super) fn validate_document(req: &S3Request<DeleteObjectsInput>) -> S3Result<()> {
    use quick_xml::events::Event;
    let xml = &req
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let mut reader = quick_xml::Reader::from_reader(xml.as_ref());
    reader.config_mut().expand_empty_elements = true;
    let mut seen = std::collections::HashSet::new();
    let mut stack = Vec::<String>::new();
    let mut root = false;
    let mut quiet = false;
    let mut items = req.input.delete.objects.iter();
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(node) => {
                let name = node.name();
                let field = name.as_ref();
                for attr in node.attributes() {
                    let attr = attr.map_err(|_| s3_error!(MalformedXML))?;
                    if attr.key.as_ref() != "xmlns" {
                        return Err(s3_error!(MalformedXML));
                    }
                }
                match (stack.last().map(String::as_str), field) {
                    (None, "Delete") if !root => root = true,
                    (Some("Delete"), "Quiet") if !quiet => quiet = true,
                    (Some("Delete"), "Object") => seen.clear(),
                    (
                        Some("Object"),
                        "Key" | "VersionId" | "ETag" | "Size" | "LastModifiedTime",
                    ) if seen.insert(field.to_owned()) => (),
                    _ => return Err(s3_error!(MalformedXML)),
                }
                stack.push(field.to_owned());
            }
            Event::End(_) => {
                if stack.pop().as_deref() == Some("Object") {
                    let item = items.next().ok_or_else(|| s3_error!(MalformedXML))?;
                    if !seen.contains("Key")
                        || seen.contains("VersionId") != item.version_id.is_some()
                        || seen.contains("ETag") != item.e_tag.is_some()
                        || seen.contains("Size") != item.size.is_some()
                        || seen.contains("LastModifiedTime") != item.last_modified_time.is_some()
                    {
                        return Err(s3_error!(MalformedXML));
                    }
                }
            }
            Event::Text(t)
                if t.as_ref().trim().is_empty()
                    || stack.len() == 3
                    || stack.last().is_some_and(|s| s == "Quiet") => {}
            Event::GeneralRef(_) if stack.len() == 3 => (),
            Event::Decl(_) if !root => (),
            Event::Eof
                if root
                    && stack.is_empty()
                    && items.next().is_none()
                    && quiet == req.input.delete.quiet.is_some() =>
            {
                return Ok(());
            }
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
}
