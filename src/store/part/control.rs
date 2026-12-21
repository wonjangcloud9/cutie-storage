//! S3 Control tagging for local general purpose buckets. Route by both
//! control path and account header so ordinary object paths remain usable.
use super::*;
use quick_xml::events::Event;
use sha2::Sha256;

#[derive(Clone)]
pub(super) struct Input {
    bucket: String,
    action: Action,
}

#[derive(Clone)]
enum Action {
    List,
    Merge(TagSet),
    Remove(Vec<String>),
}

pub(super) fn matches(uri: &Uri, headers: &HeaderMap) -> bool {
    headers.contains_key("x-amz-account-id") && uri.path().starts_with("/v20180820/")
}

pub(super) async fn authorize(req: &mut S3Request<Body>, policy: Option<&Policy>) -> S3Result<()> {
    let name = match req.method {
        Method::GET => "ListTagsForResource",
        Method::POST => "TagResource",
        Method::DELETE => "UntagResource",
        _ => return Err(s3_error!(MethodNotAllowed)),
    };
    let account =
        header(&req.headers, "x-amz-account-id")?.ok_or_else(|| s3_error!(AccessDenied))?;
    let resource = decode(req.uri.path())?;
    let b = resource
        .strip_prefix("/v20180820/tags/arn:aws:s3:::")
        .filter(|v| s3s::path::check_bucket_name(v))
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    authorize_route(policy, req, b, RouteTarget::Tags(name, account)).await?;
    // Never allow a presigned object URL or an unsigned account selector to
    // become a control operation. s3s has already authenticated SigV4.
    let host = req
        .extensions
        .get::<crate::addressing::Bucket>()
        .map(|v| v.0.as_str());
    let signed = header(&req.headers, "authorization")?
        .and_then(|v| v.strip_prefix("AWS4-HMAC-SHA256 "))
        .and_then(|v| {
            v.split(',')
                .find_map(|field| field.trim().strip_prefix("SignedHeaders="))
        })
        .ok_or_else(|| s3_error!(AccessDenied))?;
    if host != Some(account)
        || !["host", "x-amz-account-id"]
            .iter()
            .all(|h| signed.split(';').any(|v| v == *h))
    {
        return Err(s3_error!(AccessDenied));
    }
    let bytes = &req
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    if header(&req.headers, "x-amz-content-sha256")?
        != Some(format!("{:x}", Sha256::digest(bytes)).as_str())
    {
        return Err(s3_error!(BadDigest));
    }
    if req.method != Method::POST && !bytes.is_empty() {
        return Err(s3_error!(InvalidRequest));
    }
    let action = match req.method {
        Method::GET if req.uri.query().is_none() => Action::List,
        Method::POST if req.uri.query().is_none() => {
            config_xml::verify_optional_checksum(req)?;
            Action::Merge(parse(bytes)?)
        }
        Method::DELETE => {
            let mut keys = Vec::new();
            for (k, v) in fields(&req.uri) {
                if k != "tagKeys" || v.is_empty() {
                    return Err(s3_error!(InvalidArgument));
                }
                keys.push(decode(v)?.into_owned());
            }
            if keys.is_empty() {
                return Err(s3_error!(InvalidArgument));
            }
            let tags = keys
                .iter()
                .map(|k| Tag {
                    key: Some(k.clone()),
                    value: Some(String::new()),
                })
                .collect::<Vec<_>>();
            tags::validate(&tags, 50)?;
            Action::Remove(keys)
        }
        _ => return Err(s3_error!(InvalidRequest)),
    };
    req.extensions.insert(Input {
        bucket: b.to_owned(),
        action,
    });
    Ok(())
}

fn parse(bytes: &[u8]) -> S3Result<TagSet> {
    parse_set(bytes, "TagResourceRequest", "Tags")
}
pub(crate) fn parse_set(bytes: &[u8], root_name: &str, list_name: &str) -> S3Result<TagSet> {
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = Vec::new();
    let mut tags = TagSet::new();
    let mut root = false;
    let mut list = false;
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(el) => {
                let name = el.name();
                let tag = name.as_ref();
                match (stack.last().map(String::as_str), tag) {
                    (None, name) if name == root_name && !root => root = true,
                    (Some(p), name) if p == root_name && name == list_name && !list => list = true,
                    (Some(p), "Tag") if p == list_name => tags.push(Tag {
                        key: None,
                        value: None,
                    }),
                    (Some("Tag"), "Key" | "Value") => {
                        let item = tags.last_mut().ok_or_else(|| s3_error!(MalformedXML))?;
                        let slot = if tag == "Key" {
                            &mut item.key
                        } else {
                            &mut item.value
                        };
                        if slot.replace(String::new()).is_some() {
                            return Err(s3_error!(MalformedXML));
                        }
                    }
                    _ => return Err(s3_error!(MalformedXML)),
                }
                stack.push(tag.to_owned());
            }
            Event::Text(t) => {
                let text = t.as_ref();
                match stack.last().map(String::as_str) {
                    Some(field @ ("Key" | "Value")) => {
                        let item = tags.last_mut().ok_or_else(|| s3_error!(MalformedXML))?;
                        let slot = if field == "Key" {
                            &mut item.key
                        } else {
                            &mut item.value
                        };
                        slot.as_mut()
                            .ok_or_else(|| s3_error!(MalformedXML))?
                            .push_str(text);
                    }
                    _ if text.trim().is_empty() => (),
                    _ => return Err(s3_error!(MalformedXML)),
                }
            }
            Event::End(_) => {
                stack.pop().ok_or_else(|| s3_error!(MalformedXML))?;
            }
            Event::Decl(_) if !root => (),
            Event::Eof if stack.is_empty() && !tags.is_empty() => break,
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
    tags::validate(&tags, 50)?;
    Ok(tags)
}

fn list(db: &Connection, b: &str) -> S3Result<S3Response<Body>> {
    bucket(db, b)?;
    let tags = controls::get::<TagSet>(db, b, "tags")?.unwrap_or_default();
    tags::validate(&tags, 50)?;
    list_xml(tags)
}
fn list_xml(tags: TagSet) -> S3Result<S3Response<Body>> {
    let mut out = String::from("<ListTagsForResourceResult><Tags>");
    for tag in tags {
        let (Some(key), Some(value)) = (tag.key, tag.value) else {
            return Err(s3_error!(InvalidTag));
        };
        out.push_str(&format!(
            "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
            quick_xml::escape::escape(&key),
            quick_xml::escape::escape(&value)
        ));
    }
    out.push_str("</Tags></ListTagsForResourceResult>");
    let mut response = S3Response::new(Body::from(out));
    response.headers.insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/xml"),
    );
    Ok(response)
}

pub(super) async fn call(store: &Store, input: Input) -> S3Result<S3Response<Body>> {
    let b = input.bucket;
    if matches!(input.action, Action::List) {
        return store.snapshot(move |db| list(&db, &b)).await;
    }
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &b)?;
            let enabled = controls::abac_tags(&tx, &b)?.is_some();
            let mut tags = controls::get::<TagSet>(&tx, &b, "tags")?.unwrap_or_default();
            tags::validate(&tags, 50)?;
            match input.action {
                Action::Merge(new) => {
                    tags.retain(|old| !new.iter().any(|n| n.key == old.key));
                    tags.extend(new);
                }
                Action::Remove(keys) => {
                    tags.retain(|tag| !tag.key.as_ref().is_some_and(|k| keys.contains(k)))
                }
                Action::List => return Err(s3_error!(InvalidRequest)),
            }
            tags::validate(&tags, 50)?;
            if tags.is_empty() {
                tx.execute(
                    "DELETE FROM bucket_settings WHERE bucket=? AND kind='tags'",
                    [&b],
                )
                .map_err(write_error)?;
            } else {
                controls::save(&tx, &b, "tags", &tags)?;
            }
            if enabled {
                controls::bind_tags(&tx, &b)?;
            }
            tx.commit().map_err(write_error)?;
            let mut response = S3Response::new(Body::empty());
            response.status = Some(hyper::StatusCode::NO_CONTENT);
            Ok(response)
        })
        .await
}

pub(super) async fn stripe(engine: &stripe::Engine, input: Input) -> S3Result<S3Response<Body>> {
    let listing = matches!(input.action, Action::List);
    let tags = engine
        .control_tags(input.bucket, !listing, move |tags| match input.action {
            Action::Merge(new) => {
                tags.retain(|old| !new.iter().any(|n| n.key == old.key));
                tags.extend(new);
            }
            Action::Remove(keys) => {
                tags.retain(|tag| !tag.key.as_ref().is_some_and(|k| keys.contains(k)))
            }
            Action::List => (),
        })
        .await?;
    if listing {
        return list_xml(tags);
    }
    let mut response = S3Response::new(Body::empty());
    response.status = Some(hyper::StatusCode::NO_CONTENT);
    Ok(response)
}

#[cfg(test)]
#[test]
fn fuzz_tagging_xml() {
    let seeds: &[&[u8]] =
        &[b"<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>"];
    let dictionary: &[&[u8]] = &[
        b"<",
        b">",
        b"</",
        b"<Tag>",
        b"&amp;",
        b"&#0;",
        b"<![CDATA[",
        b"<!DOCTYPE x>",
        b"<?xml?>",
    ];
    crate::fuzzing::run("tagging-xml", 7, 20_000, seeds, dictionary, |data| {
        let _ = parse(data);
    });
}
