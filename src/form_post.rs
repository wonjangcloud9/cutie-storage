//! Optional legacy browser POST for single-user development stores. This
//! validates the signed policy, never an Authorization header or a query URL.
use crate::store::{LIMIT, Store};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{Request, Response, StatusCode, header};
use s3s::{Body, S3, S3Request, dto::PutObjectInput};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub fn legacy(raw: &[u8]) -> bool {
    let preamble = &raw[..raw.len().min(132 * 1024)];
    let head =
        &preamble[..memchr::memmem::find(preamble, b"name=\"file\"").unwrap_or(preamble.len())];
    let head = head.to_ascii_lowercase();
    memchr::memmem::find(&head, b"name=\"x-amz-algorithm\"").is_none()
        && (crate::store::compat::public_enabled()
            || memchr::memmem::find(&head, b"name=\"awsaccesskeyid\"").is_some())
}

fn encoded(s: &str) -> String {
    const ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    percent_encoding::utf8_percent_encode(s, ESCAPE).to_string()
}

type Fields = BTreeMap<String, String>;
type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;

pub struct Browser {
    access: String,
    signing: hmac::Key,
}

fn split<'a>(data: &'a [u8], delimiter: &[u8]) -> Result<(&'a [u8], &'a [u8])> {
    let i = memchr::memmem::find(data, delimiter).ok_or(BAD)?;
    Ok((&data[..i], &data[i + delimiter.len()..]))
}

// Accept the browser subset only. The file must be last. Reject ambiguous
// field names, header folding, path components in filenames and nested parts.
fn form<'a>(boundary: &str, data: &'a [u8]) -> Result<(Fields, &'a [u8])> {
    let boundary = boundary.trim_matches('"');
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
    {
        return Err(BAD);
    }
    let start = format!("--{boundary}");
    let marker = format!("\r\n{start}");
    let mut rest = data.strip_prefix(start.as_bytes()).ok_or(BAD)?;
    let mut fields = Fields::new();
    for _ in 0..64 {
        let (headers, content) = split(rest.strip_prefix(b"\r\n").ok_or(BAD)?, b"\r\n\r\n")?;
        if headers.len() > 4096 {
            return Err(BAD);
        }
        let mut name = None;
        let mut filename = None;
        for line in std::str::from_utf8(headers).map_err(|_| BAD)?.split("\r\n") {
            if line.starts_with("Content-Type: ") {
                continue;
            }
            let args = line
                .strip_prefix("Content-Disposition: form-data; ")
                .ok_or(BAD)?;
            for field in args.split("; ") {
                let (k, v) = field.split_once("=\"").ok_or(BAD)?;
                let v = v.strip_suffix('"').ok_or(BAD)?;
                if v.contains(['"', '\r', '\n', '\0']) {
                    return Err(BAD);
                }
                match k {
                    "name" if name.is_none() => name = Some(v.to_ascii_lowercase()),
                    "filename" if filename.is_none() => filename = Some(v),
                    _ => return Err(BAD),
                }
            }
        }
        let name = name.ok_or(BAD)?;
        let (value, next) = split(content, marker.as_bytes())?;
        if name == "file" {
            if !matches!(next, b"--\r\n" | b"--") {
                return Err(BAD);
            }
            let key = fields.get_mut("key").ok_or(BAD)?;
            if key.contains("${filename}") {
                let file = filename.filter(|v| !v.contains(['/', '\\'])).ok_or(BAD)?;
                *key = key.replace("${filename}", file);
            }
            if key.is_empty() || key.len() > 1024 || key.contains('\0') {
                return Err(BAD);
            }
            return Ok((fields, value));
        }
        if value.len() > 65536 || data.len() - next.len() > 128 * 1024 {
            return Err(BAD);
        }
        let text = std::str::from_utf8(value).map_err(|_| BAD)?;
        if fields.insert(name, text.to_owned()).is_some() {
            return Err(BAD);
        }
        rest = next;
    }
    Err(BAD)
}

impl Browser {
    pub fn new(access: &str, secret: &str) -> Self {
        Self {
            access: access.into(),
            signing: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes()),
        }
    }
    fn verify(&self, fields: &mut Fields, bucket: &str, size: u64) -> Result<()> {
        if fields.remove("awsaccesskeyid").ok_or(BAD)? != self.access {
            return Err(DENIED);
        }
        let policy = fields.remove("policy").ok_or(BAD)?;
        let signature = STANDARD
            .decode(fields.remove("signature").ok_or(BAD)?)
            .map_err(|_| DENIED)?;
        hmac::verify(&self.signing, policy.as_bytes(), &signature).map_err(|_| DENIED)?;
        let policy: Value =
            serde_json::from_slice(&STANDARD.decode(policy).map_err(|_| BAD)?).map_err(|_| BAD)?;
        let expiry = policy["expiration"]
            .as_str()
            .filter(|v| v.as_bytes().get(10) == Some(&b'T'))
            .ok_or(BAD)?;
        if OffsetDateTime::parse(expiry, &Rfc3339).map_err(|_| BAD)? <= OffsetDateTime::now_utc() {
            return Err(DENIED);
        }
        if fields
            .insert("bucket".into(), bucket.into())
            .is_some_and(|provided| provided != bucket)
        {
            return Err(DENIED);
        }
        let mut covered = BTreeSet::new();
        for rule in policy["conditions"].as_array().ok_or(BAD)? {
            let (name, prefix, expected) = if let Some(map) = rule.as_object() {
                if map.len() != 1 {
                    return Err(BAD);
                }
                let (k, v) = map.iter().next().ok_or(BAD)?;
                (k.to_ascii_lowercase(), false, v.as_str().ok_or(BAD)?)
            } else {
                let [op, k, v] = rule.as_array().ok_or(BAD)?.as_slice() else {
                    return Err(BAD);
                };
                let op = op.as_str().ok_or(BAD)?.to_ascii_lowercase();
                if op == "content-length-range" {
                    if !(k.as_u64().ok_or(BAD)?..=v.as_u64().ok_or(BAD)?).contains(&size) {
                        return Err(BAD);
                    }
                    continue;
                }
                if op != "eq" && op != "starts-with" {
                    return Err(BAD);
                }
                (
                    k.as_str()
                        .and_then(|s| s.strip_prefix('$'))
                        .ok_or(BAD)?
                        .to_ascii_lowercase(),
                    op == "starts-with",
                    v.as_str().ok_or(BAD)?,
                )
            };
            let actual = fields.get(&name).ok_or(DENIED)?;
            let matches = if !prefix {
                actual == expected
            } else if name == "content-type" {
                actual.split(',').all(|v| v.starts_with(expected))
            } else {
                name != "bucket" && actual.starts_with(expected)
            };
            if !matches {
                return Err(DENIED);
            }
            covered.insert(name);
        }
        if fields.keys().any(|k| {
            !covered.contains(k) && !k.starts_with("x-ignore-") && k != "x-amz-checksum-sha256"
        }) {
            return Err(DENIED);
        }
        Ok(())
    }
    pub async fn handle(
        &self,
        db: &Store,
        req: &mut Request<Body>,
        boundary: &str,
    ) -> Result<Response<Body>> {
        if req.uri().query().is_some()
            || req.headers().contains_key(header::AUTHORIZATION)
            || req
                .headers()
                .keys()
                .any(|v| v.as_str().starts_with("x-amz-"))
            || req.headers().get_all(header::CONTENT_TYPE).iter().count() != 1
        {
            return Err(BAD);
        }
        let raw = req
            .body_mut()
            .store_all_limited(LIMIT)
            .await
            .map_err(|_| BAD)?;
        let bucket = req
            .uri()
            .path()
            .trim_start_matches('/')
            .trim_end_matches('/');
        if !s3s::path::check_bucket_name(bucket) {
            return Err(BAD);
        }
        let (mut fields, file) = form(boundary, &raw)?;
        let anonymous = !["policy", "signature", "awsaccesskeyid"]
            .iter()
            .any(|k| fields.contains_key(*k));
        let mut extensions = hyper::http::Extensions::new();
        if anonymous {
            if !crate::store::compat::public_enabled() || fields.contains_key("bucket") {
                return Err(DENIED);
            }
            extensions.insert(crate::security::Anonymous);
        } else {
            self.verify(&mut fields, bucket, file.len() as u64)?;
        }
        if let Some(checksum) = fields.remove("x-amz-checksum-sha256") {
            use sha2::{Digest, Sha256};
            if checksum != STANDARD.encode(Sha256::digest(file)) {
                return Err(BAD);
            }
        }
        let redirect = fields.remove("success_action_redirect");
        if let Some(url) = &redirect {
            let host = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .ok_or(BAD)?;
            if anonymous
                || url != &format!("http://{host}/{bucket}")
                || !host
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|addr| addr.ip().is_loopback())
            {
                return Err(DENIED);
            }
        }
        let status = match fields.remove("success_action_status").as_deref() {
            Some("201") => StatusCode::CREATED,
            Some("200") => StatusCode::OK,
            _ => StatusCode::NO_CONTENT,
        };
        let mut input = PutObjectInput::builder()
            .bucket(bucket.to_owned())
            .key(fields.remove("key").ok_or(BAD)?)
            .build()
            .map_err(|_| BAD)?;
        input.content_length = Some(file.len() as i64);
        input.body = Some(Body::from(file.to_vec()).into());
        input.content_type = fields.remove("content-type");
        if let Some(acl) = fields.remove("acl")
            && acl != "private"
        {
            if acl != "public-read" || !crate::store::compat::public_enabled() {
                return Err(DENIED);
            }
            input.acl = Some(acl.into());
        }
        if let Some(raw) = fields.remove("tagging") {
            let tags = crate::store::part::control::parse_set(raw.as_bytes(), "Tagging", "TagSet")
                .map_err(|_| BAD)?;
            input.tagging = Some(
                tags.iter()
                    .map(|t| {
                        format!(
                            "{}={}",
                            encoded(t.key.as_deref().unwrap_or_default()),
                            encoded(t.value.as_deref().unwrap_or_default())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
        let key = input.key.clone();
        fields.remove("bucket");
        for (name, value) in fields {
            if name.starts_with("x-ignore-") {
                continue;
            }
            let k = name.strip_prefix("x-amz-meta-").ok_or(BAD)?;
            header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| BAD)?;
            header::HeaderValue::from_str(&value).map_err(|_| BAD)?;
            input
                .metadata
                .get_or_insert_with(Default::default)
                .insert(k.into(), value);
        }
        let result = db
            .put_object(S3Request {
                input,
                method: hyper::Method::POST,
                uri: req.uri().clone(),
                headers: Default::default(),
                extensions,
                credentials: None,
                region: None,
                service: None,
                trailing_headers: None,
            })
            .await
            .map_err(|e| e.status_code().unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))?;
        let mut resp = Response::builder().status(status);
        let mut body = Body::empty();
        if let Some(s3s::dto::ETag::Strong(etag)) = result.output.e_tag {
            if let Some(url) = redirect {
                resp = resp.status(StatusCode::SEE_OTHER).header(
                    header::LOCATION,
                    format!(
                        "{url}?bucket={bucket}&key={}&etag=%22{}%22",
                        encoded(&key),
                        encoded(&etag)
                    ),
                );
            } else if status == StatusCode::CREATED {
                resp = resp.header(header::CONTENT_TYPE, "application/xml");
                body = Body::from(format!(
                    "<PostResponse><Location>/{bucket}/{}</Location><Bucket>{bucket}</Bucket><Key>{}</Key><ETag>&quot;{etag}&quot;</ETag></PostResponse>",
                    encoded(&key),
                    quick_xml::escape::escape(&key)
                ));
            }
            resp = resp.header(header::ETAG, format!("\"{etag}\""));
        }
        if let Some(v) = result.output.version_id {
            resp = resp.header("x-amz-version-id", v);
        }
        resp.body(body).map_err(|_| BAD)
    }
}
