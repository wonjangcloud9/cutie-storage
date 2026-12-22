//! Bounded HTTPS extension for non-seekable SDK uploads. In MinIO compatibility
//! mode a chunked body whose SHA-256 is signed is measured over HTTP as well.
use hyper::{Request, Response, StatusCode, body::Body as _};
use s3s::{
    Body,
    config::{S3Config, S3ConfigProvider},
    service::S3Service,
};
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

const DECODED: &str = "x-amz-decoded-content-length";
static SLOTS: Semaphore = Semaphore::const_new(2);

tokio::task_local! { static INFERRED: (); }

tokio::task_local! { static EXPRESS_LIST: (); }

tokio::task_local! {static RESPONSE: ();}
pub struct Config {
    response: Arc<S3Config>,
    directory: Arc<S3Config>,
    normal: Arc<S3Config>,
    inferred: Arc<S3Config>,
}

impl Config {
    pub fn new(config: S3Config) -> Self {
        let mut response = config.clone();
        response.sig_v4_allowed_services = vec!["s3-object-lambda".into()];
        response.allow_presigned_url = false;
        response.custom_route_max_body_size = Some(1024 * 1024);
        let mut directory = config.clone();
        directory.sig_v4_allowed_services = vec!["s3express".into()];
        directory.allow_presigned_url = false;
        let mut inferred = config.clone();
        inferred.unsigned_amz_header_allowlist.push(DECODED.into());
        Self {
            directory: Arc::new(directory),
            response: Arc::new(response),
            normal: Arc::new(config),
            inferred: Arc::new(inferred),
        }
    }
}

impl S3ConfigProvider for Config {
    fn snapshot(&self) -> Arc<S3Config> {
        if RESPONSE.try_with(|_| ()).is_ok() {
            return self.response.clone();
        }
        if EXPRESS_LIST.try_with(|_| ()).is_ok() {
            return self.directory.clone();
        }
        if INFERRED.try_with(|_| ()).is_ok() {
            self.inferred.clone()
        } else {
            self.normal.clone()
        }
    }
}

fn candidate(
    req: &Request<Body>,
    virtual_bucket: bool,
    secure: bool,
    compat: bool,
) -> Option<bool> {
    let h = req.headers();
    let path = req.uri().path().strip_prefix('/')?;
    if req.method() != "PUT"
        || path.is_empty()
        || (!virtual_bucket
            && !path
                .split_once('/')
                .is_some_and(|(b, k)| !b.is_empty() && !k.is_empty()))
        || h.contains_key(DECODED)
        || h.contains_key("content-length")
        || h.contains_key("x-amz-copy-source")
        || h.get("transfer-encoding")? != "chunked"
        || h.get_all("authorization").iter().count() != 1
        || h.get_all("x-amz-content-sha256").iter().count() != 1
        || req.uri().query().is_some_and(|q| {
            !q.split('&').all(|s| {
                matches!(
                    s.split('=').next(),
                    Some("x-id" | "uploadId" | "partNumber")
                )
            })
        })
    {
        return None;
    }
    let auth = h.get("authorization")?.to_str().ok()?;
    if !auth.starts_with("AWS4-HMAC-SHA256 ") || auth.to_ascii_lowercase().contains(DECODED) {
        return None;
    }
    match h.get("x-amz-content-sha256")?.to_str().ok()? {
        // The signature covers the digest, which the store compares with the
        // decoded bytes. No later stage trusts the measured length alone.
        digest
            if compat
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
                && !h.contains_key("x-amz-trailer") =>
        {
            Some(false)
        }
        _ if !secure => None,
        "UNSIGNED-PAYLOAD" if !h.contains_key("x-amz-trailer") => Some(false),
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
            if h.contains_key("x-amz-trailer")
                && h.get("content-encoding")?
                    .to_str()
                    .ok()?
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("aws-chunked")) =>
        {
            Some(true)
        }
        _ => None,
    }
}

// Only measure frames. s3s still decodes the original bytes and the store
// verifies the declared checksum against the resulting plaintext.
fn decoded(mut wire: &[u8], name: &[u8]) -> Option<usize> {
    let mut size = 0usize;
    for _ in 0..=65536 {
        let end = wire.iter().take(9).position(|&v| v == b'\r')?;
        let digits = &wire[..end];
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let n = usize::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        wire = wire[end..].strip_prefix(b"\r\n")?;
        if n == 0 {
            let line = wire.strip_suffix(b"\r\n\r\n")?;
            let value = line.strip_prefix(name)?.strip_prefix(b":")?;
            return (!value.is_empty()
                && value.len() <= 128
                && !value.iter().any(u8::is_ascii_control))
            .then_some(size);
        }
        wire = wire.get(n..)?.strip_prefix(b"\r\n")?;
        size = size.checked_add(n)?;
    }
    None
}

fn error(status: StatusCode, code: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(Body::from(format!("<Error><Code>{code}</Code></Error>")))
        .unwrap()
}

async fn read(body: &mut Body, cap: usize) -> Result<Vec<u8>, StatusCode> {
    let mut buf = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
        let bytes = frame
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .into_data()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if bytes.len() > cap - buf.len() {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if buf.len() + bytes.len() > buf.capacity() {
            let next = cap.min((buf.capacity() * 2).max(buf.len() + bytes.len()));
            buf.reserve_exact(next - buf.len());
        }
        buf.extend_from_slice(&bytes);
    }
    Ok(buf)
}

pub async fn dispatch(
    s3: &S3Service,
    mut req: Request<Body>,
    secure: bool,
    virtual_bucket: bool,
) -> Result<Response<Body>, s3s::HttpError> {
    if crate::store::part::response::matches(req.method(), req.uri(), req.headers()) {
        return RESPONSE.scope((), s3.call(req)).await;
    }
    // Keep the express signature scope separate and restricted to signed
    // root listing. The custom route validates the complete query after SigV4.
    if !virtual_bucket
        && req.method() == "GET"
        && req.uri().path() == "/"
        && req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("/s3express/aws4_request"))
    {
        return EXPRESS_LIST.scope((), s3.call(req)).await;
    }
    let compat = crate::store::minio_compat();
    let Some(trailer) = candidate(&req, virtual_bucket, secure, compat) else {
        return s3.call(req).await;
    };
    let Ok(_slot) = SLOTS.try_acquire() else {
        return Ok(error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown"));
    };
    let cap = crate::store::LIMIT;
    let max = cap + crate::store::representation::framing(req.headers(), cap);
    let wire = match tokio::time::timeout(Duration::from_secs(30), read(req.body_mut(), max)).await
    {
        Ok(Ok(data)) => data,
        Ok(Err(StatusCode::PAYLOAD_TOO_LARGE)) => {
            return Ok(error(StatusCode::BAD_REQUEST, "EntityTooLarge"));
        }
        Ok(Err(_)) => return Ok(error(StatusCode::BAD_REQUEST, "InvalidRequest")),
        Err(_) => return Ok(error(StatusCode::REQUEST_TIMEOUT, "RequestTimeout")),
    };
    if !trailer {
        *req.body_mut() = Body::from(wire);
        return s3.call(req).await;
    }
    let Some(size) = decoded(&wire, req.headers()["x-amz-trailer"].as_bytes()) else {
        return Ok(error(StatusCode::BAD_REQUEST, "InvalidRequest"));
    };
    if size > cap {
        return Ok(error(StatusCode::BAD_REQUEST, "EntityTooLarge"));
    }
    // Only this server-generated field can be unsigned. Never enter this
    // scope for a supplied field, a signed missing field or a presigned URL.
    req.headers_mut().insert(DECODED, size.into());
    *req.body_mut() = Body::from(wire);
    INFERRED.scope((), s3.call(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_frames() {
        let valid = b"2\r\nab\r\n1\r\nc\r\n0\r\ncrc:1234\r\n\r\n";
        assert_eq!(decoded(valid, b"crc"), Some(3));
        assert_eq!(decoded(valid, b"other"), None);
        for end in 0..valid.len() {
            assert_eq!(decoded(&valid[..end], b"crc"), None)
        }
        for bad in [
            b"+1\r\na\r\n0\r\ncrc:ok\r\n\r\n".as_slice(),
            b"ffffffff\r\n",
            b"0\r\ncrc:a\r\ncrc:b\r\n\r\n",
            b"0\r\ncrc:a\r\n\r\nextra",
        ] {
            assert_eq!(decoded(bad, b"crc"), None);
        }
    }

    #[test]
    fn plain_http_needs_a_signed_digest_and_the_option() {
        let request = |digest: &str| {
            Request::put("/bucket/key")
                .header("transfer-encoding", "chunked")
                .header("authorization", "AWS4-HMAC-SHA256 Credential=a/b")
                .header("x-amz-content-sha256", digest)
                .body(Body::empty())
                .unwrap()
        };
        let signed = request(&"a".repeat(64));
        assert_eq!(candidate(&signed, false, false, true), Some(false));
        assert_eq!(candidate(&signed, false, false, false), None);
        assert_eq!(candidate(&signed, false, true, false), None);
        for digest in ["UNSIGNED-PAYLOAD", "", "a", &"g".repeat(64)] {
            assert_eq!(candidate(&request(digest), false, false, true), None);
        }
        assert_eq!(
            candidate(&request("UNSIGNED-PAYLOAD"), false, true, false),
            Some(false)
        );
    }

    #[tokio::test]
    async fn exact_wire_limit() {
        assert_eq!(read(&mut Body::from(vec![1; 4]), 4).await.unwrap().len(), 4);
        assert_eq!(
            read(&mut Body::from(vec![1; 5]), 4).await.unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
