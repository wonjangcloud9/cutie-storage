//! A bounded local rendezvous between a signed administrator GET and a
//! separately signed WriteGetObjectResponse. No callback ever writes a key.
use super::*;
use hyper::body::Bytes;
use sha2::Sha256;
use std::{collections::HashMap, sync::LazyLock, time::Instant};
use tokio::sync::{Semaphore, oneshot};

const TOKEN: &str = "x-amz-cutie-transform-token";
static SLOTS: Semaphore = Semaphore::const_new(4);
struct Pending {
    bucket: String,
    expires: Instant,
    sender: Option<oneshot::Sender<Bytes>>,
}
static REQUESTS: LazyLock<Mutex<HashMap<[u8; 32], Pending>>> = LazyLock::new(Mutex::default);

#[derive(Clone)]
pub(super) struct Callback {
    bucket: String,
    token: [u8; 32],
    data: Bytes,
}

fn signed<'a>(headers: &'a HeaderMap, name: &str) -> S3Result<&'a str> {
    let fields = header(headers, "authorization")?
        .and_then(|v| v.strip_prefix("AWS4-HMAC-SHA256 "))
        .and_then(|v| {
            v.split(',')
                .find_map(|f| f.trim().strip_prefix("SignedHeaders="))
        })
        .ok_or_else(|| s3_error!(AccessDenied))?;
    if !fields.split(';').any(|f| f == name) {
        return Err(s3_error!(AccessDenied));
    }
    header(headers, name)?.ok_or_else(|| s3_error!(InvalidRequest))
}

fn digest(s: &str) -> S3Result<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(Sha256::digest(s.as_bytes()).into())
}

pub(crate) fn matches(m: &Method, uri: &Uri, h: &HeaderMap) -> bool {
    *m == Method::POST
        && uri.path() == "/WriteGetObjectResponse"
        && h.contains_key("x-amz-request-route")
}

pub(super) async fn authorize(req: &mut S3Request<Body>, policy: Option<&Policy>) -> S3Result<()> {
    let policy = policy.ok_or_else(|| s3_error!(AccessDenied))?;
    let route = signed(&req.headers, "x-amz-request-route")?;
    authorize_route(Some(policy), req, route, RouteTarget::Response).await?;
    if !s3s::path::check_bucket_name(route)
        || req.service.as_deref() != Some("s3-object-lambda")
        || req
            .uri
            .query()
            .is_some_and(|s| !s.is_empty() && s != "x-id=WriteGetObjectResponse")
        || req
            .extensions
            .get::<crate::addressing::Bucket>()
            .is_some_and(|b| b.0 != route)
    {
        return Err(s3_error!(InvalidRequest));
    }
    let token = digest(signed(&req.headers, "x-amz-request-token")?)?;
    if signed(&req.headers, "x-amz-fwd-status")? != "200"
        || req
            .headers
            .keys()
            .any(|h| h.as_str().starts_with("x-amz-fwd-") && h != "x-amz-fwd-status")
    {
        return Err(s3_error!(NotImplemented));
    }
    let data = req
        .input
        .store_all_limited(1024 * 1024)
        .await
        .map_err(|_| s3_error!(EntityTooLarge))?;
    if let Some(hash) = header(&req.headers, "x-amz-content-sha256")?
        && hash != "UNSIGNED-PAYLOAD"
        && hash != format!("{:x}", Sha256::digest(&data))
    {
        return Err(s3_error!(BadDigest));
    }
    req.extensions.insert(Callback {
        bucket: route.to_owned(),
        token,
        data,
    });
    Ok(())
}

fn missing() -> S3Error {
    let mut e = S3Error::new(s3s::S3ErrorCode::Custom("NoSuchRequest".into()));
    e.set_status_code(hyper::StatusCode::NOT_FOUND);
    e
}

pub(super) fn deliver(c: Callback) -> S3Result<S3Response<Body>> {
    let sender = REQUESTS
        .lock()
        .map_err(internal)?
        .get_mut(&c.token)
        .filter(|p| p.bucket == c.bucket && p.expires > Instant::now())
        .and_then(|p| p.sender.take())
        .ok_or_else(missing)?;
    sender.send(c.data).map_err(|_| missing())?;
    Ok(S3Response::new(Body::empty()))
}

pub(in crate::store) async fn receive(
    store: &Store,
    r: &S3Request<GetObjectInput>,
) -> S3Result<Option<S3Response<GetObjectOutput>>> {
    receive_for(Some(store), None, r).await
}
pub(in crate::store) async fn receive_for(
    store: Option<&Store>,
    engine: Option<&stripe::Engine>,
    r: &S3Request<GetObjectInput>,
) -> S3Result<Option<S3Response<GetObjectOutput>>> {
    if !r.headers.contains_key(TOKEN) {
        return Ok(None);
    }
    if !matches!(
        r.extensions.get::<crate::security::Principal>(),
        Some(crate::security::Principal::Admin)
    ) || (store.and_then(|s| s.key.as_ref()).is_none() && engine.is_none())
    {
        return Err(s3_error!(AccessDenied));
    }
    let token = digest(signed(&r.headers, TOKEN)?)?;
    let i = &r.input;
    if i.range.is_some()
        || i.version_id.is_some()
        || i.part_number.is_some()
        || i.if_match.is_some()
        || i.if_none_match.is_some()
        || i.if_modified_since.is_some()
        || i.if_unmodified_since.is_some()
        || r.uri
            .query()
            .is_some_and(|q| !q.is_empty() && q != "x-id=GetObject")
    {
        return Err(s3_error!(InvalidRequest));
    }
    let _slot = SLOTS.try_acquire().map_err(|_| s3_error!(SlowDown))?;
    // Resolve the source under ordinary GET policy without retaining a DB
    // snapshot while awaiting the independent processor.
    let b = i.bucket.clone();
    let k = i.key.clone();
    if let Some(engine) = engine {
        engine.callback_source(b, k).await?
    } else {
        store
            .ok_or_else(|| s3_error!(AccessDenied))?
            .snapshot(move |db| {
                bucket(&db, &b)?;
                policy::read(&db, &b, &k, None)?;
                tags::target(&db, &b, &k, None)?;
                if tiering::state(&db, &b, &k)?.is_some_and(|s| s.1) {
                    return Err(s3_error!(InvalidObjectState));
                }
                Ok(())
            })
            .await?;
    }
    let (tx, rx) = oneshot::channel();
    {
        let mut map = REQUESTS.lock().map_err(internal)?;
        let now = Instant::now();
        map.retain(|_, p| p.expires > now);
        if map.len() >= 4096 {
            return Err(s3_error!(SlowDown));
        }
        if map.contains_key(&token) {
            return Err(s3_error!(InvalidRequest));
        }
        map.insert(
            token,
            Pending {
                bucket: i.bucket.clone(),
                expires: now + Duration::from_secs(900),
                sender: Some(tx),
            },
        );
    }
    let data = tokio::time::timeout(Duration::from_secs(12), rx)
        .await
        .map_err(|_| s3_error!(RequestTimeout))?
        .map_err(|_| s3_error!(InternalError))?;
    let mut result = S3Response::new(GetObjectOutput {
        content_length: Some(data.len() as i64),
        checksum_sha256: i
            .checksum_mode
            .as_ref()
            .map(|_| STANDARD.encode(Sha256::digest(&data))),
        body: Some(StreamingBlob::from_bytes(data)),
        ..Default::default()
    });
    result.headers.insert(
        "cache-control",
        hyper::header::HeaderValue::from_static("no-store"),
    );
    Ok(Some(result))
}
