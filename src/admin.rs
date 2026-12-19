//! Administrative JSON API under `/_cutie/admin/`, for the installation's admin
//! credential only (the console's Basic credential).
//!
//! Writes require `Content-Type: application/json` or no body, and PUT or DELETE,
//! so a browser that cached the credential cannot be driven by a cross-site form.
use crate::store::Store;
use hyper::{Method, Request, Response, StatusCode, body::Incoming};
use s3s::Body;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

const LIMIT: usize = 4096;

fn reply(status: StatusCode, value: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(value.to_string() + "\n"))
        .unwrap()
}

fn error(status: StatusCode, message: &str) -> Response<Body> {
    reply(status, json!({ "error": message }))
}

async fn read(body: Incoming) -> Option<Vec<u8>> {
    use hyper::body::Body as _;
    let mut body = std::pin::pin!(body);
    let mut out = Vec::new();
    while let Some(frame) = futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
        if let Ok(data) = frame.ok()?.into_data() {
            out.extend_from_slice(&data);
            if out.len() > LIMIT {
                return None;
            }
        }
    }
    Some(out)
}

// Records who changed what before the change, like an S3 request.
async fn audited(operation: &str, detail: Value) -> bool {
    let mut request = json!({ "actor": "admin", "operation": operation });
    if let (Value::Object(r), Value::Object(d)) = (&mut request, detail) {
        r.extend(d);
    }
    match crate::audit::CURRENT.try_with(|c| c.authenticated(request)) {
        Ok(delivery) => delivery.await.is_ok(),
        // No audit context: development mode, nothing to record.
        Err(_) => true,
    }
}

pub async fn handle(
    req: Request<Incoming>,
    db: Option<Store>,
    auth: &str,
    read_only: bool,
) -> Response<Body> {
    let mut headers = req.headers().get_all("authorization").iter();
    let credential = headers.next().filter(|_| headers.next().is_none());
    if !credential.is_some_and(|v| bool::from(v.as_bytes().ct_eq(auth.as_bytes()))) {
        let mut r = error(StatusCode::UNAUTHORIZED, "admin credential required");
        r.headers_mut().insert(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("Basic realm=\"Cutie Storage\""),
        );
        return r;
    }
    let Some(db) = db else {
        return error(
            StatusCode::NOT_FOUND,
            "the admin API needs the default engine",
        );
    };
    let path = req.uri().path().to_owned();
    let route: Vec<&str> = path
        .trim_start_matches("/_cutie/admin/")
        .split('/')
        .collect();
    let method = req.method().clone();
    if method != Method::GET && read_only {
        return error(StatusCode::METHOD_NOT_ALLOWED, "read-only snapshot");
    }
    match (method, route.as_slice()) {
        (Method::GET, ["quotas"]) => match db.quotas().await {
            Ok(list) => reply(StatusCode::OK, json!({ "buckets": list })),
            Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
        },
        (Method::PUT, ["quotas", bucket]) => {
            let bucket = (*bucket).to_owned();
            let json_body = req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
                });
            if !json_body {
                return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "send application/json");
            }
            let Some(body) = read(req.into_body()).await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "body over 4 KiB");
            };
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Quota {
                bytes: i64,
            }
            let quota = match serde_json::from_slice::<Quota>(&body) {
                Ok(q) if q.bytes > 0 => q,
                _ => {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "expected {\"bytes\": positive integer}",
                    );
                }
            };
            if !audited(
                "PutBucketQuota",
                json!({ "bucket": bucket, "bytes": quota.bytes }),
            )
            .await
            {
                return error(StatusCode::SERVICE_UNAVAILABLE, "audit delivery failed");
            }
            quota_result(db.set_quota(bucket, Some(quota.bytes)).await)
        }
        (Method::DELETE, ["quotas", bucket]) => {
            let bucket = (*bucket).to_owned();
            if !audited("DeleteBucketQuota", json!({ "bucket": bucket })).await {
                return error(StatusCode::SERVICE_UNAVAILABLE, "audit delivery failed");
            }
            quota_result(db.set_quota(bucket, None).await)
        }
        (_, ["quotas"] | ["quotas", _]) => {
            error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => error(StatusCode::NOT_FOUND, "unknown admin route"),
    }
}

fn quota_result(r: s3s::S3Result<()>) -> Response<Body> {
    match r {
        Ok(()) => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap(),
        Err(e) if e.code().as_str() == "NoSuchBucket" => {
            error(StatusCode::NOT_FOUND, "no such bucket")
        }
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
}
