//! Bucket CORS controls browser response visibility, never S3 authorization.
use super::*;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    header::{HeaderName, HeaderValue},
};
use s3s::Body;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS bucket_cors(
    bucket TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
    rules TEXT NOT NULL);";

fn legacy_host(value: &str) -> bool {
    compat::public_enabled()
        && !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
fn origin(value: &str) -> bool {
    if legacy_host(value) {
        return true;
    }
    let Some((scheme, host)) = value.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https")
        && !host.contains(['@', '*', '/', '?', '#', ',', '\\'])
        && host
            .parse::<hyper::http::uri::Authority>()
            .is_ok_and(|a| !a.host().is_empty())
}

fn allowed_pattern(value: &str) -> bool {
    value == "*"
        || origin(value)
        || (value.matches('*').count() == 1 && legacy_host(&value.replace('*', "probe")))
        || (value
            .split_once("://")
            .is_some_and(|(_, h)| h.starts_with("*."))
            && origin(&value.replacen("*.", "probe.", 1)))
}

fn valid(rule: &CORSRule) -> bool {
    !rule.allowed_methods.is_empty()
        && rule
            .allowed_methods
            .iter()
            .all(|m| matches!(m.as_str(), "GET" | "HEAD" | "PUT" | "POST" | "DELETE"))
        && !rule.allowed_origins.is_empty()
        && rule.allowed_origins.iter().all(|o| allowed_pattern(o))
        && rule.max_age_seconds.is_none_or(|n| n >= 0)
        && rule.id.as_ref().is_none_or(|s| s.len() <= 255)
        && rule
            .allowed_headers
            .iter()
            .flatten()
            .all(|s| s.matches('*').count() <= 1 && s.parse::<HeaderName>().is_ok())
        && rule
            .expose_headers
            .iter()
            .flatten()
            .all(|s| !s.contains('*') && s.parse::<HeaderName>().is_ok())
}

fn rule_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == value,
        Some((left, right)) => {
            value.len() >= left.len() + right.len()
                && value.starts_with(left)
                && value.ends_with(right)
        }
    }
}

#[async_trait::async_trait]
pub(crate) trait Rules: Send + Sync {
    async fn rules(&self, bucket: String) -> S3Result<CORSRules>;
}

#[async_trait::async_trait]
impl Rules for Store {
    async fn rules(&self, bucket: String) -> S3Result<CORSRules> {
        self.cors_rules(bucket).await
    }
}

pub(super) fn validated(req: S3Request<PutBucketCorsInput>) -> S3Result<(String, CORSRules)> {
    super::verify_xml(&req)?;
    let input = req.input;
    let rules = input.cors_configuration.cors_rules;
    if !(1..=100).contains(&rules.len()) || !rules.iter().all(valid) {
        return Err(s3_error!(InvalidArgument));
    }
    Ok((input.bucket, rules))
}

impl Store {
    pub(super) async fn put_cors(&self, req: S3Request<PutBucketCorsInput>) -> S3Result<()> {
        let (name, rules) = validated(req)?;
        let json = serde_json::to_string(&rules).map_err(internal)?;
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &name)?;
            tx.execute(
                "INSERT OR REPLACE INTO bucket_cors VALUES(?,?)",
                params![name, json],
            )
            .map_err(write_error)?;
            tx.commit().map_err(write_error)
        })
        .await
    }

    pub(super) async fn cors_rules(&self, name: String) -> S3Result<CORSRules> {
        self.snapshot(move |db| {
            bucket(&db, &name)?;
            let json: String = db
                .query_row(
                    "SELECT rules FROM bucket_cors WHERE bucket=?",
                    [name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(internal)?
                .ok_or_else(|| s3_error!(NoSuchCORSConfiguration))?;
            serde_json::from_str(&json).map_err(internal)
        })
        .await
    }

    pub(super) async fn delete_cors(&self, name: String) -> S3Result<()> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &name)?;
            tx.execute("DELETE FROM bucket_cors WHERE bucket=?", [name])
                .map_err(write_error)?;
            tx.commit().map_err(write_error)
        })
        .await
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) struct BrowserRequest {
    bucket: String,
    origin: String,
    method: String,
    requested: Vec<String>,
}

impl BrowserRequest {
    pub fn parse<T>(req: &Request<T>) -> Option<Self> {
        let source = single(req.headers(), "origin")?;
        if !origin(source) {
            return None;
        }
        let decoded = percent_encoding::percent_decode_str(req.uri().path())
            .decode_utf8()
            .ok()?;
        let host_bucket = req
            .extensions()
            .get::<crate::addressing::Bucket>()
            .map(|b| b.0.as_str());
        let path = s3s::path::parse_virtual_hosted_style(host_bucket, &decoded).ok()?;
        let bucket = path.get_bucket_name()?.to_string();
        let mut requested = Vec::new();
        let method = if req.method() == Method::OPTIONS {
            for value in req.headers().get_all("access-control-request-headers") {
                for h in value.to_str().ok()?.split(',') {
                    if requested.len() >= 128 {
                        return None;
                    }
                    requested.push(h.trim().parse::<HeaderName>().ok()?.to_string());
                }
            }
            single(req.headers(), "access-control-request-method")?
        } else {
            req.method().as_str()
        };
        Some(Self {
            bucket,
            origin: source.into(),
            method: method.into(),
            requested,
        })
    }

    async fn grant(self, db: &dyn Rules, headers: &mut HeaderMap, preflight: bool) -> Option<()> {
        let rules = db.rules(self.bucket).await.ok()?;
        for rule in rules {
            if !rule.allowed_methods.contains(&self.method) {
                continue;
            }
            let Some(pattern) = rule
                .allowed_origins
                .iter()
                .find(|pattern| rule_matches(pattern, &self.origin))
            else {
                continue;
            };
            if !self.requested.iter().all(|h| {
                rule.allowed_headers
                    .iter()
                    .flatten()
                    .any(|p| rule_matches(&p.to_ascii_lowercase(), h))
            }) {
                continue;
            }
            if preflight || compat::public_enabled() {
                headers.insert(
                    "access-control-allow-methods",
                    rule.allowed_methods.join(", ").parse().ok()?,
                );
            }
            if preflight {
                if !self.requested.is_empty() {
                    headers.insert(
                        "access-control-allow-headers",
                        self.requested.join(", ").parse().ok()?,
                    );
                }
                if let Some(age) = rule.max_age_seconds {
                    headers.insert("access-control-max-age", age.into());
                }
            } else if let Some(expose) = rule.expose_headers {
                headers.insert(
                    "access-control-expose-headers",
                    expose.join(", ").parse().ok()?,
                );
            }
            if pattern == "*" {
                headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
            } else {
                headers.insert("access-control-allow-origin", self.origin.parse().ok()?);
                headers.insert(
                    "access-control-allow-credentials",
                    HeaderValue::from_static("true"),
                );
            }
            return Some(());
        }
        None
    }
}

pub(crate) async fn preflight(db: &dyn Rules, browser: Option<BrowserRequest>) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    response.headers_mut().insert(
        "vary",
        HeaderValue::from_static(
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
        ),
    );
    let malformed = browser.is_none() && compat::public_enabled();
    if let Some(request) = browser
        && request
            .grant(db, response.headers_mut(), true)
            .await
            .is_some()
    {
        return response;
    }
    if malformed {
        *response.status_mut() = StatusCode::BAD_REQUEST;
        return response;
    }
    *response.status_mut() = StatusCode::FORBIDDEN;
    *response.body_mut() = Body::from(
        "<Error><Code>AccessDenied</Code><Message>CORS request denied</Message></Error>".to_owned(),
    );
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/xml"));
    response
}

pub(crate) async fn apply(
    db: &dyn Rules,
    browser: Option<BrowserRequest>,
    headers: &mut HeaderMap,
) {
    headers.append("vary", HeaderValue::from_static("Origin"));
    if let Some(request) = browser {
        request.grant(db, headers, false).await;
    }
}
