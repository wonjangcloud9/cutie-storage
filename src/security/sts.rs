//! Process-local STS sessions. Only the exact issuing key determines scope.
//! The STS service never dispatches to storage, and vice versa.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{HeaderMap, Method, Uri, http::Extensions};
use s3s::{
    Body, S3Response,
    auth::{S3Auth, SecretKey},
    route::S3Route,
    service::{S3Service, S3ServiceBuilder},
};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const PER_KEY: usize = 64;
const TOTAL: usize = 4096;
pub(crate) const MAX_BODY: usize = 4096;

struct Session {
    parent: String,
    secret: SecretKey,
    token: [u8; 32],
    deadline: expiry::Deadline,
}

#[derive(Clone, Default)]
pub(super) struct Sessions(Arc<Mutex<HashMap<String, Session>>>);

#[derive(Clone)]
pub(crate) struct Keys {
    permanent: Arc<SimpleAuth>,
    sessions: Sessions,
}

#[async_trait::async_trait]
impl S3Auth for Keys {
    async fn get_secret_key(&self, key: &str) -> S3Result<SecretKey> {
        if let Some(secret) = self.permanent.lookup(key) {
            return Ok(secret.clone());
        }
        let mut sessions = self
            .sessions
            .0
            .lock()
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        if sessions.get(key).is_some_and(|s| !s.deadline.active()) {
            sessions.remove(key);
        }
        sessions
            .get(key)
            .map(|s| s.secret.clone())
            .ok_or_else(|| s3_error!(InvalidAccessKeyId))
    }
}

struct Endpoint(Policy);
impl s3s::S3 for Endpoint {}

pub(crate) fn build(auth: SimpleAuth, policy: Option<&Policy>) -> (Keys, Option<S3Service>) {
    let keys = Keys {
        permanent: Arc::new(auth),
        sessions: policy.map(|p| p.sessions.clone()).unwrap_or_default(),
    };
    let Some(p) =
        policy.filter(|p| p.archive.is_none() && p.users.values().any(|u| u.session_tokens))
    else {
        return (keys, None);
    };
    let mut builder = S3ServiceBuilder::new(Endpoint(p.clone()));
    let mut cfg = s3s::config::S3Config::default();
    cfg.enable_sig_v2 = false;
    cfg.allow_presigned_url = false;
    cfg.allow_post_signature = false;
    cfg.unsigned_amz_header_allowlist.clear();
    cfg.sig_v4_allowed_services = vec!["sts".into()];
    cfg.custom_route_max_body_size = Some(MAX_BODY as u64);
    builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
        cfg,
    ))));
    builder.set_auth(keys.clone());
    builder.set_route(Endpoint(p.clone()));
    (keys, Some(builder.build()))
}

fn token(headers: &HeaderMap, uri: &Uri) -> S3Result<Option<[u8; 32]>> {
    let mut values = headers.get_all("x-amz-security-token").iter();
    let mut digest = values.next().map(|v| Sha256::digest(v.as_bytes()).into());
    if values.next().is_some() {
        return Err(s3_error!(AccessDenied));
    }
    for field in uri.query().unwrap_or_default().split('&') {
        let (name, raw) = field.split_once('=').unwrap_or((field, ""));
        if percent_encoding::percent_decode_str(name)
            .decode_utf8()
            .is_ok_and(|s| s.eq_ignore_ascii_case("X-Amz-Security-Token"))
        {
            if digest.is_some()
                || name != "X-Amz-Security-Token"
                || headers.contains_key("authorization")
            {
                return Err(s3_error!(AccessDenied));
            }
            let value = percent_encoding::percent_decode_str(raw).collect::<Vec<u8>>();
            digest = Some(Sha256::digest(value).into());
        }
    }
    Ok(digest)
}

pub(super) fn permanent_only(headers: &HeaderMap, uri: &Uri) -> S3Result<()> {
    if token(headers, uri)?.is_some() {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

impl Policy {
    pub(super) fn resolve<'a>(
        &'a self,
        key: &str,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> S3Result<Option<&'a User>> {
        if key == self.admin || self.users.contains_key(key) {
            permanent_only(headers, uri)?;
            return Ok(self.users.get(key));
        }
        let supplied = token(headers, uri)?.ok_or_else(|| s3_error!(AccessDenied))?;
        let sessions = self
            .sessions
            .0
            .lock()
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        let session = sessions.get(key).ok_or_else(|| s3_error!(AccessDenied))?;
        if !bool::from(session.token.ct_eq(&supplied)) || !session.deadline.active() {
            return Err(s3_error!(AccessDenied));
        }
        let parent = self
            .users
            .get(&session.parent)
            .ok_or_else(|| s3_error!(AccessDenied))?;
        Ok(Some(parent))
    }

    fn issue(&self, user: &User, seconds: u64) -> S3Result<String> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let end = user
            .expires_at_unix
            .as_ref()
            .map_or(now + seconds as i64, |v| {
                (now + seconds as i64).min(v.unix as i64)
            });
        let deadline = expiry::Deadline::at(end as u64).map_err(|_| s3_error!(AccessDenied))?;
        let expiration = OffsetDateTime::from_unix_timestamp(end)
            .map_err(|_| s3_error!(InternalError))?
            .format(&Rfc3339)
            .map_err(|_| s3_error!(InternalError))?;
        let mut bytes = Zeroizing::new([0u8; 94]);
        aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut *bytes)
            .map_err(|_| s3_error!(InternalError))?;
        let id = format!(
            "ASIA{}",
            bytes[..12]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        let secret = SecretKey::from(URL_SAFE_NO_PAD.encode(&bytes[12..42]));
        let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(&bytes[42..]));
        let mut sessions = self
            .sessions
            .0
            .lock()
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        sessions.retain(|_, s| s.deadline.active());
        if sessions.len() >= TOTAL
            || sessions
                .values()
                .filter(|s| s.parent == user.access_key)
                .count()
                >= PER_KEY
        {
            return Err(s3_error!(SlowDown));
        }
        if sessions.contains_key(&id)
            || self.users.contains_key(&id)
            || self.admin == id
            || !deadline.active()
        {
            return Err(s3_error!(ServiceUnavailable));
        }
        let result = format!(
            "<Credentials><AccessKeyId>{id}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{expiration}</Expiration></Credentials>",
            secret.expose(),
            value.as_str()
        );
        crate::audit::CURRENT.with(|audit| {
            audit.issued_session(format!("{:x}", Sha256::digest(id.as_bytes())), end)
        });
        sessions.insert(
            id,
            Session {
                parent: user.access_key.clone(),
                secret,
                token: Sha256::digest(value.as_bytes()).into(),
                deadline,
            },
        );
        Ok(result)
    }
}

#[derive(Clone)]
struct Query {
    action: &'static str,
    duration: u64,
}

fn parse(body: &[u8]) -> S3Result<Query> {
    let mut fields = HashMap::new();
    for field in std::str::from_utf8(body)
        .map_err(|_| s3_error!(InvalidArgument))?
        .split('&')
    {
        let (name, value) = field
            .split_once('=')
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        if !matches!(name, "Version" | "Action" | "DurationSeconds")
            || fields.insert(name, value).is_some()
        {
            return Err(s3_error!(InvalidArgument));
        }
    }
    if fields.get("Version") != Some(&"2011-06-15") {
        return Err(s3_error!(InvalidArgument));
    }
    let action = match fields.get("Action").copied() {
        Some("GetSessionToken") => "GetSessionToken",
        Some("GetCallerIdentity") if !fields.contains_key("DurationSeconds") => "GetCallerIdentity",
        _ => return Err(s3_error!(NotImplemented)),
    };
    let duration = fields.get("DurationSeconds").unwrap_or(&"43200");
    let duration = duration
        .parse::<u64>()
        .ok()
        .filter(|n| (900..=129600).contains(n) && duration.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    Ok(Query { action, duration })
}

#[async_trait::async_trait]
impl S3Route for Endpoint {
    fn is_match(&self, _: &Method, _: &Uri, _: &HeaderMap, _: &mut Extensions) -> bool {
        true
    }

    async fn check_access(&self, req: &mut S3Request<Body>) -> S3Result<()> {
        if req.method != Method::POST
            || req.uri.path() != "/"
            || req.uri.query().is_some()
            || req.service.as_deref() != Some("sts")
            || !req.headers.contains_key("authorization")
            || !req
                .headers
                .get("content-type")
                .and_then(|s| s.to_str().ok())
                .is_some_and(|s| {
                    s.split(';').next().is_some_and(|kind| {
                        kind.trim()
                            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                    })
                })
        {
            return Err(s3_error!(AccessDenied));
        }
        let body = req
            .input
            .store_all_limited(MAX_BODY)
            .await
            .map_err(|_| s3_error!(InvalidArgument))?;
        // Without this header s3s verifies the hash of the actual STS Query body.
        // When supplied, also bind the signed digest to the exact consumed bytes.
        if let Some(hash) = req.headers.get("x-amz-content-sha256")
            && (req.headers.get_all("x-amz-content-sha256").iter().count() != 1
                || hash.as_bytes() != format!("{:x}", Sha256::digest(&body)).as_bytes())
        {
            return Err(s3_error!(AccessDenied));
        }
        let query = parse(&body)?;
        let key = &req
            .credentials
            .as_ref()
            .ok_or_else(|| s3_error!(AccessDenied))?
            .access_key;
        let user = self.0.resolve(key, &req.headers, &req.uri)?;
        let event = serde_json::json!({"actor":user.map(|u|u.name.as_str()),"operation":query.action,
            "access_key_sha256":format!("{:x}",Sha256::digest(key.as_bytes()))});
        crate::audit::CURRENT
            .with(|ctx| ctx.authenticated(event))
            .await
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        let user = user
            .filter(|u| u.session_tokens)
            .ok_or_else(|| s3_error!(AccessDenied))?;
        user.check_deadline()?;
        if query.action == "GetSessionToken" && key != &user.access_key {
            return Err(s3_error!(AccessDenied));
        }
        req.extensions.insert(query);
        Ok(())
    }

    async fn call(&self, req: S3Request<Body>) -> S3Result<S3Response<Body>> {
        let query = req
            .extensions
            .get::<Query>()
            .ok_or_else(|| s3_error!(AccessDenied))?;
        let key = &req
            .credentials
            .as_ref()
            .ok_or_else(|| s3_error!(AccessDenied))?
            .access_key;
        let user = self
            .0
            .resolve(key, &req.headers, &req.uri)?
            .ok_or_else(|| s3_error!(AccessDenied))?;
        user.check_deadline()?;
        let action = query.action;
        let content = if action == "GetSessionToken" {
            self.0.issue(user, query.duration)?
        } else {
            let account = self
                .0
                .bucket_owner_id
                .as_ref()
                .ok_or_else(|| s3_error!(NotImplemented))?;
            let name = &user.name;
            if name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
            {
                return Err(s3_error!(NotImplemented));
            }
            format!(
                "<UserId>{name}</UserId><Account>{account}</Account><Arn>arn:aws:iam::{account}:user/{name}</Arn>"
            )
        };
        let body = format!(
            r#"<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><{action}Result>{content}</{action}Result></{action}Response>"#
        );
        let mut out = S3Response::new(Body::from(body));
        out.headers.insert(
            "content-type",
            hyper::header::HeaderValue::from_static("text/xml"),
        );
        out.headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        Ok(out)
    }
}
