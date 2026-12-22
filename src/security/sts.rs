//! Scoped STS sessions. Only the exact issuing key determines scope.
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

pub(crate) mod iam;
mod ldap;
mod oidc;
pub(super) use ldap::{LdapDirectory, LdapTrust, compile as compile_ldap};
pub(crate) use oidc::Service;
pub(super) use oidc::{Trust, compile};

pub(crate) const PER_KEY: usize = 64;
pub(crate) const TOTAL: usize = 4096;
pub(crate) const MAX_BODY: usize = 4096;

// STS clients expect an AWS Query envelope, even for signature failures.
// Never echo an untrusted parameter or a credential in an error.
pub(crate) fn query_response(mut response: hyper::Response<Body>) -> hyper::Response<Body> {
    use hyper::header::{self, HeaderValue};
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status().is_success() {
        return response;
    }
    let (kind, code) = match response.status().as_u16() {
        400 | 413 => ("Sender", "ValidationError"),
        401 | 403 => ("Sender", "AccessDenied"),
        501 => ("Sender", "InvalidAction"),
        503 => ("Receiver", "ServiceUnavailable"),
        _ => ("Receiver", "InternalFailure"),
    };
    let xml = format!(
        r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>{kind}</Type><Code>{code}</Code><Message>Request failed.</Message></Error></ErrorResponse>"#
    );
    response.headers_mut().remove(header::CONTENT_LENGTH);
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
    *response.body_mut() = Body::from(xml);
    response
}

#[derive(Clone)]
pub(crate) struct Directory {
    pub bucket: String,
    pub generation: String,
}
struct Session {
    directory: Option<Directory>,
    parent: String,
    assumed: Option<roles::Identity>,
    secret: SecretKey,
    token: [u8; 32],
    deadline: expiry::Deadline,
}

enum Backend {
    Database(Box<crate::store::Store>),
    Stripe(crate::store::stripe::Engine),
}

/// Live sessions and the optional durable backend selected at startup.
#[derive(Clone, Default)]
pub(super) struct Sessions(
    Arc<Mutex<HashMap<String, Session>>>,
    Arc<std::sync::OnceLock<Backend>>,
);

fn hex32(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if text.len() != 64 {
        return None;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One stored session. `token` is the hex SHA-256 of the session token.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Saved {
    pub access_key: String,
    pub parent: String,
    pub role: Option<String>,
    pub arn: Option<String>,
    pub user_id: Option<String>,
    pub secret: String,
    pub token: String,
    pub expires: i64,
}

impl Policy {
    pub(crate) async fn enable_stripe_sessions(
        &self,
        engine: crate::store::stripe::Engine,
    ) -> Result<(), String> {
        let initial = engine
            .sts_sessions()
            .await
            .map_err(|_| "reading stripe STS catalog")?;
        let mut seen: std::collections::HashSet<_> =
            initial.iter().map(|r| r.access_key.clone()).collect();
        self.restore_sessions(initial, None)?;
        self.sessions
            .1
            .set(Backend::Stripe(engine.clone()))
            .map_err(|_| "duplicate STS backend")?;
        if engine.shared_sessions() {
            let policy = self.clone();
            // Poll independently of incoming requests. Unknown credentials must
            // never be able to trigger a consensus read. Preserve local monotonic deadlines.
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let Ok(mut rows) = engine.sts_sessions().await else {
                        eprintln!("stripe STS refresh unavailable");
                        continue;
                    };
                    let current = rows.iter().map(|r| r.access_key.clone()).collect();
                    rows.retain(|r| !seen.contains(&r.access_key));
                    if policy.restore_sessions(rows, None).is_ok() {
                        seen = current;
                    }
                }
            });
        }
        Ok(())
    }

    /// Restores stored sessions and, unless `read_only`, stores new ones.
    /// A restored session is checked against the current profile on every use,
    /// so removing its user or role from the profile still revokes it.
    pub(crate) fn restore_sessions(
        &self,
        saved: Vec<Saved>,
        store: Option<crate::store::Store>,
    ) -> Result<usize, String> {
        let mut sessions = self.sessions.0.lock().map_err(|_| "session lock")?;
        sessions.retain(|_, s| s.deadline.active());
        let mut restored = 0;
        for s in saved {
            let Some(token) = hex32(&s.token) else {
                continue;
            };
            let Ok(deadline) = expiry::Deadline::at(s.expires as u64) else {
                continue;
            };
            if !deadline.active() || sessions.len() >= TOTAL || sessions.contains_key(&s.access_key)
            {
                continue;
            }
            let assumed = match (s.role, s.arn, s.user_id) {
                (Some(role), Some(arn), Some(user_id)) => {
                    Some(roles::Identity { role, arn, user_id })
                }
                _ => None,
            };
            // Drop sessions whose issuer or role left the profile, as if never issued.
            let subject = match &assumed {
                Some(identity) => self
                    .roles
                    .get(&identity.role)
                    .and_then(|r| r.subject(&s.parent))
                    .is_some(),
                None => self.users.get(&s.parent).is_some_and(|u| u.session_tokens),
            };
            if !subject {
                continue;
            }
            sessions.insert(
                s.access_key,
                Session {
                    directory: None,
                    parent: s.parent,
                    assumed,
                    secret: SecretKey::from(s.secret),
                    token,
                    deadline,
                },
            );
            restored += 1;
        }
        if let Some(store) = store {
            self.sessions
                .1
                .set(Backend::Database(Box::new(store)))
                .map_err(|_| "duplicate STS backend")?;
        }
        Ok(restored)
    }

    /// Issues credentials and stores the session before they are returned.
    async fn issue_saved(
        &self,
        user: &User,
        seconds: u64,
        assumed: Option<roles::Identity>,
    ) -> S3Result<String> {
        let (xml, id) = self.issue(user, seconds, assumed)?;
        let Some(backend) = self.sessions.1.get() else {
            return Ok(xml);
        };
        let saved = {
            let sessions = self
                .sessions
                .0
                .lock()
                .map_err(|_| s3_error!(ServiceUnavailable))?;
            let s = sessions.get(&id).ok_or_else(|| s3_error!(InternalError))?;
            Saved {
                access_key: id.clone(),
                parent: s.parent.clone(),
                role: s.assumed.as_ref().map(|i| i.role.clone()),
                arn: s.assumed.as_ref().map(|i| i.arn.clone()),
                user_id: s.assumed.as_ref().map(|i| i.user_id.clone()),
                secret: s.secret.expose().to_owned(),
                token: s.token.iter().map(|b| format!("{b:02x}")).collect(),
                expires: s.deadline.unix as i64,
            }
        };
        let result = match backend {
            Backend::Database(store) => store.save_session(saved).await,
            Backend::Stripe(engine) => engine.save_session(saved).await,
        };
        if let Err(e) = result {
            // Credentials that would vanish at the next restart are not handed out.
            if let Ok(mut sessions) = self.sessions.0.lock() {
                sessions.remove(&id);
            }
            return Err(e);
        }
        Ok(xml)
    }
}

#[derive(Clone)]
pub(crate) struct Keys {
    permanent: Arc<SimpleAuth>,
    accounts: Option<Arc<super::accounts::Accounts>>,
    sessions: Sessions,
}

#[async_trait::async_trait]
impl S3Auth for Keys {
    async fn get_secret_key(&self, key: &str) -> S3Result<SecretKey> {
        if let Some(secret) = self.permanent.lookup(key) {
            return Ok(secret.clone());
        }
        if key.starts_with("CTIAM")
            && let Some(engine) = crate::store::compat::users::vault::cluster()
        {
            return engine.iam_secret(key.to_owned()).await;
        }
        if let Some(secret) = self.accounts.as_ref().and_then(|a| a.secret(key)) {
            return Ok(secret);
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

pub(crate) fn build(auth: SimpleAuth, policy: Option<&Policy>) -> (Keys, Option<Service>) {
    let keys = Keys {
        permanent: Arc::new(auth),
        accounts: policy.map(|p| p.accounts.clone()),
        sessions: policy.map(|p| p.sessions.clone()).unwrap_or_default(),
    };
    let Some(p) = policy.filter(|p| {
        p.archive.is_none() && (!p.roles.is_empty() || p.users.values().any(|u| u.session_tokens))
    }) else {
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
    (
        keys,
        Some(Service {
            signed: builder.build(),
            policy: p.clone(),
        }),
    )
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
        if let Some(user) = self.accounts.user(key) {
            permanent_only(headers, uri)?;
            return Ok(Some(user));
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
        if session.directory.is_some() {
            return Err(s3_error!(AccessDenied));
        }
        let subject = match &session.assumed {
            Some(identity) => self
                .roles
                .get(&identity.role)
                .and_then(|r| r.subject(&session.parent)),
            None => self.users.get(&session.parent),
        };
        Ok(Some(subject.ok_or_else(|| s3_error!(AccessDenied))?))
    }

    pub(super) fn directory_session(
        &self,
        key: &str,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> S3Result<Option<Directory>> {
        if !key.starts_with("ASIA") {
            return Ok(None);
        }
        let sessions = self
            .sessions
            .0
            .lock()
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        let Some(s) = sessions.get(key).filter(|s| s.directory.is_some()) else {
            return Ok(None);
        };
        let supplied = token(headers, uri)?.ok_or_else(|| s3_error!(AccessDenied))?;
        if !s.deadline.active() || !bool::from(s.token.ct_eq(&supplied)) {
            return Err(s3_error!(AccessDenied));
        }
        Ok(s.directory.clone())
    }
    pub(crate) fn issue_directory(
        &self,
        directory: Directory,
    ) -> S3Result<s3s::dto::SessionCredentials> {
        self.mint(
            &self.admin,
            OffsetDateTime::now_utc().unix_timestamp() + 300,
            None,
            Some(directory),
        )
    }
    fn issue(
        &self,
        user: &User,
        seconds: u64,
        assumed: Option<roles::Identity>,
    ) -> S3Result<(String, String)> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let end = user
            .expires_at_unix
            .as_ref()
            .map_or(now + seconds as i64, |v| {
                (now + seconds as i64).min(v.unix as i64)
            });
        let credential = self.mint(&user.access_key, end, assumed, None)?;
        let expiration = OffsetDateTime::from_unix_timestamp(end)
            .map_err(|_| s3_error!(InternalError))?
            .format(&Rfc3339)
            .map_err(|_| s3_error!(InternalError))?;
        Ok((
            format!(
                "<Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{expiration}</Expiration></Credentials>",
                credential.access_key_id, credential.secret_access_key, credential.session_token
            ),
            credential.access_key_id,
        ))
    }

    fn mint(
        &self,
        parent: &str,
        end: i64,
        assumed: Option<roles::Identity>,
        directory: Option<Directory>,
    ) -> S3Result<s3s::dto::SessionCredentials> {
        let deadline = expiry::Deadline::at(end as u64).map_err(|_| s3_error!(AccessDenied))?;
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
            || sessions.values().filter(|s| s.parent == parent).count() >= PER_KEY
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
        let result = s3s::dto::SessionCredentials {
            access_key_id: id.clone(),
            secret_access_key: secret.expose().to_owned(),
            session_token: value.as_str().to_owned(),
            expiration: std::time::SystemTime::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(end as u64))
                .ok_or_else(|| s3_error!(InternalError))?
                .into(),
        };
        crate::audit::CURRENT.with(|audit| {
            audit.issued_session(format!("{:x}", Sha256::digest(id.as_bytes())), end)
        });
        sessions.insert(
            id,
            Session {
                parent: parent.to_owned(),
                directory,
                assumed,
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
    role: Option<roles::Request>,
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
        if fields.insert(name, value).is_some() {
            return Err(s3_error!(InvalidArgument));
        }
    }
    if fields.remove("Version") != Some("2011-06-15") {
        return Err(s3_error!(InvalidArgument));
    }
    let (action, default_duration, role) = match fields.remove("Action") {
        Some("GetSessionToken") => ("GetSessionToken", "43200", None),
        Some("AssumeRole") => (
            "AssumeRole",
            "3600",
            Some(roles::Request::parse(&mut fields)?),
        ),
        Some("GetCallerIdentity") if fields.is_empty() => ("GetCallerIdentity", "3600", None),
        _ => return Err(s3_error!(NotImplemented)),
    };
    let duration = fields.remove("DurationSeconds").unwrap_or(default_duration);
    // Unknown parameters could narrow delegated permissions. Never ignore them.
    if !fields.is_empty() {
        return Err(s3_error!(InvalidArgument));
    }
    let duration = duration
        .parse::<u64>()
        .ok()
        .filter(|n| (900..=129600).contains(n) && duration.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    Ok(Query {
        action,
        duration,
        role,
    })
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
        let mut event = serde_json::json!({"actor":user.map(|u|u.name.as_str()),"operation":query.action,
            "access_key_sha256":format!("{:x}",Sha256::digest(key.as_bytes()))});
        if let Some(role) = &query.role {
            event["role_arn_sha256"] = format!("{:x}", Sha256::digest(&role.arn)).into();
            event["role_session_sha256"] = format!("{:x}", Sha256::digest(&role.session)).into();
        }
        crate::audit::CURRENT
            .with(|ctx| ctx.authenticated(event))
            .await
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        let user = user.ok_or_else(|| s3_error!(AccessDenied))?;
        user.check_deadline()?;
        let permanent = key == &user.access_key;
        let issuer = matches!(user.role, Role::Issuer);
        let allowed = match query.action {
            "AssumeRole" => permanent && issuer,
            "GetSessionToken" => permanent && user.session_tokens,
            "GetCallerIdentity" => !permanent || issuer || user.session_tokens,
            _ => false,
        };
        if !allowed {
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
        let content = if let Some(role) = &query.role {
            let binding = self
                .0
                .roles
                .get(&role.arn)
                .ok_or_else(|| s3_error!(AccessDenied))?;
            let identity = binding.assume(role, key, query.duration)?;
            let descriptor = format!(
                "<AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>",
                identity.user_id, identity.arn
            );
            let credentials = self
                .0
                .issue_saved(user, query.duration, Some(identity))
                .await?;
            format!("{credentials}{descriptor}")
        } else if action == "GetSessionToken" {
            self.0.issue_saved(user, query.duration, None).await?
        } else {
            let account = self
                .0
                .bucket_owner_id
                .as_ref()
                .ok_or_else(|| s3_error!(NotImplemented))?;
            let assumed = self
                .0
                .sessions
                .0
                .lock()
                .map_err(|_| s3_error!(ServiceUnavailable))?
                .get(key)
                .and_then(|s| s.assumed.clone());
            let (id, arn) = if let Some(identity) = assumed {
                (identity.user_id, identity.arn)
            } else {
                let name = &user.name;
                if name.len() > 64
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
                {
                    return Err(s3_error!(NotImplemented));
                }
                (name.clone(), format!("arn:aws:iam::{account}:user/{name}"))
            };
            format!("<UserId>{id}</UserId><Account>{account}</Account><Arn>{arn}</Arn>")
        };
        let body = format!(
            r#"<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><{action}Result>{content}</{action}Result></{action}Response>"#
        );
        let mut out = S3Response::new(Body::from(body));
        out.headers.insert(
            "content-type",
            hyper::header::HeaderValue::from_static("text/xml"),
        );
        Ok(out)
    }
}

#[cfg(test)]
#[test]
fn fuzz_sts_query_bodies() {
    let seeds: &[&[u8]] = &[
        b"Action=GetSessionToken&Version=2011-06-15&DurationSeconds=900",
        b"Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2FApp&RoleSessionName=run",
    ];
    let dictionary: &[&[u8]] = &[
        b"&",
        b"=",
        b"%",
        b"%ZZ",
        b"Action=",
        b"DurationSeconds=",
        b"Policy=",
        b"ExternalId=",
    ];
    crate::fuzzing::run("sts", 4, 20_000, seeds, dictionary, |data| {
        let _ = parse(data);
    });
}
