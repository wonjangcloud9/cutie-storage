//! STS federation with locally provisioned keys. No URL or file path is ever
//! obtained from an identity token. Read a fresh, bounded key set per exchange.
use super::*;
use ::aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security) struct Trust {
    name: String,
    role: Role,
    buckets: HashSet<String>,
    issuer: String,
    audience: String,
    subject: String,
    jwks_file: PathBuf,
}
#[derive(Deserialize)]
struct KeysFile {
    keys: Vec<Jwk>,
}
#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    n: String,
    e: String,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    key_ops: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: Option<String>,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    azp: Option<String>,
}

fn read_keys(file: &std::path::Path) -> Option<KeysFile> {
    use std::io::Read;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let handle = options.open(file).ok()?;
    if !handle.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    handle.take(65537).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    let keys: KeysFile = serde_json::from_slice(&bytes).ok()?;
    let mut ids = HashSet::new();
    if keys.keys.is_empty()
        || keys.keys.len() > 32
        || keys.keys.iter().any(|k| {
            k.kty != "RSA"
                || k.kid.is_empty()
                || !ids.insert(&k.kid)
                || k.alg.as_deref().is_some_and(|a| a != "RS256")
                || k.usage.as_deref().is_some_and(|u| u != "sig")
                || k.key_ops
                    .as_ref()
                    .is_some_and(|v| v.as_slice() != ["verify"])
                || URL_SAFE_NO_PAD.decode(&k.n).is_err()
                || URL_SAFE_NO_PAD.decode(&k.e).is_err()
        })
    {
        return None;
    }
    Some(keys)
}

pub(in crate::security) fn compile(
    trusts: Vec<Trust>,
    account: Option<&str>,
    roles: &mut roles::Bindings,
) -> Result<HashMap<String, Trust>, Error> {
    let mut out = HashMap::new();
    for trust in trusts {
        if !trust.issuer.starts_with("https://")
            || trust.issuer.len() <= 8
            || [&trust.subject, &trust.audience, &trust.issuer]
                .iter()
                .any(|s| s.is_empty() || s.len() > 512 || s.chars().any(char::is_control))
            || !trust.jwks_file.is_absolute()
            || read_keys(&trust.jwks_file).is_none()
        {
            return Err("invalid OIDC trust or JWKS".into());
        }
        let arn = roles::web_role(
            &trust.name,
            "oidc",
            account.ok_or("OIDC requires bucket_owner_id")?,
            trust.role.clone(),
            trust.buckets.clone(),
            roles,
        )?;
        out.insert(arn, trust);
    }
    Ok(out)
}

fn verify(token: &str, keys: KeysFile, trust: &Trust) -> Option<Claims> {
    let (signed, signature) = token.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if header.alg != "RS256" || header.typ.as_deref().is_some_and(|s| s != "JWT") {
        return None;
    }
    let key = keys.keys.iter().find(|k| k.kid == header.kid)?;
    let rsa = RsaPublicKeyComponents {
        n: URL_SAFE_NO_PAD.decode(&key.n).ok()?,
        e: URL_SAFE_NO_PAD.decode(&key.e).ok()?,
    };
    rsa.verify(
        &RSA_PKCS1_2048_8192_SHA256,
        signed.as_bytes(),
        &URL_SAFE_NO_PAD.decode(signature).ok()?,
    )
    .ok()?;
    let c: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if c.iss != trust.issuer
        || c.aud != trust.audience
        || c.sub != trust.subject
        || c.azp.as_ref().is_some_and(|v| v != &trust.audience)
        || c.exp <= now
        || c.iat > now
        || c.iat <= 0
        || c.nbf.is_some_and(|v| v > now)
    {
        return None;
    }
    Some(c)
}

#[derive(Clone)]
pub(crate) struct Service {
    pub(super) signed: S3Service,
    pub(super) policy: Policy,
}
impl Service {
    pub(crate) async fn call(
        &self,
        mut req: s3s::HttpRequest,
    ) -> Result<s3s::HttpResponse, s3s::HttpError> {
        if req.headers().contains_key("authorization")
            || (self.policy.oidc.is_empty() && self.policy.ldap.is_empty())
        {
            return self.signed.call(req).await;
        }
        let mut response = hyper::Response::new(Body::empty());
        let valid = req.method() == Method::POST
            && req.uri().path() == "/"
            && req.uri().query().is_none()
            && req.headers().get_all("content-type").iter().count() == 1
            && req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';').next().is_some_and(|v| {
                        v.trim()
                            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                    })
                })
            && !req.headers().contains_key("x-amz-security-token");
        let result = if valid && let Ok(body) = req.body_mut().store_all_limited(MAX_BODY).await {
            self.exchange(&body).await
        } else {
            Err(s3_error!(AccessDenied))
        };
        match result {
            Ok(xml) => {
                response.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/xml"),
                );
                *response.body_mut() = Body::from(xml);
            }
            Err(err) => {
                *response.status_mut() =
                    if matches!(err.code().as_str(), "SlowDown" | "ServiceUnavailable") {
                        hyper::StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        hyper::StatusCode::FORBIDDEN
                    };
            }
        }
        Ok(response)
    }
    async fn exchange(&self, body: &[u8]) -> S3Result<String> {
        let denied = || s3_error!(AccessDenied);
        let mut fields = HashMap::new();
        for field in std::str::from_utf8(body).map_err(|_| denied())?.split('&') {
            let (k, v) = field.split_once('=').ok_or_else(denied)?;
            if fields.insert(k, v).is_some() {
                return Err(denied());
            }
        }
        if fields.remove("Version") != Some("2011-06-15") {
            return Err(denied());
        }
        match fields.remove("Action") {
            Some("AssumeRoleWithWebIdentity") if !self.policy.oidc.is_empty() => (),
            Some("AssumeRoleWithLDAPIdentity") if !self.policy.ldap.is_empty() => {
                return self.ldap_exchange(fields).await;
            }
            _ => return Err(denied()),
        }
        let role = roles::Request::parse(&mut fields)?;
        let token = fields.remove("WebIdentityToken").ok_or_else(denied)?;
        let duration = fields
            .remove("DurationSeconds")
            .unwrap_or("3600")
            .parse::<u64>()
            .map_err(|_| denied())?;
        if !fields.is_empty() || !(900..=3600).contains(&duration) {
            return Err(denied());
        }
        let trust = self.policy.oidc.get(&role.arn).ok_or_else(denied)?;
        let file = trust.jwks_file.clone();
        let keys = tokio::task::spawn_blocking(move || read_keys(&file))
            .await
            .map_err(|_| denied())?
            .ok_or_else(denied)?;
        let claims = verify(token, keys, trust).ok_or_else(denied)?;
        let parent = format!("oidc/{}", trust.name);
        let binding = self.policy.roles.get(&role.arn).ok_or_else(denied)?;
        let identity = binding.assume(&role, &parent, duration)?;
        let mut user = binding.subject(&parent).ok_or_else(denied)?.clone();
        user.expires_at_unix = Some(expiry::Deadline::at(claims.exp as u64).map_err(|_| denied())?);
        let audit = serde_json::json!({
            "actor": user.name,
            "operation": "AssumeRoleWithWebIdentity",
            "issuer_sha256": format!("{:x}", Sha256::digest(&claims.iss)),
            "subject_sha256": format!("{:x}", Sha256::digest(&claims.sub)),
        });
        crate::audit::CURRENT
            .with(|event| event.authenticated(audit))
            .await
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        user.check_deadline()?;
        let descriptor = format!(
            "<AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>",
            identity.user_id, identity.arn
        );
        let creds = self
            .policy
            .issue_saved(&user, duration, Some(identity))
            .await?;
        let xml = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        Ok(format!(
            r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>{creds}{descriptor}<SubjectFromWebIdentityToken>{}</SubjectFromWebIdentityToken><Audience>{}</Audience><Provider>{}</Provider></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#,
            xml(&claims.sub),
            xml(&claims.aud),
            xml(&claims.iss)
        ))
    }
}
