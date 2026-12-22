//! Explicit, loopback-only ACL compatibility for single-owner development stores.
//! Anonymous administration is never permitted.
use super::*;
pub(crate) mod users;
use serde::Deserialize;

pub(crate) fn public_enabled() -> bool {
    minio_compat() && std::env::var("CUTIE_COMPAT_PUBLIC").as_deref() == Ok("1")
}
pub(super) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS ceph_pending(source TEXT NOT NULL REFERENCES bucket_logs(source) ON DELETE CASCADE,created INTEGER NOT NULL,line TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ceph_pending_source ON ceph_pending(source);
CREATE TABLE IF NOT EXISTS compat_acl(bucket TEXT NOT NULL,key TEXT NOT NULL,grants_json TEXT NOT NULL,
PRIMARY KEY(bucket,key),FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);
CREATE TRIGGER IF NOT EXISTS compat_acl_replace AFTER UPDATE OF etag,updated ON objects
BEGIN DELETE FROM compat_acl WHERE bucket=OLD.bucket AND key=OLD.key; END;";

fn all_users(permission: &'static str) -> Grant {
    Grant {
        grantee: Some(Grantee {
            type_: Type::from_static("Group"),
            uri: Some("http://acs.amazonaws.com/groups/global/AllUsers".into()),
            display_name: None,
            id: None,
            email_address: None,
        }),
        permission: Some(Permission::from_static(permission)),
    }
}
fn blocked(db: &Connection, b: &str) -> S3Result<PublicAccessBlockConfiguration> {
    Ok(controls::get(db, b, "public")?.unwrap_or_default())
}
pub(super) fn canned(db: &Connection, b: &str, k: Option<&str>, acl: &str) -> S3Result<()> {
    if !public_enabled()
        || !matches!(
            acl,
            "public-read" | "public-read-write" | "authenticated-read"
        )
        || blocked(db, b)?.block_public_acls == Some(true)
        || controls::get::<String>(db, b, "ownership")?.as_deref() == Some("BucketOwnerEnforced")
    {
        return Err(s3_error!(AccessDenied));
    }
    if let Some(k) = k {
        if versions::enabled(db, b)? {
            return Err(s3_error!(NotImplemented));
        }
        // Object WRITE is recorded for ACL round trips. As for S3, only
        // bucket WRITE can authorize a PutObject, including overwrites.
        let mut grants = vec![if acl == "authenticated-read" {
            authenticated()
        } else {
            all_users("READ")
        }];
        if acl == "public-read-write" {
            grants.push(all_users("WRITE"));
        }
        save(db, b, k, &grants)
    } else {
        controls::save(db, b, "compat_grants", &Entries::new())?;
        controls::save(db, b, "compat_acl", &acl)
    }
}
#[derive(serde::Serialize, Deserialize)]
enum Stored {
    AllUsersRead,
    AuthenticatedRead,
    AllUsersWrite,
    CanonicalOwner(String),
    OwnerPermission(String, String, String),
}
pub(super) fn save(db: &Connection, b: &str, k: &str, grants: &Grants) -> S3Result<()> {
    let values = grants
        .iter()
        .map(|g| {
            if *g == authenticated() {
                Ok(Stored::AuthenticatedRead)
            } else if *g == all_users("READ") {
                Ok(Stored::AllUsersRead)
            } else if *g == all_users("WRITE") {
                Ok(Stored::AllUsersWrite)
            } else {
                g.grantee
                    .as_ref()
                    .and_then(|v| v.id.clone())
                    .map(Stored::CanonicalOwner)
                    .ok_or_else(|| s3_error!(InvalidArgument))
            }
        })
        .collect::<S3Result<Vec<_>>>()?;
    db.execute(
        "INSERT OR REPLACE INTO compat_acl VALUES(?,?,?)",
        params![b, k, serde_json::to_string(&values).map_err(internal)?],
    )
    .map_err(write_error)?;
    Ok(())
}
pub(super) fn grants(db: &Connection, b: &str, k: Option<&str>) -> S3Result<Grants> {
    if !public_enabled() {
        return Ok(vec![]);
    }
    if let Some(k) = k {
        if versions::enabled(db, b)? {
            return Ok(vec![]);
        }
        let raw: Option<String> = db
            .query_row(
                "SELECT grants_json FROM compat_acl WHERE bucket=? AND key=?",
                params![b, k],
                |r| r.get(0),
            )
            .optional()
            .map_err(internal)?;
        return Ok(raw
            .map(|v| serde_json::from_str::<Vec<Stored>>(&v))
            .transpose()
            .map_err(internal)?
            .unwrap_or_default()
            .into_iter()
            .map(|v| match v {
                Stored::AuthenticatedRead => authenticated(),
                Stored::AllUsersRead => all_users("READ"),
                Stored::AllUsersWrite => all_users("WRITE"),
                Stored::OwnerPermission(id, name, perm) => named(id, name, perm),
                Stored::CanonicalOwner(id) => controls::owner_acl(id).1.remove(0),
            })
            .collect());
    }
    Ok(
        match controls::get::<String>(db, b, "compat_acl")?.as_deref() {
            Some("authenticated-read") => vec![authenticated()],
            Some("public-read") => vec![all_users("READ")],
            Some("public-read-write") => vec![all_users("READ"), all_users("WRITE")],
            _ => controls::get::<Entries>(db, b, "compat_grants")?
                .unwrap_or_default()
                .into_iter()
                .map(|(id, name, perm)| named(id, name, perm))
                .collect(),
        },
    )
}

// Supported extensions are deliberately narrow. Reject mixed documents rather
// than dropping conditions, deny statements or unknown principal attributes.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Document {
    version: String,
    statement: Vec<Statement>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Statement {
    effect: String,
    principal: Principal,
    action: PolicyAction,
    resource: Vec<String>,
    condition: Option<Condition>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Principal {
    Text(String),
    Map(Aws),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Aws {
    #[serde(rename = "AWS")]
    aws: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    #[serde(rename = "IpAddress")]
    address: Source,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    #[serde(rename = "aws:SourceIp")]
    ip: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PolicyAction {
    One(String),
    Many(Vec<String>),
}

pub(super) enum Extra {
    AdminOnly,
    All,
    List(bool),
    Ip(std::net::IpAddr),
    Account,
    Logging,
    /// One tagging action on one key, for every signed development identity.
    Tagging(String, String),
}

// The single form accepted: an unconditional Allow for everyone of one tagging
// action on one literal key. Wildcards and mixed documents are not grants.
fn tagging(b: &str, s: &str) -> Option<Extra> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase", deny_unknown_fields)]
    struct Grant {
        effect: String,
        principal: Principal,
        action: String,
        resource: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase", deny_unknown_fields)]
    struct Single {
        version: String,
        statement: [Grant; 1],
    }
    let doc: Single = serde_json::from_str(s).ok()?;
    let [st] = doc.statement;
    let everyone = match &st.principal {
        Principal::Text(s) => s,
        Principal::Map(m) => &m.aws,
    } == "*";
    let key = st.resource.strip_prefix(&format!("arn:aws:s3:::{b}/"))?;
    (doc.version == "2012-10-17"
        && st.effect == "Allow"
        && everyone
        && matches!(
            st.action.as_str(),
            "s3:GetObjectTagging" | "s3:PutObjectTagging" | "s3:DeleteObjectTagging"
        )
        && !key.is_empty()
        && !key.contains(['*', '?'])
        && !key.contains("${"))
    .then(|| Extra::Tagging(st.action, key.to_owned()))
}

/// A signed development identity other than the owner needs an exact grant.
pub(super) fn require_tagging(
    db: &Connection,
    b: &str,
    k: &str,
    access: Option<&str>,
    action: &str,
) -> S3Result<()> {
    let Some(access) = access else {
        return Ok(());
    };
    if !public_enabled() {
        return Err(s3_error!(AccessDenied));
    }
    users::identity(db, access)?;
    if blocked(db, b)?.restrict_public_buckets != Some(true)
        && let Some(s) = controls::get::<String>(db, b, "policy")?
        && matches!(extra(b, &s), Some(Extra::Tagging(granted, key)) if granted == action && key == k)
    {
        return Ok(());
    }
    Err(s3_error!(AccessDenied))
}
pub(super) fn extra(b: &str, s: &str) -> Option<Extra> {
    if !public_enabled() || s.len() > 20480 {
        return None;
    }
    if access_log::ceph::policy(b, s) {
        return Some(Extra::Logging);
    }
    if let Some(grant) = tagging(b, s) {
        return Some(grant);
    }
    let doc: Document = serde_json::from_str(s).ok()?;
    let [st] = doc.statement.as_slice() else {
        return None;
    };
    let bucket = format!("arn:aws:s3:::{b}");
    // A policy only ever applies to the bucket that stores it, so a pattern for
    // every bucket names this one and its keys and reaches no other.
    let resource: Vec<String> = st
        .resource
        .iter()
        .map(|r| match r.as_str() {
            "arn:aws:s3:::*" => bucket.clone(),
            "arn:aws:s3:::*/*" => format!("{bucket}/*"),
            _ => r.clone(),
        })
        .collect();
    if doc.version != "2012-10-17"
        || !resource.contains(&bucket)
        || resource
            .iter()
            .any(|r| r != &bucket && r != &format!("{bucket}/*"))
    {
        return None;
    }
    let principal = match &st.principal {
        Principal::Text(s) => s,
        Principal::Map(m) => &m.aws,
    };
    let action = match &st.action {
        PolicyAction::One(v) => v,
        PolicyAction::Many(actions) => {
            let expected = [
                "s3:PutBucketPolicy",
                "s3:GetBucketPolicy",
                "s3:DeleteBucketPolicy",
            ];
            return (users::enabled()
                && st.effect == "Deny"
                && principal == "*"
                && st.condition.is_none()
                && actions.len() == 3
                && expected.iter().all(|a| actions.iter().any(|v| v == a)))
            .then_some(Extra::AdminOnly);
        }
    };
    if action == "s3:ListBucket" && principal == "*" && st.condition.is_none() {
        return match st.effect.as_str() {
            "Allow" => Some(Extra::List(true)),
            "Deny" => Some(Extra::List(false)),
            _ => None,
        };
    }
    if st.effect != "Allow" {
        return None;
    }
    match (action.as_str(), principal.as_str(), &st.condition) {
        ("*", "*", None) if resource.contains(&format!("{bucket}/*")) => Some(Extra::All),
        ("s3:ListBucket", "*", Some(c)) => {
            let (ip, mask) = c.address.ip.split_once('/')?;
            let ip: std::net::IpAddr = ip.parse().ok()?;
            (mask == if ip.is_ipv4() { "32" } else { "128" }).then_some(Extra::Ip(ip))
        }
        ("s3:ListBucket", arn, None) => {
            let account = arn.strip_prefix("arn:aws:iam::")?.strip_suffix(":root")?;
            (!account.is_empty()
                && account
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'))
            .then_some(Extra::Account)
        }
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) struct Peer(pub std::net::IpAddr, pub Option<String>);
pub(super) fn access(ext: &hyper::http::Extensions) -> Option<String> {
    ext.get::<Peer>().and_then(|p| p.1.clone())
}

pub(super) fn allows(
    db: &Connection,
    b: &str,
    key: Option<&str>,
    write: bool,
    peer: Option<Peer>,
) -> S3Result<bool> {
    if delegated(
        db,
        b,
        key,
        peer.as_ref().and_then(|p| p.1.as_deref()),
        if write { "WRITE" } else { "READ" },
    )? {
        return Ok(true);
    }
    if !public_enabled() || (write && key.is_some()) {
        return Ok(false);
    }
    let block = blocked(db, b)?;
    if block.restrict_public_buckets == Some(true) {
        return Ok(false);
    }
    if let Some(s) = controls::get::<String>(db, b, "policy")? {
        match extra(b, &s) {
            Some(Extra::List(allowed)) if !write && key.is_none() => return Ok(allowed),
            Some(Extra::All) => return Ok(true),
            Some(Extra::Ip(ip)) if !write && key.is_none() && peer.is_some_and(|v| v.0 == ip) => {
                return Ok(true);
            }
            _ => (),
        }
    }
    if block.ignore_public_acls == Some(true)
        || controls::get::<String>(db, b, "ownership")?.as_deref() == Some("BucketOwnerEnforced")
    {
        return Ok(false);
    }
    Ok(grants(db, b, key)?.contains(&all_users(if write { "WRITE" } else { "READ" })))
}

/// Separate verifier with no management routes. The guest has only the
/// public data permissions checked in the same transaction as each operation.
pub(crate) struct Guest {
    credential: String,
    pub service: s3s::service::S3Service,
}
impl Guest {
    pub fn build(
        store: Option<&Store>,
        admin: &str,
    ) -> Result<Option<std::sync::Arc<Self>>, &'static str> {
        let (key, secret) = (
            std::env::var("CUTIE_DEV_GUEST_KEY"),
            std::env::var("CUTIE_DEV_GUEST_SECRET"),
        );
        if key.is_err() && secret.is_err() && !users::enabled() {
            return Ok(None);
        }
        let (Ok(key), Ok(secret)) = (key, secret) else {
            return Err("guest credentials are incomplete");
        };
        if !public_enabled() || !crate::valid_credentials(&key, &secret) || key == admin {
            return Err("guest requires isolated development credentials");
        }
        let mut builder = s3s::service::S3ServiceBuilder::new(
            store.ok_or("guest requires local storage")?.clone(),
        );
        let mut config = s3s::config::S3Config::default();
        config.enable_sig_v2 = false;
        config.allow_presigned_url = false;
        config.allow_post_signature = false;
        config.sig_v4_allowed_services = vec!["s3".into()];
        config.unsigned_amz_header_allowlist.clear();
        builder.set_config(std::sync::Arc::new(crate::unknown_length::Config::new(
            config,
        )));
        builder.set_access(crate::security::GuestAccess);
        let credential = format!("AWS4-HMAC-SHA256 Credential={key}/");
        if users::enabled()
            && (key.starts_with("CTIAM")
                || key.starts_with("CTU")
                || admin.starts_with("CTIAM")
                || std::env::var_os("CUTIE_DEV_ACCOUNT_ID").is_none())
        {
            return Err("invalid development IAM key namespace or missing account");
        }
        builder.set_auth(users::Verifier(store.unwrap().clone(), key, secret));
        Ok(Some(std::sync::Arc::new(Self {
            credential,
            service: builder.build(),
        })))
    }
    pub fn matches(&self, h: &hyper::HeaderMap) -> bool {
        h.get("authorization").is_some_and(|v| {
            v.as_bytes().starts_with(self.credential.as_bytes())
                || (users::enabled()
                    && v.as_bytes()
                        .starts_with(b"AWS4-HMAC-SHA256 Credential=CTIAM"))
        })
    }
}

fn authenticated() -> Grant {
    let mut g = all_users("READ");
    g.grantee.as_mut().unwrap().uri =
        Some("http://acs.amazonaws.com/groups/global/AuthenticatedUsers".into());
    g
}
fn named(id: String, name: String, permission: String) -> Grant {
    let mut g = controls::owner_acl(id).1.remove(0);
    g.grantee.as_mut().unwrap().display_name = Some(name);
    g.permission = Some(permission.into());
    g
}
type Entries = Vec<(String, String, String)>;

pub(super) fn bucket_grants(
    db: &Connection,
    b: &str,
    owner: &Owner,
    policy: &AccessControlPolicy,
) -> S3Result<()> {
    if policy.owner.as_ref().and_then(|o| o.id.as_ref()) != owner.id.as_ref() {
        return Err(s3_error!(InvalidArgument));
    }
    let grants = policy
        .grants
        .as_ref()
        .filter(|l| l.len() <= 100)
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    if grants.is_empty() {
        return controls::save(db, b, "compat_acl", &"empty");
    }
    if grants.len() == 2 && grants.contains(&all_users("READ")) {
        let base = private_acl::read(db, b)?.1;
        if !grants.contains(&base[0]) {
            return Err(s3_error!(InvalidArgument));
        }
        return canned(db, b, None, "public-read");
    }
    let mut entries = Entries::new();
    let mut primary = false;
    for grant in grants {
        if let Some(g) = grant
            .grantee
            .as_ref()
            .filter(|g| g.type_.as_str() == "AmazonCustomerByEmail")
        {
            let email = g
                .email_address
                .as_ref()
                .filter(|s| !s.is_empty() && g.id.is_none() && g.uri.is_none())
                .ok_or_else(|| s3_error!(InvalidArgument))?;
            let id = std::env::var("CUTIE_DEV_GUEST_KEY")
                .ok()
                .filter(|_| std::env::var("CUTIE_DEV_GUEST_EMAIL").as_ref() == Ok(email))
                .ok_or_else(|| {
                    controls::config_error(
                        "UnresolvableGrantByEmailAddress",
                        hyper::StatusCode::BAD_REQUEST,
                    )
                })?;
            let perm = grant
                .permission
                .as_ref()
                .map(|p| p.as_str())
                .filter(|v| {
                    matches!(
                        *v,
                        "READ" | "WRITE" | "READ_ACP" | "WRITE_ACP" | "FULL_CONTROL"
                    )
                })
                .ok_or_else(|| s3_error!(InvalidArgument))?;
            entries.push((id.clone(), id, perm.to_owned()));
            continue;
        }
        let g = grant
            .grantee
            .as_ref()
            .filter(|g| {
                g.type_.as_str() == "CanonicalUser" && g.email_address.is_none() && g.uri.is_none()
            })
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let id = g.id.as_ref().ok_or_else(|| s3_error!(InvalidArgument))?;
        let permission = grant
            .permission
            .as_ref()
            .map(|v| v.as_str())
            .filter(|v| {
                matches!(
                    *v,
                    "READ" | "WRITE" | "READ_ACP" | "WRITE_ACP" | "FULL_CONTROL"
                )
            })
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        if Some(id) == owner.id.as_ref() && permission == "FULL_CONTROL" {
            primary = true;
            continue;
        }
        entries.push((id.clone(), users::name(db, id)?, permission.to_owned()));
    }
    if !primary {
        return Err(s3_error!(InvalidArgument));
    }
    controls::save(db, b, "compat_grants", &entries)
}
pub(super) fn delegated(
    db: &Connection,
    b: &str,
    k: Option<&str>,
    access: Option<&str>,
    permission: &str,
) -> S3Result<bool> {
    let Some(access) = access else {
        return Ok(false);
    };
    if !public_enabled() {
        return Err(s3_error!(AccessDenied));
    }
    let id = users::identity(db, access)?;
    if controls::get::<String>(db, b, "ownership")?.as_deref() == Some("BucketOwnerEnforced") {
        return Ok(false);
    }
    let block = blocked(db, b)?;
    if block.restrict_public_buckets == Some(true) {
        return Ok(false);
    }
    for g in grants(db, b, k)? {
        if permission == "READ" && g == authenticated() && block.ignore_public_acls != Some(true) {
            return Ok(true);
        }
        // As in S3, an object ACL lets a grantee read. Only a bucket ACL can
        // let one write.
        if (k.is_none() || permission == "READ")
            && g.grantee.as_ref().and_then(|v| v.id.as_ref()) == Some(&id)
            && g.permission
                .as_ref()
                .is_some_and(|p| p.as_str() == "FULL_CONTROL" || p.as_str() == permission)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(super) fn require(
    db: &Connection,
    b: &str,
    access: Option<&str>,
    permission: &str,
) -> S3Result<()> {
    if access.is_none()
        || delegated(db, b, None, access, permission)?
        || (permission == "READ" && allows(db, b, None, false, None)?)
    {
        return Ok(());
    }
    Err(s3_error!(AccessDenied))
}

pub(super) fn owner_permission(
    db: &Connection,
    b: &str,
    k: &str,
    owner: &Owner,
    p: &AccessControlPolicy,
) -> S3Result<bool> {
    let Some([g]) = p.grants.as_deref() else {
        return Ok(false);
    };
    if p.owner.as_ref() != Some(owner)
        || !g.grantee.as_ref().is_some_and(|v| {
            v.type_.as_str() == "CanonicalUser"
                && v.id == owner.id
                && v.uri.is_none()
                && v.email_address.is_none()
        })
    {
        return Ok(false);
    }
    let Some(name) = owner.display_name.as_ref() else {
        return Ok(false);
    };
    let Some(id) = owner.id.as_ref() else {
        return Ok(false);
    };
    let Some(perm @ ("READ" | "WRITE" | "READ_ACP" | "WRITE_ACP")) =
        g.permission.as_ref().map(|p| p.as_str())
    else {
        return Ok(false);
    };
    let stored = [Stored::OwnerPermission(
        id.clone(),
        name.clone(),
        perm.to_owned(),
    )];
    db.execute(
        "INSERT OR REPLACE INTO compat_acl VALUES(?,?,?)",
        params![b, k, serde_json::to_string(&stored).map_err(internal)?],
    )
    .map_err(write_error)?;
    Ok(true)
}

pub(super) fn check_list(db: &Connection, b: &str) -> S3Result<()> {
    if public_enabled()
        && controls::get::<String>(db, b, "policy")?
            .is_some_and(|p| matches!(extra(b, &p), Some(Extra::List(false))))
    {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

/// Only one canonical ID per signed header, in development compatibility mode.
pub(super) fn initial_grants(db: &Connection, b: &str, h: &hyper::HeaderMap) -> S3Result<()> {
    let mut entries = Entries::new();
    for name in h.keys().filter(|k| k.as_str().starts_with("x-amz-grant-")) {
        let perm = match name.as_str() {
            "x-amz-grant-read" => "READ",
            "x-amz-grant-write" => "WRITE",
            "x-amz-grant-read-acp" => "READ_ACP",
            "x-amz-grant-write-acp" => "WRITE_ACP",
            "x-amz-grant-full-control" => "FULL_CONTROL",
            _ => return Err(s3_error!(InvalidArgument)),
        };
        if h.get_all(name).iter().count() != 1 {
            return Err(s3_error!(InvalidArgument));
        }
        let raw = h[name]
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("id="))
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let id = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw);
        entries.push((id.to_owned(), users::name(db, id)?, perm.to_owned()));
    }
    controls::save(db, b, "compat_acl", &"empty")?;
    controls::save(db, b, "compat_grants", &entries)
}
