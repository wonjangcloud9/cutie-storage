//! Explicit, loopback-only ACL compatibility for single-owner development stores.
//! No anonymous administration, account creation or cross-bucket delegation.
use super::*;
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
        || !matches!(acl, "public-read" | "public-read-write")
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
        let mut grants = vec![all_users("READ")];
        if acl == "public-read-write" {
            grants.push(all_users("WRITE"));
        }
        save(db, b, k, &grants)
    } else {
        controls::save(db, b, "compat_acl", &acl)
    }
}
#[derive(serde::Serialize, Deserialize)]
enum Stored {
    AllUsersRead,
    AllUsersWrite,
    CanonicalOwner(String),
}
pub(super) fn save(db: &Connection, b: &str, k: &str, grants: &Grants) -> S3Result<()> {
    let values = grants
        .iter()
        .map(|g| {
            if *g == all_users("READ") {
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
                Stored::AllUsersRead => all_users("READ"),
                Stored::AllUsersWrite => all_users("WRITE"),
                Stored::CanonicalOwner(id) => controls::owner_acl(id).1.remove(0),
            })
            .collect());
    }
    Ok(
        match controls::get::<String>(db, b, "compat_acl")?.as_deref() {
            Some("public-read") => vec![all_users("READ")],
            Some("public-read-write") => vec![all_users("READ"), all_users("WRITE")],
            _ => Vec::new(),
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
    action: String,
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

pub(super) enum Extra {
    All,
    Ip(std::net::IpAddr),
    Account,
    Logging,
}
pub(super) fn extra(b: &str, s: &str) -> Option<Extra> {
    if !public_enabled() || s.len() > 20480 {
        return None;
    }
    if access_log::ceph::policy(b, s) {
        return Some(Extra::Logging);
    }
    let doc: Document = serde_json::from_str(s).ok()?;
    let [st] = doc.statement.as_slice() else {
        return None;
    };
    let bucket = format!("arn:aws:s3:::{b}");
    if doc.version != "2012-10-17"
        || st.effect != "Allow"
        || !st.resource.contains(&bucket)
        || st
            .resource
            .iter()
            .any(|r| r != &bucket && r != &format!("{bucket}/*"))
    {
        return None;
    }
    let principal = match &st.principal {
        Principal::Text(s) => s,
        Principal::Map(m) => &m.aws,
    };
    match (st.action.as_str(), principal.as_str(), &st.condition) {
        ("*", "*", None) if st.resource.contains(&format!("{bucket}/*")) => Some(Extra::All),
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

#[derive(Clone, Copy)]
pub(crate) struct Peer(pub std::net::IpAddr);

pub(super) fn allows(
    db: &Connection,
    b: &str,
    key: Option<&str>,
    write: bool,
    peer: Option<Peer>,
) -> S3Result<bool> {
    if !public_enabled() || (write && key.is_some()) {
        return Ok(false);
    }
    let block = blocked(db, b)?;
    if block.restrict_public_buckets == Some(true) {
        return Ok(false);
    }
    if let Some(s) = controls::get::<String>(db, b, "policy")? {
        match extra(b, &s) {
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
        if key.is_err() && secret.is_err() {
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
        builder.set_auth(s3s::auth::SimpleAuth::from_single(key, secret));
        Ok(Some(std::sync::Arc::new(Self {
            credential,
            service: builder.build(),
        })))
    }
    pub fn matches(&self, h: &hyper::HeaderMap) -> bool {
        h.get("authorization")
            .is_some_and(|v| v.as_bytes().starts_with(self.credential.as_bytes()))
    }
}
