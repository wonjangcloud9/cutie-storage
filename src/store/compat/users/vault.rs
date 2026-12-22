//! Issued secrets are encrypted before binding SQLite parameters. The
//! wrapping key is separate from SQLCipher and is never part of a snapshot.
use super::*;
use crate::security::accounts::{Accounts, Record};
use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, OnceLock},
};
use zeroize::Zeroizing;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    role: String,
    buckets: Vec<String>,
}
struct Vault {
    cluster: Option<crate::store::stripe::Engine>,
    key: LessSafeKey,
    registry: Option<Arc<Accounts>>,
    bindings: BTreeMap<String, Binding>,
}
static VAULT: OnceLock<Vault> = OnceLock::new();
fn vault() -> S3Result<&'static Vault> {
    VAULT.get().ok_or_else(|| s3_error!(AccessDenied))
}
pub fn production() -> bool {
    std::env::var_os("CUTIE_IAM_ACCOUNT_ID").is_some()
}
pub async fn configure(
    store: Option<&Store>,
    cluster: Option<crate::store::stripe::Engine>,
    registry: Option<Arc<Accounts>>,
    readonly: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let dev = std::env::var_os("CUTIE_DEV_IAM_USERS").is_some();
    if !production() && !dev {
        return Ok(());
    }
    if cluster
        .as_ref()
        .is_some_and(|e| !e.shared_sessions() || !production())
    {
        return Err("distributed IAM requires TLS and etcd".into());
    }
    if readonly
        || production()
            != (registry.is_some() && (cluster.is_some() || store.is_some_and(|s| s.key.is_some())))
        || (production() && (dev || std::env::var_os("CUTIE_DEV_ACCOUNT_ID").is_some()))
        || (!production() && (!enabled() || registry.is_some()))
    {
        return Err("IAM requires a TLS writer or explicit isolated development mode".into());
    }
    let path = std::env::var_os("CUTIE_IAM_KEY_FILE").ok_or("IAM needs CUTIE_IAM_KEY_FILE")?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 32 {
        return Err("IAM requires a 32-byte key file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("IAM key file must be private".into());
        }
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut *bytes)?;
    if store
        .and_then(|s| s.key.as_ref())
        .is_some_and(|k| crate::security::sqlcipher_key(&bytes).is_ok_and(|other| other == *k))
    {
        return Err("use a separate IAM wrapping key".into());
    }
    let key = LessSafeKey::new(
        UnboundKey::new(&aead::AES_256_GCM, &*bytes).map_err(|_| "invalid IAM key")?,
    );
    let bindings = if production() {
        serde_json::from_str(&std::env::var("CUTIE_IAM_BINDINGS")?)?
    } else {
        BTreeMap::new()
    };
    VAULT
        .set(Vault {
            cluster: cluster.clone(),
            key,
            registry,
            bindings,
        })
        .map_err(|_| "already configured")?;
    let account = account().map_err(|_| "missing account")?;
    if let Some(engine) = cluster {
        engine
            .iam_check()
            .await
            .map_err(|_| "inconsistent or unavailable IAM catalog")?;
        return Ok(());
    }
    let store = store.ok_or("IAM database unavailable")?;
    store.snapshot(move|db|{
 let mut stmt=db.prepare("SELECT name,uid,access,secret FROM dev_users JOIN dev_keys USING(uid) WHERE account=?").map_err(internal)?;
 let mut rows=stmt.query([&account]).map_err(internal)?;
 while let Some(row)=rows.next().map_err(internal)?{
 let id:String=row.get(2).map_err(internal)?;
 let secret=open(&account,row.get_ref(1).map_err(internal)?.as_str().map_err(internal)?,&id,&row.get::<_,String>(3).map_err(internal)?)?;
 if let Some((registry,record))=authorization(&row.get::<_,String>(0).map_err(internal)?,&id,&secret)? {registry.insert(&record);}
 }
 Ok(())
 }).await.map_err(|_|"IAM keys unreadable or binding rejected, check account, key and scope")?;
    Ok(())
}

fn context(account: &str, uid: &str, id: &str) -> String {
    format!(
        "cutie-iam-v1/{}/{account}/{uid}/{id}",
        if production() { "tls" } else { "dev" }
    )
}
pub(crate) fn seal(account: &str, uid: &str, id: &str, secret: &str) -> S3Result<String> {
    let mut nonce = [0; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| s3_error!(InternalError))?;
    let mut data = Zeroizing::new(secret.as_bytes().to_vec());
    vault()?
        .key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context(account, uid, id).as_bytes()),
            &mut *data,
        )
        .map_err(|_| s3_error!(InternalError))?;
    Ok(format!(
        "iam1:{}",
        STANDARD.encode([nonce.as_slice(), &data].concat())
    ))
}
pub(crate) fn open(account: &str, uid: &str, id: &str, value: &str) -> S3Result<String> {
    let invalid = || s3_error!(InvalidAccessKeyId);
    let mut data = Zeroizing::new(
        STANDARD
            .decode(value.strip_prefix("iam1:").ok_or_else(invalid)?)
            .map_err(|_| invalid())?,
    );
    let nonce = Nonce::try_assume_unique_for_key(data.get(..12).ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let raw = vault()?
        .key
        .open_in_place(
            nonce,
            Aad::from(context(account, uid, id).as_bytes()),
            &mut data[12..],
        )
        .map_err(|_| invalid())?;
    Ok(std::str::from_utf8(raw).map_err(|_| invalid())?.to_owned())
}
pub(crate) fn authorization(
    name: &str,
    id: &str,
    secret: &str,
) -> S3Result<Option<(&'static Accounts, Record)>> {
    let v = vault()?;
    let Some(registry) = &v.registry else {
        return Ok(None);
    };
    let b = v
        .bindings
        .get(name)
        .ok_or_else(|| s3_error!(AccessDenied))?;
    let record = Record {
        name: format!("iam-{id}"),
        access_key: id.to_owned(),
        secret: secret.to_owned(),
        role: b.role.clone(),
        buckets: b.buckets.clone(),
        created_unix: 0,
    };
    registry
        .admissible(&record)
        .map_err(|_| s3_error!(AccessDenied))?;
    Ok(Some((registry, record)))
}
pub(crate) fn revoke(id: &str) {
    if let Some(r) = VAULT.get().and_then(|v| v.registry.as_ref()) {
        r.remove(id)
    }
}

pub(crate) fn cluster() -> Option<&'static crate::store::stripe::Engine> {
    VAULT.get()?.cluster.as_ref()
}
pub(crate) fn binding_digest() -> S3Result<String> {
    use sha2::{Digest, Sha256};
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&vault()?.bindings).map_err(internal)?)
    ))
}
pub(crate) fn retain_iam(live: &std::collections::HashSet<&str>) -> S3Result<()> {
    vault()?
        .registry
        .as_ref()
        .ok_or_else(|| s3_error!(AccessDenied))?
        .retain_iam(live)
        .map_err(|_| s3_error!(ServiceUnavailable))
}
pub(crate) fn register(name: &str, id: &str, secret: &str) -> S3Result<()> {
    let registry = vault()?
        .registry
        .as_ref()
        .ok_or_else(|| s3_error!(AccessDenied))?;
    if registry.secret(id).is_none() {
        let (_, record) =
            authorization(name, id, secret)?.ok_or_else(|| s3_error!(AccessDenied))?;
        registry.insert(&record);
    }
    Ok(())
}
