pub(crate) mod accounts;
mod expiry;
pub(crate) mod fields;
pub(crate) mod reload;
use fields::Fields;
mod roles;
pub(crate) mod sts;
pub use expiry::MetricsTokens;
mod compare;
pub(crate) use compare::snapshot_gap;
mod incremental;
pub(crate) mod recovery_space;
mod repack;
pub(crate) mod sealed_version;
pub mod snapshot;
mod writer_guard;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
    auth::SimpleAuth,
    dto::{
        CompleteMultipartUploadInput, CopyObjectInput, CopySource, ETagCondition, PutObjectInput,
        UploadPartCopyInput,
    },
    s3_error,
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, version::TLS13},
};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error>;
pub type DbKey = Arc<Zeroizing<String>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, deserialize_with = "writer_guard::configured")]
    writer_guard: Option<writer_guard::Guard>,
    certificate: PathBuf,
    private_key: PathBuf,
    hybrid_only: bool,
    bucket_owner_id: Option<String>,
    pub audit_socket: Option<PathBuf>,
    pub audit_ack_timeout_ms: Option<u64>,
    metrics_token_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "expiry::configured")]
    metrics_token_expires_at_unix: Option<expiry::Deadline>,
    #[serde(default, deserialize_with = "expiry::configured")]
    previous_metrics_token: Option<expiry::Previous>,
    db_key_file: Option<PathBuf>,
    db_key_command: Option<Vec<String>>,
    db_key_timeout_seconds: Option<u64>,
    users: Vec<User>,
    #[serde(default)]
    assume_roles: Vec<roles::Grant>,
    #[serde(default)]
    oidc_trusts: Vec<sts::Trust>,
    #[serde(default)]
    ldap_trusts: Vec<sts::LdapTrust>,
    protected_buckets: HashSet<String>,
    #[serde(default, deserialize_with = "expiry::configured")]
    pub(crate) evidence_limits: Option<EvidenceLimits>,
    #[serde(default, deserialize_with = "expiry::configured")]
    replica_max_retention_days: Option<std::num::NonZeroU16>,
    #[serde(default)]
    pub(crate) replica_multipart: bool,
    #[serde(default, deserialize_with = "expiry::configured")]
    pub(crate) replica_staging_limits: Option<StagingLimits>,
}

// Never accept this reduced profile on a network listener. Preserve
// strict decoding (including duplicate field checks) for both formats.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryKey {
    db_key_file: Option<PathBuf>,
    db_key_command: Option<Vec<String>>,
    db_key_timeout_seconds: Option<u64>,
}

pub(crate) async fn offline_key(path: PathBuf) -> Result<DbKey, Error> {
    let bytes = fs::read(path)?;
    if let Ok(key) = serde_json::from_slice::<RecoveryKey>(&bytes) {
        return Profile::read_db_key(
            &key.db_key_file,
            &key.db_key_command,
            key.db_key_timeout_seconds,
        )
        .await;
    }
    serde_json::from_slice::<Profile>(&bytes)?.key().await
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    name: String,
    access_key: String,
    secret_file: PathBuf,
    #[serde(default)]
    session_tokens: bool,
    #[serde(default, deserialize_with = "expiry::configured")]
    expires_at_unix: Option<expiry::Deadline>,
    buckets: HashSet<String>,
    role: Role,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Issuer,
    Reader,
    Writer,
    Backup,
    #[serde(rename = "object_manager")]
    ObjectManager,
    #[serde(rename = "evidence_publisher")]
    EvidencePublisher,
    #[serde(rename = "evidence_reader")]
    EvidenceReader,
    #[serde(rename = "replica_reader")]
    ReplicaReader,
    #[serde(rename = "replica_writer")]
    ReplicaWriter,
    #[serde(rename = "event_consumer")]
    EventConsumer,
}

#[derive(Clone)]
pub enum Principal {
    Admin,
    User(String),
}

#[derive(Clone)]
pub struct EventConsumer;

#[derive(Clone, Copy)]
pub(crate) struct Replica {
    pub retention_days: Option<std::num::NonZeroU16>,
    pub staging: Option<StagingLimits>,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StagingLimits {
    pub max_uploads: std::num::NonZeroU32,
    pub max_bytes: std::num::NonZeroU64,
}

#[derive(Clone)]
struct EvidenceReader;

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceLimits {
    #[serde(default, deserialize_with = "expiry::configured")]
    pub puts_per_minute: Option<std::num::NonZeroU32>,
    #[serde(default, deserialize_with = "expiry::configured")]
    pub max_retention_days: Option<std::num::NonZeroU16>,
    pub max_versions: std::num::NonZeroU64,
    pub max_bytes: std::num::NonZeroU64,
}

#[derive(Clone, Copy)]
pub(crate) struct EvidencePublisher(pub Option<EvidenceLimits>);

fn evidence_key(key: &str) -> bool {
    let hash = key
        .strip_prefix("cutie-evidence/v1/")
        .and_then(|v| v.strip_suffix(".json"));
    hash.is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn evidence_version(key: &str, version: Option<&str>) -> S3Result<()> {
    if !evidence_key(key) || !version.is_some_and(|v| !v.is_empty() && v != "null") {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

#[derive(Clone)]
pub struct Policy {
    archive: Option<String>,
    admin: String,
    bucket_owner_id: Option<String>,
    users: HashMap<String, User>,
    accounts: Arc<accounts::Accounts>,
    sessions: sts::Sessions,
    roles: Arc<roles::Bindings>,
    oidc: Arc<HashMap<String, sts::Trust>>,
    ldap: Arc<HashMap<String, sts::LdapDirectory>>,
    stripe: bool,
    protected: HashSet<String>,
    evidence_limits: Option<EvidenceLimits>,
    replica_max_retention_days: Option<std::num::NonZeroU16>,
    replica_multipart: bool,
    replica_staging_limits: Option<StagingLimits>,
}

impl Policy {
    pub fn shared(&self, bucket: &str) -> bool {
        self.users.values().any(|u| u.buckets.contains(bucket))
            || self.accounts.any(|u| u.buckets.contains(bucket))
            || self.roles.values().any(|r| r.shared(bucket))
    }

    /// The registry of users created through the admin API.
    pub(crate) fn accounts(&self) -> Arc<accounts::Accounts> {
        self.accounts.clone()
    }
}

impl Profile {
    pub(crate) fn stripe_admin_only(&self) -> bool {
        self.users.is_empty()
            && self.assume_roles.is_empty()
            && self.oidc_trusts.is_empty()
            && self.ldap_trusts.is_empty()
            && self.stripe_compatible()
    }
    pub(crate) fn stripe_compatible(&self) -> bool {
        self.users.iter().all(|u| {
            matches!(
                u.role,
                Role::Reader | Role::Writer | Role::ObjectManager | Role::Issuer
            ) && u.buckets.iter().all(|b| s3s::path::check_bucket_name(b))
        }) && self
            .assume_roles
            .iter()
            .all(roles::Grant::stripe_compatible)
            && self.writer_guard.is_none()
            && self.protected_buckets.is_empty()
            && self.evidence_limits.is_none()
            && !self.replica_multipart
            && self.replica_staging_limits.is_none()
            && self.replica_max_retention_days.is_none()
    }
    pub fn claim_writer(
        &mut self,
        database: &std::path::Path,
    ) -> Result<Option<writer_guard::Guard>, Error> {
        if let Some(guard) = &self.writer_guard {
            guard.acquire(database)?;
        }
        Ok(self.writer_guard.take())
    }

    pub fn load(path: PathBuf) -> Result<Self, Error> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    // Read only on TLS server startup. Offline recovery commands do not
    // require the monitoring agent's credential.
    fn read_token(path: &std::path::Path) -> Result<[u8; 32], Error> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let meta = path.metadata()?;
        if !meta.is_file() || !(64..=66).contains(&meta.len()) {
            return Err("expected a metrics token file with 64 hexadecimal characters".into());
        }
        let mut token = Zeroizing::new(Vec::with_capacity(67));
        fs::File::open(path)?.take(67).read_to_end(&mut token)?;
        let raw = token
            .strip_suffix(b"\r\n")
            .or_else(|| token.strip_suffix(b"\n"))
            .unwrap_or(&token);
        if raw.len() != 64 || !raw.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid metrics token".into());
        }
        Ok(Sha256::digest(raw).into())
    }

    pub async fn key(&self) -> Result<DbKey, Error> {
        Self::read_db_key(
            &self.db_key_file,
            &self.db_key_command,
            self.db_key_timeout_seconds,
        )
        .await
    }

    async fn read_db_key(
        file: &Option<PathBuf>,
        command: &Option<Vec<String>>,
        timeout: Option<u64>,
    ) -> Result<DbKey, Error> {
        let bytes = Self::read_raw_key(file, command, timeout).await?;
        sqlcipher_key(&bytes)
    }

    pub(crate) async fn read_raw_key(
        file: &Option<PathBuf>,
        command: &Option<Vec<String>>,
        timeout: Option<u64>,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        match (file, command) {
            (Some(path), None) => {
                use std::io::Read;
                if !path.metadata()?.is_file() {
                    return Err("database key must be a regular file".into());
                }
                let mut file = fs::File::open(path)?;
                file.read_exact(&mut *bytes)?;
                if file.read(&mut [0])? != 0 {
                    return Err("database key file exceeds 32 bytes".into());
                }
            }
            (None, Some(cmd)) if !cmd.is_empty() && std::path::Path::new(&cmd[0]).is_absolute() => {
                let seconds = timeout.unwrap_or(30);
                if !(1..=120).contains(&seconds) {
                    return Err("db_key_timeout_seconds must be 1 through 120".into());
                }
                let mut child = Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .env_remove("CUTIE_SECRET_KEY")
                    .env_remove("CUTIE_ACCESS_KEY")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()?;
                let mut pipe = child.stdout.take().ok_or("missing provider pipe")?;
                // Accept precisely one binary key and a successful exit within one deadline.
                let result = tokio::time::timeout(Duration::from_secs(seconds), async {
                    pipe.read_exact(&mut *bytes).await?;
                    if pipe.read(&mut [0]).await? != 0 {
                        return Ok::<_, std::io::Error>(false);
                    }
                    Ok(child.wait().await?.success())
                })
                .await;
                if !matches!(result, Ok(Ok(true))) {
                    let _ = child.kill().await;
                    return Err(if result.is_err() {
                        "database key provider timed out"
                    } else {
                        "database key provider failed or returned an invalid key length"
                    }
                    .into());
                }
            }
            _ => return Err("specify one database key file or absolute provider command".into()),
        }
        Ok(bytes)
    }

    /// The acceptor and the certificate source it resolves through, for rotation.
    pub fn tls(&self) -> Result<(TlsAcceptor, Arc<reload::Certificates>), Error> {
        let mut provider = aws_lc_rs::default_provider();
        let hybrid = aws_lc_rs::kx_group::X25519MLKEM768;
        if self.hybrid_only {
            provider.kx_groups = vec![hybrid];
        } else {
            provider
                .kx_groups
                .retain(|group| group.name() != hybrid.name());
            provider.kx_groups.insert(0, hybrid);
        }
        let provider = Arc::new(provider);
        let certificates = Arc::new(
            reload::Certificates::new(
                self.certificate.clone(),
                self.private_key.clone(),
                provider.clone(),
            )
            .map_err(|e| e.to_string())?,
        );
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(certificates.clone());
        Ok((TlsAcceptor::from(Arc::new(config)), certificates))
    }

    pub fn policy(
        self,
        admin: String,
        auth: &mut SimpleAuth,
        archive: Option<String>,
    ) -> Result<Policy, Error> {
        if self
            .bucket_owner_id
            .as_ref()
            .is_some_and(|id| id.len() != 12 || !id.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err("bucket_owner_id must contain 12 ASCII digits".into());
        }
        let mut users = HashMap::new();
        for user in self.users {
            let secret = Zeroizing::new(fs::read_to_string(&user.secret_file)?);
            let secret = secret.trim_end_matches(['\r', '\n']);
            let valid_scope = if matches!(user.role, Role::Issuer) {
                user.buckets.is_empty() && !user.session_tokens
            } else {
                !user.buckets.is_empty()
            };
            if !super::valid_credentials(&user.access_key, secret)
                || user.name.trim().is_empty()
                || user.name == "admin"
                || user.name.starts_with("assumed-role/")
                || !valid_scope
                || auth
                    .register(user.access_key.clone(), secret.to_owned().into())
                    .is_some()
            {
                return Err("invalid or duplicate S3 user credentials".into());
            }
            users.insert(user.access_key.clone(), user);
        }
        let stripe = std::env::var_os("CUTIE_ENGINE").is_some_and(|v| v == "stripe-v1");
        let mut roles = roles::compile(self.assume_roles, self.bucket_owner_id.as_deref(), &users)?;
        let oidc = sts::compile(
            self.oidc_trusts,
            self.bucket_owner_id.as_deref(),
            &mut roles,
        )?;
        let ldap = sts::compile_ldap(
            self.ldap_trusts,
            self.bucket_owner_id.as_deref(),
            &mut roles,
        )?;
        let mut reserved: HashSet<String> = users
            .values()
            .flat_map(|u| [u.access_key.clone(), u.name.clone()])
            .collect();
        reserved.insert(admin.clone());
        Ok(Policy {
            accounts: Arc::new(accounts::Accounts::new(
                reserved,
                self.protected_buckets.clone(),
            )),
            stripe,
            oidc: Arc::new(oidc),
            ldap: Arc::new(ldap),
            roles: Arc::new(roles),
            sessions: sts::Sessions::default(),
            archive,
            admin,
            bucket_owner_id: self.bucket_owner_id,
            users,
            protected: self.protected_buckets,
            evidence_limits: self.evidence_limits,
            replica_max_retention_days: self.replica_max_retention_days,
            replica_multipart: self.replica_multipart,
            replica_staging_limits: self.replica_staging_limits,
        })
    }
}

// An explicit owner assertion must be verifiable even for the administrator.
fn check_owner(headers: &hyper::HeaderMap, configured: Option<&str>) -> S3Result<()> {
    for header in [
        "x-amz-expected-bucket-owner",
        "x-amz-source-expected-bucket-owner",
    ] {
        let mut values = headers.get_all(header).iter();
        if let Some(value) = values.next()
            && (values.next().is_some() || Some(value.as_bytes()) != configured.map(str::as_bytes))
        {
            return Err(s3_error!(AccessDenied));
        }
    }
    Ok(())
}

// Deny customer-key destinations before any upload data is accepted. A
// customer-key copy source is an unsupported read, not a destination choice.
fn blocked_customer_key(op: &str, name: &str) -> bool {
    matches!(
        op,
        "CopyObject"
            | "CreateMultipartUpload"
            | "UploadPart"
            | "UploadPartCopy"
            | "CompleteMultipartUpload"
    ) && name.starts_with("x-amz-server-side-encryption-customer-")
}

fn check_storage_headers(headers: &hyper::HeaderMap, op: &str) -> S3Result<()> {
    if crate::store::minio_compat() {
        let algo = headers.get("x-amz-server-side-encryption");
        if algo.is_some() && matches!(op, "HeadObject" | "GetObject") {
            return Err(s3_error!(InvalidArgument));
        }
        if algo.is_some()
            && headers.keys().any(|k| {
                k.as_str()
                    .starts_with("x-amz-server-side-encryption-customer-")
            })
        {
            return Err(s3_error!(InvalidArgument));
        }
        if algo.is_some_and(|s| s != "aws:kms" && s != "AES256" && s != "aws:kms:dsse") {
            return Err(s3_error!(InvalidArgument));
        }
        if headers.contains_key("x-amz-server-side-encryption-aws-kms-key-id")
            && (algo.is_none_or(|v| v != "aws:kms") || matches!(op, "GetObject" | "HeadObject"))
        {
            return Err(s3_error!(InvalidArgument));
        }
    }
    if matches!(op, "PutObject" | "CopyObject" | "CreateMultipartUpload") {
        if headers.get_all("x-amz-storage-class").iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if headers.get("x-amz-storage-class").is_some_and(|v| {
            v != "STANDARD"
                && !(op == "PutObject" && v == "INTELLIGENT_TIERING"
                    || crate::store::minio_compat()
                        && (v == "STANDARD_IA" || v == "GLACIER" || v == "REDUCED_REDUNDANCY"))
        }) {
            return Err(s3_error!(NotImplemented));
        }
        if headers.get_all("x-amz-acl").iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if headers
            .keys()
            .any(|h| h.as_str().starts_with("x-amz-grant-"))
            || headers.get("x-amz-acl").is_some_and(|acl| {
                acl != "bucket-owner-full-control"
                    && !(crate::store::minio_compat() && acl == "private")
                    && !(crate::store::compat::public_enabled()
                        && matches!(op, "PutObject" | "CopyObject")
                        && (acl == "public-read"
                            || acl == "public-read-write"
                            || acl == "authenticated-read"))
            })
        {
            return Err(s3_error!(AccessControlListNotSupported));
        }
    } else if !matches!(op, "CreateBucket" | "PutBucketAcl" | "PutObjectAcl")
        && (headers.contains_key("x-amz-acl")
            || headers
                .keys()
                .any(|h| h.as_str().starts_with("x-amz-grant-")))
    {
        return Err(s3_error!(AccessControlListNotSupported));
    }
    // Only these signed writes can request AES256. The store must also
    // have per-body encryption active. Reject even partial customer/KMS fields.
    let customer_copy =
        matches!(op, "CopyObject" | "UploadPartCopy") && crate::store::minio_compat();
    let multipart = matches!(
        op,
        "CreateMultipartUpload" | "UploadPart" | "CompleteMultipartUpload" | "UploadPartCopy"
    ) && crate::store::minio_compat();
    if !customer_copy
        && !multipart
        && headers
            .keys()
            .any(|key| blocked_customer_key(op, key.as_str()))
    {
        return Err(s3_error!(AccessDenied));
    }
    const SSE: &str = "x-amz-server-side-encryption";
    if headers.get_all(SSE).iter().count() > 1 {
        return Err(s3_error!(InvalidRequest));
    }
    let explicit_kms = crate::store::minio_compat()
        && (multipart || matches!(op, "PutObject" | "CopyObject"))
        && headers.get(SSE).is_some_and(|v| v == "aws:kms")
        && headers
            .get_all("x-amz-server-side-encryption-aws-kms-key-id")
            .iter()
            .count()
            == 1;
    if headers.keys().any(|h| {
        let name = h.as_str();
        if explicit_kms && matches!(name, SSE | "x-amz-server-side-encryption-aws-kms-key-id") {
            return false;
        }
        if name == SSE
            && matches!(op, "PutObject" | "CopyObject" | "CreateMultipartUpload")
            && headers.get(SSE).is_some_and(|v| v == "AES256")
        {
            return false;
        }
        if customer_copy
            && headers.get_all(name).iter().count() == 1
            && name
                .strip_prefix("x-amz-copy-source-")
                .or_else(|| name.strip_prefix("x-amz-"))
                .is_some_and(|k| {
                    matches!(
                        k,
                        "server-side-encryption-customer-algorithm"
                            | "server-side-encryption-customer-key"
                            | "server-side-encryption-customer-key-md5"
                    )
                })
        {
            return false;
        }
        // SSE-C on single-part writes and reads; the store checks the rest.
        if name.starts_with("x-amz-server-side-encryption-customer-")
            && (matches!(op, "PutObject" | "GetObject" | "HeadObject")
                || ((multipart || (crate::store::minio_compat() && op == "GetObjectAttributes"))
                    && matches!(
                        name,
                        "x-amz-server-side-encryption-customer-algorithm"
                            | "x-amz-server-side-encryption-customer-key"
                            | "x-amz-server-side-encryption-customer-key-md5"
                    )))
            && headers.get_all(name).iter().count() == 1
        {
            return false;
        }
        name.starts_with(SSE) || name.starts_with("x-amz-copy-source-server-side-encryption")
    }) {
        return Err(s3_error!(NotImplemented));
    }
    for (header, allowed) in [
        (
            "x-amz-tagging",
            matches!(op, "PutObject" | "CopyObject" | "CreateMultipartUpload"),
        ),
        ("x-amz-tagging-directive", op == "CopyObject"),
    ] {
        if headers.get_all(header).iter().count() > usize::from(allowed) {
            return Err(s3_error!(InvalidRequest));
        }
    }
    Ok(())
}

/// An unsigned GET or HEAD of one object. The store serves it only if the
/// bucket policy allows s3:GetObject for everyone on that key and denies nothing.
#[derive(Clone)]
pub struct Anonymous;

// Admit no other anonymous request: no listing, subresource, version, part,
// response override, write or bucket operation.
fn anonymous(cx: &mut S3AccessContext<'_>) -> S3Result<()> {
    let op = cx.s3_op().name();
    let extra = cx.uri().query().is_some_and(|q| {
        q.split('&').any(|arg| {
            let name = arg.split('=').next().unwrap_or_default();
            let name = percent_encoding::percent_decode_str(name).decode_utf8_lossy();
            !name.is_empty() && name != "x-id"
        })
    });
    if !matches!(op, "GetObject" | "HeadObject") || cx.s3_path().get_object_key().is_none() || extra
    {
        return Err(s3_error!(AccessDenied, "Signature is required"));
    }
    check_storage_headers(cx.headers(), op)?;
    cx.extensions_mut().insert(Anonymous);
    Ok(())
}

// Checksums and signing fields carry no permission of their own.
fn only_signing_headers(headers: &hyper::HeaderMap, extra: &[&str]) -> bool {
    headers.keys().all(|h| {
        let k = h.as_str();
        !k.starts_with("x-amz-")
            || matches!(
                k,
                "x-amz-content-sha256"
                    | "x-amz-date"
                    | "x-amz-sdk-checksum-algorithm"
                    | "x-amz-checksum-crc32"
                    | "x-amz-checksum-crc32c"
                    | "x-amz-checksum-sha256"
                    | "x-amz-checksum-crc64nvme"
            )
            || extra.contains(&k)
    })
}

pub(crate) struct GuestAccess;
#[async_trait::async_trait]
impl S3Access for GuestAccess {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        if cx.credentials().is_none()
            || !cx.headers().contains_key("authorization")
            || cx
                .extensions_mut()
                .get::<crate::store::compat::Peer>()
                .is_none()
        {
            return Err(s3_error!(AccessDenied));
        }
        sts::permanent_only(cx.headers(), cx.uri())?;
        check_owner(cx.headers(), None)?;
        let access = cx
            .credentials()
            .ok_or_else(|| s3_error!(AccessDenied))?
            .access_key
            .clone();
        cx.extensions_mut()
            .get_mut::<crate::store::compat::Peer>()
            .ok_or_else(|| s3_error!(AccessDenied))?
            .1 = Some(access);
        let op = cx.s3_op().name();
        match op {
            "HeadBucket" | "GetBucketAcl" | "PutBucketAcl" => {
                check_storage_headers(cx.headers(), op)
            }
            "GetObject" | "HeadObject" => anonymous(cx),
            // The store requires a bucket policy that names this exact action
            // and key. Versions, owners and governance bypass stay refused.
            "GetObjectTagging" | "PutObjectTagging" | "DeleteObjectTagging" => {
                let plain = cx.uri().query().is_some_and(|q| {
                    q.split('&').all(|arg| {
                        matches!(arg, "tagging" | "tagging=") || arg == format!("x-id={op}")
                    })
                });
                if !plain || !only_signing_headers(cx.headers(), &[]) {
                    return Err(s3_error!(AccessDenied));
                }
                check_storage_headers(cx.headers(), op)
            }
            "CopyObject" => {
                if cx.uri().query().is_some_and(|v| v != "x-id=CopyObject")
                    || !only_signing_headers(cx.headers(), &["x-amz-copy-source"])
                    || cx
                        .headers()
                        .get("x-amz-copy-source")
                        .is_none_or(|v| v.as_bytes().contains(&b'?'))
                {
                    return Err(s3_error!(AccessDenied));
                }
                check_storage_headers(cx.headers(), op)
            }
            "ListObjects" | "ListObjectsV2" | "PutObject" => {
                if op == "PutObject"
                    && (cx.uri().query().is_some_and(|v| v != "x-id=PutObject")
                        || !only_signing_headers(cx.headers(), &[]))
                {
                    return Err(s3_error!(AccessDenied));
                }
                check_storage_headers(cx.headers(), op)?;
                cx.extensions_mut().insert(Anonymous);
                Ok(())
            }
            _ => Err(s3_error!(AccessDenied)),
        }
    }
}

pub struct DevelopmentAccess;

#[async_trait::async_trait]
impl S3Access for DevelopmentAccess {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        if cx.credentials().is_none() {
            crate::store::access_log::capture(cx);
            check_owner(cx.headers(), None)?;
            let from_peer = cx
                .extensions_mut()
                .get::<crate::store::compat::Peer>()
                .is_some();
            let op = cx.s3_op().name();
            if from_peer
                && crate::store::compat::public_enabled()
                && matches!(op, "PutObject" | "ListObjects" | "ListObjectsV2")
                && !cx
                    .headers()
                    .keys()
                    .any(|h| h.as_str().starts_with("x-amz-") || h.as_str() == "authorization")
                && (op != "PutObject" || cx.uri().query().is_none())
            {
                check_storage_headers(cx.headers(), op)?;
                cx.extensions_mut().insert(Anonymous);
                return Ok(());
            }
            return anonymous(cx);
        }
        crate::store::access_log::capture(cx);
        sts::permanent_only(cx.headers(), cx.uri())?;
        check_storage_headers(cx.headers(), cx.s3_op().name())?;
        Fields::parse(cx.uri(), cx.headers(), cx.s3_op().name(), None)?.attach(cx.extensions_mut());
        check_owner(cx.headers(), None)
    }
}

#[async_trait::async_trait]
impl S3Access for Policy {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        crate::store::access_log::capture(cx);
        let xml_body = cx.extensions_mut().get::<crate::store::XmlBody>().cloned();
        let op = cx.s3_op().name();
        let bucket = cx.s3_path().get_bucket_name();
        if cx.credentials().is_none() {
            let key = cx.s3_path().get_object_key().map(|s| {
                use sha2::{Digest, Sha256};
                format!("{:x}", Sha256::digest(s.as_bytes()))
            });
            let request = serde_json::json!({
                "actor": "anonymous", "operation": op, "bucket": bucket, "key_sha256": key
            });
            crate::audit::CURRENT
                .with(|event| event.authenticated(request))
                .await
                .map_err(|_| s3_error!(ServiceUnavailable))?;
            check_owner(cx.headers(), self.bucket_owner_id.as_deref())?;
            return anonymous(cx);
        }
        let creds = cx.credentials().ok_or_else(|| s3_error!(AccessDenied))?;
        let directory = self.directory_session(&creds.access_key, cx.headers(), cx.uri())?;
        let user = if directory.is_none() {
            self.resolve(&creds.access_key, cx.headers(), cx.uri())?
        } else {
            None
        };
        let admin = creds.access_key == self.admin;
        let fields = Fields::parse(cx.uri(), cx.headers(), op, self.bucket_owner_id.as_deref());
        let actor = if directory.is_some() {
            Some("directory-reader")
        } else if admin {
            Some("admin")
        } else {
            user.map(|u| u.name.as_str())
        };
        crate::audit::CURRENT
            .with(|event| {
                use sha2::{Digest, Sha256};
                // Distinguish two active credentials during a rotation without logging their values.
                let credential = format!("{:x}", Sha256::digest(creds.access_key.as_bytes()));
                let key_hash = cx
                    .s3_path()
                    .get_object_key()
                    .map(|s| format!("{:x}", Sha256::digest(s.as_bytes())));
                let mut request = serde_json::json!({
                    "actor": actor, "operation": op, "bucket": bucket, "key_sha256": key_hash,
                    "access_key_sha256": credential
                });
                if let Some(digest) = &self.archive {
                    request["snapshot_sha256"] = digest.clone().into();
                }
                if op.ends_with("ObjectAnnotation")
                    && let Some(query) = cx.uri().query()
                {
                    request["annotation_query_sha256"] =
                        format!("{:x}", Sha256::digest(query.as_bytes())).into();
                }
                if let Some(tags) = cx
                    .headers()
                    .get("x-amz-tagging")
                    .or_else(|| fields.as_ref().ok().and_then(Fields::tags))
                {
                    request["tagging_header_sha256"] =
                        format!("{:x}", Sha256::digest(tags.as_bytes())).into();
                }
                if let Some(body) = xml_body {
                    let field = match op {
                        "PutBucketCors" => "cors_body_sha256",
                        "PutObjectTagging" => "tagging_body_sha256",
                        "DeleteObjects" => "delete_body_sha256",
                        _ => "configuration_body_sha256",
                    };
                    request[field] = format!("{:x}", Sha256::digest(&body.0)).into();
                }
                if op == "RenameObject"
                    && let Some(source) = cx.headers().get("x-amz-rename-source")
                {
                    let key = source.as_bytes();
                    let key =
                        percent_encoding::percent_decode(key.strip_prefix(b"/").unwrap_or(key))
                            .collect::<Vec<_>>();
                    request["source_key_sha256"] = format!("{:x}", Sha256::digest(key)).into();
                }
                if matches!(op, "CopyObject" | "UploadPartCopy")
                    && let Some(CopySource::Bucket { bucket, key, .. }) = cx
                        .headers()
                        .get("x-amz-copy-source")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| CopySource::parse(s).ok())
                {
                    request["source_bucket"] = bucket.into_string().into();
                    request["source_key_sha256"] =
                        format!("{:x}", Sha256::digest(key.as_bytes())).into();
                }
                event.authenticated(request)
            })
            .await
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        if let Some(user) = user {
            user.check_deadline()?;
            // A temporary key may expire while waiting for the audit sink.
            if creds.access_key != user.access_key {
                self.resolve(&creds.access_key, cx.headers(), cx.uri())?;
            }
        }
        if self.archive.is_some()
            && !matches!(*cx.method(), hyper::Method::GET | hyper::Method::HEAD)
        {
            return Err(s3_error!(AccessDenied, "Read-only snapshot"));
        }
        check_owner(cx.headers(), self.bucket_owner_id.as_deref())?;
        check_storage_headers(cx.headers(), op)?;
        let fields = fields?;
        if bucket.is_some_and(|b| self.protected.contains(b))
            && matches!(
                op,
                "DeleteObject"
                    | "RenameObject"
                    | "UpdateObjectEncryption"
                    | "DeleteBucket"
                    | "DeleteObjects"
                    | "PutObjectAnnotation"
                    | "DeleteObjectAnnotation"
                    | "PutObjectTagging"
                    | "DeleteObjectTagging"
            )
        {
            return Err(s3_error!(AccessDenied));
        }
        if let Some(scope) = directory {
            if !matches!(op, "GetObject" | "HeadObject")
                || bucket != Some(scope.bucket.as_str())
                || self
                    .directory_session(&creds.access_key, cx.headers(), cx.uri())?
                    .is_none()
            {
                return Err(s3_error!(AccessDenied));
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut().insert(scope);
            cx.extensions_mut()
                .insert(Principal::User("directory-reader".into()));
            return Ok(());
        }
        if admin {
            if op == "CreateSession" {
                if self.archive.is_some() || !cx.headers().contains_key("authorization") {
                    return Err(s3_error!(AccessDenied));
                }
                cx.extensions_mut().insert(self.clone());
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut().insert(Principal::Admin);
            return Ok(());
        }
        let Some(user) = user.filter(|u| bucket.is_some_and(|b| u.buckets.contains(b))) else {
            return Err(s3_error!(AccessDenied));
        };
        // Keep any new operation administrator-only until the file engine
        // implements its corresponding resource checks.
        if self.stripe
            && !matches!(
                op,
                "HeadBucket"
                    | "GetBucketLocation"
                    | "GetBucketVersioning"
                    | "ListObjects"
                    | "ListObjectsV2"
                    | "HeadObject"
                    | "GetObject"
                    | "GetObjectTagging"
                    | "GetObjectAttributes"
                    | "PutObject"
                    | "DeleteObject"
                    | "PutObjectTagging"
                    | "DeleteObjectTagging"
                    | "CreateMultipartUpload"
                    | "UploadPart"
                    | "UploadPartCopy"
                    | "ListParts"
                    | "ListMultipartUploads"
                    | "AbortMultipartUpload"
                    | "CompleteMultipartUpload"
                    | "CopyObject"
            )
        {
            return Err(s3_error!(AccessDenied));
        }
        if matches!(user.role, Role::ReplicaReader | Role::ReplicaWriter) {
            match op {
                "GetBucketReplication" if matches!(user.role, Role::ReplicaReader) => (),
                "GetBucketVersioning"
                | "GetObjectLockConfiguration"
                | "ListObjectVersions"
                | "GetObject"
                | "GetObjectRetention"
                | "GetObjectLegalHold"
                | "GetObjectTagging"
                | "ListObjectAnnotations" => (),
                "PutObject"
                | "DeleteObject"
                | "CreateMultipartUpload"
                | "UploadPart"
                | "ListParts"
                | "ListMultipartUploads"
                | "CompleteMultipartUpload"
                | "AbortMultipartUpload"
                    if matches!(user.role, Role::ReplicaWriter)
                        && (self.replica_multipart
                            || matches!(op, "PutObject" | "DeleteObject")) =>
                {
                    // Replication uses header authentication, not bearer URLs. A
                    // write can only append to a locked, versioned destination.
                    let headers = cx.headers();
                    let signed = headers
                        .get("authorization")
                        .and_then(|h| h.to_str().ok())
                        .and_then(|h| h.strip_prefix("AWS4-HMAC-SHA256 "))
                        .and_then(|h| {
                            h.split(',')
                                .find_map(|p| p.trim().strip_prefix("SignedHeaders="))
                        })
                        .ok_or_else(|| s3_error!(AccessDenied))?;
                    for name in headers.keys().map(|k| k.as_str()).filter(|k| {
                        k.starts_with("x-amz-") || matches!(*k, "if-match" | "if-none-match")
                    }) {
                        if headers.get_all(name).iter().count() != 1
                            || !signed.split(';').any(|h| h == name)
                        {
                            return Err(s3_error!(AccessDenied));
                        }
                    }
                    let conditional = headers.contains_key("if-match")
                        != headers.contains_key("if-none-match")
                        && headers.get("if-none-match").is_none_or(|h| h == "*");
                    let checksum = headers.contains_key("x-amz-checksum-sha256");
                    let encrypted = headers.contains_key("x-amz-server-side-encryption");
                    if !match op {
                        "PutObject" => checksum && encrypted && conditional,
                        "CreateMultipartUpload" => {
                            encrypted
                                && headers
                                    .get("x-amz-checksum-algorithm")
                                    .is_some_and(|v| v == "SHA256")
                        }
                        "UploadPart" => checksum,
                        "CompleteMultipartUpload" => conditional && checksum,
                        _ => true,
                    } {
                        return Err(s3_error!(AccessDenied));
                    }
                }
                _ => return Err(s3_error!(AccessDenied)),
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut().insert(Replica {
                retention_days: self.replica_max_retention_days,
                staging: self.replica_staging_limits,
            });
            cx.extensions_mut()
                .insert(Principal::User(user.name.clone()));
            return Ok(());
        }
        if matches!(user.role, Role::EvidencePublisher) {
            match op {
                "GetObject" | "GetObjectLegalHold" => {
                    cx.extensions_mut().insert(EvidenceReader);
                }
                "GetObjectRetention"
                    if self
                        .evidence_limits
                        .and_then(|l| l.max_retention_days)
                        .is_some() =>
                {
                    cx.extensions_mut().insert(EvidenceReader);
                }
                "ListObjectVersions" | "GetObjectLockConfiguration" => (),
                "PutObject" => {
                    // Never accept a presigned URL with injected hold or conditional headers.
                    let headers = cx.headers();
                    let signed = headers
                        .get("authorization")
                        .and_then(|h| h.to_str().ok())
                        .and_then(|h| h.strip_prefix("AWS4-HMAC-SHA256 "))
                        .and_then(|h| {
                            h.split(',')
                                .find_map(|part| part.trim().strip_prefix("SignedHeaders="))
                        })
                        .ok_or_else(|| s3_error!(AccessDenied))?;
                    if headers.get("if-none-match").is_none_or(|v| v != "*") {
                        return Err(s3_error!(AccessDenied));
                    }
                    let retention = [
                        "x-amz-object-lock-mode",
                        "x-amz-object-lock-retain-until-date",
                    ];
                    let explicit = retention.iter().any(|name| headers.contains_key(*name));
                    for name in [
                        "if-none-match",
                        "x-amz-checksum-sha256",
                        "x-amz-object-lock-legal-hold",
                        "x-amz-server-side-encryption",
                    ]
                    .into_iter()
                    .chain(retention.into_iter().filter(|_| explicit))
                    {
                        if headers.get_all(name).iter().count() != 1
                            || !signed.split(';').any(|v| v == name)
                        {
                            return Err(s3_error!(AccessDenied));
                        }
                    }
                }
                _ => return Err(s3_error!(AccessDenied)),
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut()
                .insert(EvidencePublisher(self.evidence_limits));
            cx.extensions_mut()
                .insert(Principal::User(user.name.clone()));
            return Ok(());
        }
        if fields.has_lock()
            || cx
                .headers()
                .keys()
                .any(|k| k.as_str().starts_with("x-amz-object-lock-"))
        {
            return Err(s3_error!(AccessDenied));
        }
        if matches!(user.role, Role::EvidenceReader) {
            if !matches!(
                op,
                "GetObject" | "GetObjectLegalHold" | "GetObjectRetention"
            ) {
                return Err(s3_error!(AccessDenied));
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut().insert(EvidenceReader);
            cx.extensions_mut()
                .insert(Principal::User(user.name.clone()));
            return Ok(());
        }
        if matches!(user.role, Role::EventConsumer) {
            if !matches!(
                op,
                "GetObject" | "HeadObject" | "ListObjectsV2" | "DeleteObject"
            ) {
                return Err(s3_error!(AccessDenied));
            }
            fields.attach(cx.extensions_mut());
            cx.extensions_mut().insert(EventConsumer);
            cx.extensions_mut()
                .insert(Principal::User(user.name.clone()));
            return Ok(());
        }
        match op {
            "HeadBucket"
            | "GetBucketLocation"
            | "GetBucketVersioning"
            | "ListObjects"
            | "ListObjectsV2"
            | "HeadObject"
            | "GetObject"
            | "GetObjectTagging"
            | "GetObjectAnnotation"
            | "ListObjectAnnotations"
            | "GetObjectAttributes" => Ok(()),
            "DeleteObject" if matches!(user.role, Role::Backup | Role::ObjectManager) => Ok(()),
            "DeleteObjects" if matches!(user.role, Role::ObjectManager) => Ok(()),
            "PutObjectAnnotation"
            | "DeleteObjectAnnotation"
            | "PutObjectTagging"
            | "DeleteObjectTagging"
            | "PutObject"
            | "CopyObject"
            | "CreateMultipartUpload"
            | "UploadPart"
            | "UploadPartCopy"
            | "CompleteMultipartUpload"
            | "ListParts"
            | "ListMultipartUploads"
            | "AbortMultipartUpload"
                if matches!(user.role, Role::Writer | Role::Backup | Role::ObjectManager) =>
            {
                Ok(())
            }
            _ => Err(s3_error!(AccessDenied)),
        }?;
        fields.attach(cx.extensions_mut());
        cx.extensions_mut()
            .insert(Principal::User(user.name.clone()));
        Ok(())
    }

    async fn get_object_attributes(
        &self,
        req: &mut S3Request<s3s::dto::GetObjectAttributesInput>,
    ) -> S3Result<()> {
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn get_object_tagging(
        &self,
        req: &mut S3Request<s3s::dto::GetObjectTaggingInput>,
    ) -> S3Result<()> {
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn put_object_tagging(
        &self,
        req: &mut S3Request<s3s::dto::PutObjectTaggingInput>,
    ) -> S3Result<()> {
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn delete_objects(
        &self,
        req: &mut S3Request<s3s::dto::DeleteObjectsInput>,
    ) -> S3Result<()> {
        if !matches!(req.extensions.get::<Principal>(), Some(Principal::Admin))
            && (req.input.bypass_governance_retention.is_some()
                || req
                    .input
                    .delete
                    .objects
                    .iter()
                    .any(|object| object.version_id.is_some()))
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
    async fn delete_object(
        &self,
        req: &mut S3Request<s3s::dto::DeleteObjectInput>,
    ) -> S3Result<()> {
        if req.extensions.get::<EventConsumer>().is_some()
            && !matches!(
                req.input.if_match,
                Some(ETagCondition::ETag(s3s::dto::ETag::Strong(_)))
            )
        {
            return Err(s3_error!(AccessDenied));
        }
        if !matches!(req.extensions.get::<Principal>(), Some(Principal::Admin))
            && (req.input.version_id.is_some() || req.input.bypass_governance_retention.is_some())
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
    async fn delete_object_tagging(
        &self,
        req: &mut S3Request<s3s::dto::DeleteObjectTaggingInput>,
    ) -> S3Result<()> {
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn list_object_versions(
        &self,
        req: &mut S3Request<s3s::dto::ListObjectVersionsInput>,
    ) -> S3Result<()> {
        let i = &req.input;
        if req.extensions.get::<EvidencePublisher>().is_some()
            && (!i.prefix.as_deref().is_some_and(evidence_key)
                || i.key_marker.is_some()
                || i.version_id_marker.is_some()
                || i.delimiter.is_some())
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
    async fn get_object_retention(
        &self,
        req: &mut S3Request<s3s::dto::GetObjectRetentionInput>,
    ) -> S3Result<()> {
        if req.extensions.get::<EvidenceReader>().is_some() {
            return evidence_version(&req.input.key, req.input.version_id.as_deref());
        }
        Ok(())
    }
    async fn get_object_legal_hold(
        &self,
        req: &mut S3Request<s3s::dto::GetObjectLegalHoldInput>,
    ) -> S3Result<()> {
        if req.extensions.get::<EvidenceReader>().is_some() {
            return evidence_version(&req.input.key, req.input.version_id.as_deref());
        }
        Ok(())
    }
    async fn get_object(&self, req: &mut S3Request<s3s::dto::GetObjectInput>) -> S3Result<()> {
        if req.extensions.get::<EvidenceReader>().is_some() {
            return evidence_version(&req.input.key, req.input.version_id.as_deref());
        }
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn head_object(&self, req: &mut S3Request<s3s::dto::HeadObjectInput>) -> S3Result<()> {
        Self::check_version(req.input.version_id.as_ref(), &req.extensions)
    }
    async fn copy_object(&self, req: &mut S3Request<CopyObjectInput>) -> S3Result<()> {
        let input = &req.input;
        self.require_create(&input.bucket, input.if_none_match.as_ref())?;
        self.check_copy_source(req, &input.copy_source)
    }
    async fn upload_part_copy(&self, req: &mut S3Request<UploadPartCopyInput>) -> S3Result<()> {
        self.check_copy_source(req, &req.input.copy_source)
    }
    async fn put_object(&self, req: &mut S3Request<PutObjectInput>) -> S3Result<()> {
        Self::replica_condition(
            &req.extensions,
            &req.input.if_match,
            &req.input.if_none_match,
        )?;
        if let Some(publisher) = req.extensions.get::<EvidencePublisher>() {
            let i = &req.input;
            let explicit =
                i.object_lock_mode.is_some() || i.object_lock_retain_until_date.is_some();
            if !evidence_key(&i.key)
                || !matches!(i.if_none_match, Some(ETagCondition::Any))
                || i.if_match.is_some()
                || !matches!(i.content_length, Some(1..=8388608))
                || i.tagging.is_some()
                || i.metadata.is_some()
                || (explicit
                    && (publisher.0.and_then(|l| l.max_retention_days).is_none()
                        || i.object_lock_mode.is_none()
                        || i.object_lock_retain_until_date.is_none()))
                || i.object_lock_legal_hold_status.as_ref().map(|v| v.as_str()) != Some("ON")
                || i.server_side_encryption.as_ref().map(|v| v.as_str()) != Some("AES256")
                || i.checksum_sha256.is_none()
            {
                return Err(s3_error!(AccessDenied));
            }
        }
        self.require_create(&req.input.bucket, req.input.if_none_match.as_ref())
    }
    async fn complete_multipart_upload(
        &self,
        req: &mut S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<()> {
        Self::replica_condition(
            &req.extensions,
            &req.input.if_match,
            &req.input.if_none_match,
        )?;
        self.require_create(&req.input.bucket, req.input.if_none_match.as_ref())
    }
}
impl Policy {
    fn replica_condition(
        extensions: &hyper::http::Extensions,
        matched: &Option<ETagCondition>,
        absent: &Option<ETagCondition>,
    ) -> S3Result<()> {
        if extensions.get::<Replica>().is_some()
            && !matches!(
                (matched, absent),
                (Some(ETagCondition::ETag(s3s::dto::ETag::Strong(_))), None)
                    | (None, Some(ETagCondition::Any))
            )
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }

    fn check_copy_source<T>(&self, req: &S3Request<T>, source: &CopySource) -> S3Result<()> {
        let CopySource::Bucket {
            bucket, version_id, ..
        } = source
        else {
            return Err(s3_error!(NotImplemented));
        };
        // The general access check covered the destination. Use the same parsed
        // source as the storage transaction and the exact signing credential.
        match req.extensions.get::<Principal>() {
            Some(Principal::Admin) => Ok(()),
            Some(Principal::User(_))
                if version_id.is_none()
                    && req
                        .credentials
                        .as_ref()
                        .and_then(|c| {
                            self.resolve(&c.access_key, &req.headers, &req.uri)
                                .ok()
                                .flatten()
                        })
                        .is_some_and(|u| u.buckets.contains(bucket.as_ref())) =>
            {
                Ok(())
            }
            _ => Err(s3_error!(AccessDenied)),
        }
    }
    fn check_version(id: Option<&String>, extensions: &hyper::http::Extensions) -> S3Result<()> {
        if id.is_some()
            && extensions.get::<Replica>().is_none()
            && !matches!(extensions.get::<Principal>(), Some(Principal::Admin))
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
    fn require_create(&self, bucket: &str, condition: Option<&ETagCondition>) -> S3Result<()> {
        if self.protected.contains(bucket) && !matches!(condition, Some(ETagCondition::Any)) {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
}

pub(crate) fn sqlcipher_key(bytes: &[u8; 32]) -> Result<DbKey, Error> {
    if bytes.iter().all(|b| *b == 0) {
        return Err("database key must be 32 random binary bytes".into());
    }
    use std::fmt::Write;
    let mut raw = Zeroizing::new(String::with_capacity(67));
    raw.push_str("x'");
    for byte in bytes.iter() {
        write!(raw, "{byte:02x}")?;
    }
    raw.push('\'');
    Ok(Arc::new(raw))
}

pub fn unlock(db: &rusqlite::Connection, key: Option<&DbKey>) -> rusqlite::Result<()> {
    if let Some(key) = key {
        db.pragma_update(None, "key", key.as_str())?;
        let _: String = db.query_row("PRAGMA cipher_version", [], |r| r.get(0))?;
        db.execute_batch("PRAGMA temp_store=MEMORY;")?;
    }
    Ok(())
}

// Keep the staging name until the final link has been synced. A late failure
// is ambiguous to the caller, so never replace or roll back an existing file.
pub(crate) fn publish_copy(
    staging: &std::path::Path,
    dest: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(unix)]
    let directory = fs::File::open(
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new(".")),
    )?;
    fs::OpenOptions::new()
        .write(true)
        .open(staging)?
        .sync_all()?;
    #[cfg(test)]
    crate::recovery::interrupt("file-synced");
    fs::hard_link(staging, dest)?;
    #[cfg(unix)]
    directory.sync_all()?;
    #[cfg(test)]
    crate::recovery::interrupt("link-synced");
    fs::remove_file(staging)?;
    #[cfg(unix)]
    directory.sync_all()?;
    Ok(())
}

pub fn verify_copy(
    source: &std::path::Path,
    source_key: Option<&DbKey>,
    dest: &std::path::Path,
    key: Option<&DbKey>,
) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = source.metadata()?;
        let b = dest.metadata()?;
        if a.dev() == b.dev() && a.ino() == b.ino() {
            return Err("expected independent database files".into());
        }
    }
    if source.canonicalize()? == dest.canonicalize()? {
        return Err("expected two different database paths".into());
    }
    compare::verify(
        source,
        source_key,
        dest,
        key,
        compare::Mode::AllowHistoryRepack,
    )?;
    println!("Logical copy verified");
    Ok(())
}

pub fn encrypt_legacy_copy(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    export(source, source_key.as_ref(), dest, &key, Export::Legacy)?;
    println!("Legacy copy created with unverified multipart bodies");
    Ok(())
}

pub fn encrypt_copy(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    export(source, source_key.as_ref(), dest, &key, Export::Cold)?;
    println!("Encrypted copy verified");
    Ok(())
}

// Rewrapping a provider handle may return exactly the same database key.
// Require distinct key material and verify the exported bodies before linking.
pub fn rotate_key(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    rotate_copy(source, source_key, dest, key, Export::Rotate)
}

fn distinct_source(source_key: Option<DbKey>, key: &DbKey) -> Result<DbKey, Error> {
    use subtle::ConstantTimeEq;
    let old = source_key.ok_or("source security profile required")?;
    if bool::from(old.as_bytes().ct_eq(key.as_bytes())) {
        return Err("key rotation requires a different database key".into());
    }
    Ok(old)
}

pub fn verify_key_rotation(
    bodies: bool,
    source: &std::path::Path,
    old: Option<DbKey>,
    dest: &std::path::Path,
    key: Option<DbKey>,
) -> Result<(), Error> {
    let key = key.ok_or("target security profile required")?;
    let old = distinct_source(old, &key)?;
    compare::verify(
        source,
        Some(&old),
        dest,
        Some(&key),
        if bodies {
            compare::Mode::BodyKeys
        } else {
            compare::Mode::PartKeys
        },
    )?;
    println!(
        "{}",
        serde_json::json!({"verified":true,(if bodies {"body_key_rotation"} else {"part_key_rotation"}):true})
    );
    Ok(())
}

pub fn rotate_body_keys(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    rotate_copy(source, source_key, dest, key, Export::BodyKeys)
}

pub fn rotate_part_keys(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    rotate_copy(source, source_key, dest, key, Export::PartKeys)
}

fn rotate_copy(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
    mode: Export<'_>,
) -> Result<(), Error> {
    let old = distinct_source(source_key, &key)?;
    let path = source.canonicalize()?;
    #[cfg(unix)]
    let _lock = crate::lock_directory(path.parent().ok_or("missing source directory")?)?;
    export(&path, Some(&old), dest, &key, mode)
}

pub fn repack_copy(
    source: &std::path::Path,
    source_key: Option<DbKey>,
    dest: &std::path::Path,
    key: DbKey,
) -> Result<(), Error> {
    let path = source.canonicalize()?;
    #[cfg(unix)]
    let _lock = crate::lock_directory(path.parent().ok_or("missing source directory")?)?;
    export(&path, source_key.as_ref(), dest, &key, Export::Repack)?;
    println!("Repacked encrypted copy verified");
    Ok(())
}

enum Export<'a> {
    PartKeys,
    BodyKeys,
    Rotate,
    Legacy,
    Repack,
    Cold,
    Full,
    Incremental(&'a std::path::Path, &'a str),
}

fn export(
    source: &std::path::Path,
    source_key: Option<&DbKey>,
    dest: &std::path::Path,
    key: &DbKey,
    mode: Export<'_>,
) -> Result<(), Error> {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    use rusqlite::{Connection, OpenFlags, params};
    let path = source.canonicalize()?;
    const PATH_CHARS: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC.remove(b'/');
    let encoded = utf8_percent_encode(path.to_str().ok_or("invalid source path")?, PATH_CHARS);
    let uri = format!("file:{encoded}?mode=ro");
    if dest.try_exists()? {
        return Err("destination already exists".into());
    }
    let staging = dest.with_extension("encrypting");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let online = matches!(mode, Export::Full | Export::Incremental(..));
    let repack = matches!(mode, Export::Repack);
    let incremental = matches!(mode, Export::Incremental(..));
    {
        let mut out = options.open(&staging)?;
        if let Export::Incremental(base, digest) = mode {
            snapshot::seed(base, digest, &mut out, &staging)?;
        }
    }
    {
        let copy = Connection::open_with_flags(
            &staging,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI,
        )?;
        unlock(&copy, Some(key))?;
        copy.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA main.synchronous=FULL")?;
        if incremental {
            incremental::prepare(&copy)?;
        }
        let previous = source_key.as_ref().map(|k| k.as_str()).unwrap_or("");
        copy.execute(
            "ATTACH DATABASE ?1 AS original KEY ?2",
            params![uri, previous],
        )?;
        if online {
            copy.execute_batch("BEGIN DEFERRED")?;
            let mode: String =
                copy.query_row("PRAGMA original.journal_mode", [], |row| row.get(0))?;
            if mode != "wal" {
                return Err("online snapshot requires WAL".into());
            }
            // Keep this read transaction through export and logical comparison.
            copy.query_row("SELECT EXISTS(SELECT 1 FROM original.buckets)", [], |_| {
                Ok(())
            })?;
            snapshot::watch_export(Some(&path), &staging, &copy, || {
                if incremental {
                    incremental::apply(&copy)?;
                } else {
                    copy.query_row("SELECT sqlcipher_export('main','original')", [], |_| Ok(()))?;
                }
                compare::attached(&copy)?;
                Ok(())
            })?;
            copy.execute_batch("COMMIT")?;
        } else {
            snapshot::watch_export(None, &staging, &copy, || {
                copy.query_row("SELECT sqlcipher_export('main','original')", [], |_| Ok(()))?;
                if repack {
                    repack::rebuild(&copy)?;
                }
                Ok(())
            })?;
        }
    }
    if !online {
        compare::verify(
            &path,
            source_key,
            &staging,
            Some(key),
            if repack {
                compare::Mode::AllowHistoryRepack
            } else {
                compare::Mode::Exact
            },
        )?;
    }
    if matches!(mode, Export::PartKeys | Export::BodyKeys) {
        crate::store::bodies::validate_all(&staging, Some(key), false)?;
        let copy = Connection::open_with_flags(&staging, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        unlock(&copy, Some(key))?;
        copy.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL")?;
        snapshot::watch_export(None, &staging, &copy, || {
            crate::store::sealed_parts::rotate(&copy)?;
            if matches!(mode, Export::BodyKeys) {
                crate::store::sealed_parts::bodies::rotate(&copy)?;
            }
            Ok(())
        })?;
        drop(copy);
        compare::verify(
            &path,
            source_key,
            &staging,
            Some(key),
            if matches!(mode, Export::BodyKeys) {
                compare::Mode::BodyKeys
            } else {
                compare::Mode::PartKeys
            },
        )?;
    }
    if online || matches!(mode, Export::Rotate | Export::PartKeys | Export::BodyKeys) {
        snapshot::finish(&staging, dest, key, None)
    } else {
        crate::store::bodies::validate_copy(
            &staging,
            Some(key),
            false,
            matches!(mode, Export::Legacy),
        )?;
        recovery_space::remaining(&staging)?;
        publish_copy(&staging, dest)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::check_owner;
    use hyper::HeaderMap;

    #[test]
    fn reject_ambiguous_or_unverifiable_owner() {
        let mut headers = HeaderMap::new();
        let name = "x-amz-expected-bucket-owner";
        let id = "012345678901";
        assert!(check_owner(&headers, None).is_ok());
        headers.append(name, id.parse().unwrap());
        assert!(check_owner(&headers, None).is_err());
        assert!(check_owner(&headers, Some(id)).is_ok());
        headers.append(name, id.parse().unwrap());
        assert!(check_owner(&headers, Some(id)).is_err());
        headers.insert(name, "".parse().unwrap());
        assert!(check_owner(&headers, Some(id)).is_err());
    }
}

// GetPart is a signed custom route until the service library models it.
// Signature verification precedes this check, but S3Access is not invoked.
#[derive(Clone)]
pub(crate) enum PartAccess {
    Admin,
    Reader,
    Writer(String),
}

pub(crate) enum RouteTarget<'a> {
    Part(&'a str, &'a str),
    StorageClass,
    Directories,
    Response,
    Tags(&'static str, &'a str),
}

pub(crate) async fn authorize_route(
    policy: Option<&Policy>,
    request: &S3Request<s3s::Body>,
    bucket: &str,
    target: RouteTarget<'_>,
) -> S3Result<PartAccess> {
    use crate::store::access_log;
    use sha2::{Digest, Sha256};
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3_error!(AccessDenied))?;
    let access = &credentials.access_key;
    let (operation, part, account) = match target {
        RouteTarget::Part(key, id) => ("GetPart", Some((key, id)), None),
        RouteTarget::Response => ("WriteGetObjectResponse", None, None),
        RouteTarget::Directories => ("ListDirectoryBuckets", None, None),
        RouteTarget::StorageClass if request.method == hyper::Method::PUT => {
            ("PutBucketDefaultStorageClass", None, None)
        }
        RouteTarget::StorageClass => ("GetBucketDefaultStorageClass", None, None),
        RouteTarget::Tags(name, account) => (name, None, Some(account)),
    };
    if let Some(probe) = request.extensions.get::<access_log::Probe>() {
        access_log::capture_operation(probe, bucket, part.map(|p| p.0), operation, access);
    }
    let Some(policy) = policy else {
        if account.is_some() {
            return Err(s3_error!(AccessDenied));
        }
        sts::permanent_only(&request.headers, &request.uri)?;
        check_storage_headers(&request.headers, operation)?;
        Fields::parse(&request.uri, &request.headers, operation, None)?;
        check_owner(&request.headers, None)?;
        return Ok(PartAccess::Admin);
    };
    let admin = *access == policy.admin;
    let user = policy.resolve(access, &request.headers, &request.uri)?;
    let actor = if admin {
        Some("admin")
    } else {
        user.map(|u| u.name.as_str())
    };
    let hash = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
    let mut event = serde_json::json!({"actor":actor,"operation":operation,"bucket":bucket,
        "key_sha256":part.map(|p|hash(p.0)),"access_key_sha256":hash(access)});
    if let Some((_, upload)) = part {
        event["upload_sha256"] = hash(upload).into();
    }
    if account.is_some() {
        if let Some(body) = request.extensions.get::<crate::store::XmlBody>() {
            event["configuration_body_sha256"] = format!("{:x}", Sha256::digest(&body.0)).into();
        }
        if let Some(query) = request.uri.query() {
            event["tag_keys_sha256"] = hash(query).into();
        }
    }
    if let Some(digest) = &policy.archive {
        event["snapshot_sha256"] = digest.clone().into();
    }
    crate::audit::CURRENT
        .with(|ctx| ctx.authenticated(event))
        .await
        .map_err(|_| s3_error!(ServiceUnavailable))?;
    if let Some(user) = user {
        user.check_deadline()?;
        if access != &user.access_key {
            policy.resolve(access, &request.headers, &request.uri)?;
        }
    }
    check_owner(&request.headers, policy.bucket_owner_id.as_deref())?;
    check_storage_headers(&request.headers, operation)?;
    Fields::parse(
        &request.uri,
        &request.headers,
        operation,
        policy.bucket_owner_id.as_deref(),
    )?;
    if operation == "WriteGetObjectResponse" && policy.archive.is_some() {
        return Err(s3_error!(AccessDenied));
    }
    if account.is_some()
        && (policy.bucket_owner_id.as_deref() != account
            || (policy.archive.is_some() && request.method != hyper::Method::GET))
    {
        return Err(s3_error!(AccessDenied));
    }
    if admin {
        return Ok(PartAccess::Admin);
    }
    // Bucket configuration is restricted to administrators.
    if part.is_none() {
        return Err(s3_error!(AccessDenied));
    }
    let user = user
        .filter(|u| u.buckets.contains(bucket))
        .ok_or_else(|| s3_error!(AccessDenied))?;
    match user.role {
        Role::Reader => Ok(PartAccess::Reader),
        Role::Writer | Role::Backup | Role::ObjectManager => {
            Ok(PartAccess::Writer(user.name.clone()))
        }
        Role::ReplicaReader
        | Role::ReplicaWriter
        | Role::EvidencePublisher
        | Role::EvidenceReader
        | Role::EventConsumer
        | Role::Issuer => Err(s3_error!(AccessDenied)),
    }
}
