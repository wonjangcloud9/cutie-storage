//! SSE-C and SSE-KMS. Every such part has its own random body key. The part keeps that key only
//! in an envelope. For SSE-C only the client's key opens it, so the gateway can neither
//! read the part nor tell the client's key without the client.
//!
//! The periodic scan compares the shards of such a part with the hashes in its
//! record. The record is authenticated, so damage is found and repaired
//! without the client's key.
use super::*;
use sealed_parts::customer;
use std::collections::VecDeque;
use zeroize::Zeroizing;

pub(super) use customer::Key;

/// What protects the body key of a new part.
#[derive(Clone)]
pub(super) enum Wrap {
    Customer(Key),
    Kms(String),
}
pub(super) struct BodyKey {
    raw: Zeroizing<[u8; 32]>,
    wrap: Wrap,
    pub(super) cipher: Arc<LessSafeKey>,
}
impl BodyKey {
    pub(super) fn new(wrap: Wrap) -> io::Result<Self> {
        let raw = Zeroizing::new(random::<32>()?);
        let key = UnboundKey::new(&aead::AES_256_GCM, raw.as_ref()).map_err(|_| invalid())?;
        Ok(Self {
            raw,
            wrap,
            cipher: Arc::new(LessSafeKey::new(key)),
        })
    }
    pub(super) fn material(&self, binding: &[u8]) -> io::Result<String> {
        let mut raw = self.raw.clone();
        match &self.wrap {
            Wrap::Customer(key) => customer::wrap(key, binding, raw.as_mut()),
            Wrap::Kms(arn) => sealed_parts::kms::wrap(arn, binding, raw.as_mut()),
        }
        .map_err(|_| invalid())
    }
}

/// The encryption that a request asks for, completed by the bucket's default.
#[derive(Clone, Default)]
pub(super) struct Protection {
    pub(super) customer: Option<(Key, String)>,
    pub(super) kms: Option<String>,
    // The client named AES256 itself.
    pub(super) aes: bool,
}
impl Protection {
    pub(super) fn parse<T>(r: &S3Request<T>, customer: Option<(Key, String)>) -> S3Result<Self> {
        let field = |name: &str| {
            let value = r.headers.get(name).map(|v| v.to_str());
            value.transpose().map_err(|_| s3_error!(InvalidArgument))
        };
        let algorithm = field("x-amz-server-side-encryption")?;
        let id = field("x-amz-server-side-encryption-aws-kms-key-id")?;
        let kms = match (algorithm, id) {
            (Some("aws:kms"), Some(id)) => Some(id.to_owned()),
            (Some("aws:kms"), None) | (_, Some(_)) => return Err(s3_error!(InvalidArgument)),
            _ => None,
        };
        if customer.is_some() && algorithm.is_some() {
            return Err(s3_error!(
                InvalidArgument,
                "SSE-C allows no other encryption"
            ));
        }
        if let Some(arn) = &kms {
            // Presigned URLs and scoped users cannot choose a key.
            if !r.headers.contains_key("authorization")
                || !matches!(
                    r.extensions.get::<crate::security::Principal>(),
                    Some(crate::security::Principal::Admin)
                )
            {
                return Err(s3_error!(AccessDenied));
            }
            sealed_parts::kms::kek(arn).map_err(|_| s3_error!(AccessDenied))?;
        }
        Ok(Self {
            customer,
            kms,
            aes: algorithm == Some("AES256"),
        })
    }
    pub(super) fn key(&self) -> Option<&Key> {
        self.customer.as_ref().map(|(key, _)| key)
    }
    pub(super) fn is_default(&self) -> bool {
        self.customer.is_none() && self.kms.is_none()
    }
    /// Every object of a bucket with a default KMS key uses that key.
    pub(super) fn complete(&mut self, default: Option<String>) -> S3Result<()> {
        let Some(default) = default else {
            return Ok(());
        };
        if self.aes || self.customer.is_some() || self.kms.as_ref().is_some_and(|k| *k != default) {
            return Err(s3_error!(AccessDenied, "the bucket uses another KMS key"));
        }
        self.kms = Some(default);
        Ok(())
    }
    /// A part uses the key of its upload and may only repeat it.
    pub(super) fn follow(&mut self, upload: Option<String>) -> S3Result<()> {
        if self.kms.is_some() && self.kms != upload {
            return Err(s3_error!(
                InvalidArgument,
                "the upload uses another KMS key"
            ));
        }
        self.kms = upload;
        Ok(())
    }
    pub(super) fn wrap(&self) -> Option<Wrap> {
        match (&self.customer, &self.kms) {
            (Some((key, _)), _) => Some(Wrap::Customer(key.clone())),
            (None, Some(arn)) => Some(Wrap::Kms(arn.clone())),
            (None, None) => None,
        }
    }
    // The fields of a response.
    pub(super) fn sse(&self) -> Option<ServerSideEncryption> {
        if self.customer.is_some() {
            return None;
        }
        let name = if self.kms.is_some() {
            "aws:kms"
        } else {
            "AES256"
        };
        Some(ServerSideEncryption::from_static(name))
    }
    pub(super) fn algorithm(&self) -> Option<String> {
        self.customer.as_ref().map(|_| "AES256".into())
    }
    pub(super) fn digest(&self) -> Option<String> {
        self.customer.as_ref().map(|(_, md5)| md5.clone())
    }
}

/// Receives a body under its own key, or a normal one without a key.
pub(super) struct Sealed<'a> {
    pub(super) engine: &'a Engine,
    pub(super) key: Option<&'a BodyKey>,
}
impl IngestTarget for Sealed<'_> {
    fn scratch_dir(&self) -> S3Result<&Path> {
        self.engine.scratch_dir()
    }
    fn encrypted(&self) -> bool {
        self.engine.encrypted()
    }
    async fn intake(&self, size: usize) -> S3Result<Option<Intake>> {
        let cipher = self.key.map(|k| k.cipher.clone());
        Intake::open(&self.engine.layout, size, cipher).await
    }
}

pub(super) fn body_key(wrap: Option<Wrap>) -> S3Result<Option<BodyKey>> {
    wrap.map(BodyKey::new).transpose().map_err(internal)
}
fn required() -> S3Error {
    s3_error!(
        InvalidRequest,
        "the object uses a customer-provided key; send the same key"
    )
}
fn unexpected() -> S3Error {
    s3_error!(
        InvalidRequest,
        "the object does not use a customer-provided key"
    )
}
fn wrong() -> S3Error {
    if minio_compat() {
        s3_error!(InvalidArgument)
    } else {
        s3_error!(AccessDenied)
    }
}

impl PartRef {
    fn envelope(&self) -> Option<&str> {
        self.material.as_deref().filter(|m| customer::is(m))
    }
    pub(super) fn needs_customer(&self) -> bool {
        self.envelope().is_some()
    }
}
impl Entry {
    pub(super) fn needs_customer(&self) -> bool {
        self.parts.iter().any(PartRef::needs_customer)
    }
}
impl Catalog {
    /// Whether a new object may use a customer key here.
    pub(super) fn admits_customer(&self) -> S3Result<()> {
        if !self.features.customer_keys() {
            return Err(s3_error!(
                AccessDenied,
                "the bucket blocks SSE-C; set BlockedEncryptionTypes to NONE to allow it"
            ));
        }
        if self.features.needs_readable_bodies() {
            return Err(s3_error!(
                InvalidBucketState,
                "SSE-C is not supported with directory mode or replication"
            ));
        }
        Ok(())
    }
}
impl Layout {
    /// The protection of an object that the server itself writes to a bucket.
    pub(super) fn default_wrap(&self, bucket: &str) -> S3Result<Option<Wrap>> {
        self.bucket(bucket, false, |c| {
            Ok(c.features.default_kms().map(Wrap::Kms))
        })
    }
    /// The body key of a part, or None for the key of the installation.
    pub(super) fn unlock(
        &self,
        part: &PartRef,
        supplied: Option<&Key>,
    ) -> io::Result<Option<LessSafeKey>> {
        let Some(envelope) = part.envelope() else {
            return self.part_cipher(part);
        };
        let supplied = supplied.ok_or_else(invalid)?;
        let raw = customer::open_with(supplied, envelope, &self.binding(&part.id))
            .map_err(|_| invalid())?;
        let key = UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| invalid())?;
        Ok(Some(LessSafeKey::new(key)))
    }
    pub(super) fn check_customer(&self, entry: &Entry, supplied: Option<&Key>) -> S3Result<()> {
        match (entry.needs_customer(), supplied) {
            (false, None) => Ok(()),
            (false, Some(_)) => Err(unexpected()),
            (true, None) => Err(required()),
            (true, Some(_)) => {
                for part in &entry.parts {
                    self.unlock(part, supplied).map_err(|_| wrong())?;
                }
                Ok(())
            }
        }
    }
    fn upload_binding(&self, id: &str) -> Vec<u8> {
        format!("cutie/stripe-v1/{}/upload/{id}", self.id).into_bytes()
    }
    /// Opens only with the key that the upload was started with.
    pub(super) fn upload_lock(&self, id: &str, key: &Key) -> io::Result<String> {
        BodyKey::new(Wrap::Customer(key.clone()))?.material(&self.upload_binding(id))
    }
    pub(super) fn check_upload(
        &self,
        id: &str,
        upload: &Upload,
        supplied: Option<&Key>,
    ) -> S3Result<()> {
        match (&upload.customer, supplied) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(unexpected()),
            (Some(_), None) => Err(required()),
            (Some(lock), Some(key)) => customer::open_with(key, lock, &self.upload_binding(id))
                .map(drop)
                .map_err(|_| wrong()),
        }
    }
    /// Copy a part to new pages under another key. The flag tells whether one of
    /// them has only two shards.
    pub(super) fn rekey(
        &self,
        part: &PartRef,
        source: Option<&Key>,
        target: Option<&Wrap>,
    ) -> io::Result<(PartRef, bool)> {
        let from = self.unlock(part, source)?;
        let from = from.as_ref().unwrap_or(&self.key);
        let sealed = target.cloned().map(BodyKey::new).transpose()?;
        let to = sealed.as_ref().map_or(&*self.key, |k| &*k.cipher);
        let old = self.pages(part)?;
        let window = disk::window().map_err(io::Error::other)?;
        let mut pages = Vec::with_capacity(old.len());
        let (names, run) = self.reserve(old.len(), None)?;
        std::thread::scope(|scope| -> io::Result<()> {
            let mut tasks = VecDeque::with_capacity(window);
            for (page, name) in old.iter().zip(names) {
                let extra = pace::admit(
                    &mut tasks,
                    || window,
                    |task| disk::joined(task).map(|page| pages.push(page)),
                )?;
                tasks.push_back(scope.spawn(move || {
                    let _extra = extra;
                    let (plain, _) = self.read_page(page, false, Some(from))?;
                    self.write_with(name, plain, to, &disk::Patience::long())
                }));
            }
            for task in tasks {
                pages.push(disk::joined(task)?);
            }
            Ok(())
        })?;
        let id = id()?;
        let binding = self.binding(&id);
        let material = sealed.map(|k| k.material(&binding)).transpose()?;
        self.save_pages(&id, &pages)?;
        run.settle();
        let part = PartRef {
            id,
            material,
            ..part.clone()
        };
        Ok((part, pages.iter().any(|page| page.thin)))
    }
}
