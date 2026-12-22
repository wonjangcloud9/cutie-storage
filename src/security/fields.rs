//! Interpret hoisted fields only after SigV4 validation. Never re-route a
//! request or add credentials, copy sources or bypass headers from its URI.
use hyper::{
    HeaderMap, Uri,
    header::{HeaderName, HeaderValue},
};
use s3s::{S3Request, S3Result, dto::*, s3_error};

#[derive(Clone, Default)]
pub(crate) struct Fields(HeaderMap);

impl Fields {
    pub(super) fn parse(
        uri: &Uri,
        headers: &HeaderMap,
        op: &str,
        owner: Option<&str>,
    ) -> S3Result<Self> {
        let Some(query) = uri.query() else {
            return Ok(Self::default());
        };
        let mut fields = HeaderMap::new();
        let mut signed = false;
        let object = matches!(op, "PutObject" | "CreateMultipartUpload");
        let body = matches!(op, "PutObject" | "UploadPart");
        for pair in query.split('&') {
            let (raw, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = percent_encoding::percent_decode_str(raw)
                .decode_utf8()
                .map_err(|_| s3_error!(InvalidRequest))?
                .to_ascii_lowercase();
            match name.as_str() {
                // An SSE-C key must never travel in a URL, where proxies and logs keep it.
                k if k.starts_with("x-amz-server-side-encryption-customer-")
                    || k.starts_with("x-amz-copy-source-server-side-encryption-customer-")
                    || super::blocked_customer_key(op, k) =>
                {
                    return Err(s3_error!(AccessDenied));
                }
                "x-amz-signature" => {
                    signed = true;
                    continue;
                }
                "x-amz-algorithm"
                | "x-amz-credential"
                | "x-amz-date"
                | "x-amz-expires"
                | "x-amz-signedheaders"
                | "x-amz-security-token" => continue,
                "x-amz-content-sha256" if value == "UNSIGNED-PAYLOAD" => continue,
                "x-amz-expected-bucket-owner" => (),
                "x-amz-acl" | "x-amz-storage-class" | "x-amz-server-side-encryption" if object => {}
                "x-amz-checksum-mode" if matches!(op, "GetObject" | "HeadObject") => (),
                "x-amz-sdk-checksum-algorithm"
                | "x-amz-checksum-crc32"
                | "x-amz-checksum-crc32c"
                | "x-amz-checksum-crc64nvme"
                | "x-amz-checksum-sha256"
                    if body => {}
                "x-amz-checksum-algorithm" | "x-amz-checksum-type"
                    if op == "CreateMultipartUpload" => {}
                "x-amz-tagging"
                | "x-amz-object-lock-mode"
                | "x-amz-object-lock-retain-until-date"
                | "x-amz-object-lock-legal-hold"
                    if object => {}
                k if object && k.starts_with("x-amz-meta-") && k.len() > 11 => (),
                k if k.starts_with("x-amz-") => return Err(s3_error!(NotImplemented)),
                _ => continue,
            }
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| s3_error!(InvalidRequest))?;
            // Match the form decoding used by the signature verifier.
            // A literal plus must be encoded as %2B.
            let value = value.replace('+', " ");
            let value = percent_encoding::percent_decode_str(&value)
                .decode_utf8()
                .map_err(|_| s3_error!(InvalidRequest))?;
            let value =
                HeaderValue::from_bytes(value.as_bytes()).map_err(|_| s3_error!(InvalidRequest))?;
            if headers.contains_key(&name)
                || fields
                    .try_insert(name, value)
                    .map_err(|_| s3_error!(InvalidRequest))?
                    .is_some()
            {
                return Err(s3_error!(InvalidRequest));
            }
        }
        if !fields.is_empty() && (!signed || headers.contains_key("authorization")) {
            return Err(s3_error!(InvalidRequest));
        }
        if fields
            .get("x-amz-checksum-mode")
            .is_some_and(|v| v != "ENABLED")
        {
            return Err(s3_error!(InvalidRequest));
        }
        super::check_owner(&fields, owner)?;
        super::check_storage_headers(&fields, op)?;
        Ok(Self(fields))
    }

    pub(super) fn tags(&self) -> Option<&HeaderValue> {
        self.0.get("x-amz-tagging")
    }
    pub(super) fn has_lock(&self) -> bool {
        self.0
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-object-lock-"))
    }
    pub(super) fn attach(self, extensions: &mut hyper::http::Extensions) {
        if !self.0.is_empty() {
            extensions.insert(self);
        }
    }
    pub(crate) fn checksums<T>(r: &S3Request<T>) -> bool {
        r.extensions
            .get::<Self>()
            .is_some_and(|f| f.0.contains_key("x-amz-checksum-mode"))
    }

    fn object(
        &self,
        metadata: &mut Option<Metadata>,
        tags: &mut Option<String>,
        mode: &mut Option<ObjectLockMode>,
        until: &mut Option<Timestamp>,
        hold: &mut Option<ObjectLockLegalHoldStatus>,
    ) -> S3Result<()> {
        for (name, value) in &self.0 {
            let value =
                std::str::from_utf8(value.as_bytes()).map_err(|_| s3_error!(InvalidRequest))?;
            match name.as_str() {
                "x-amz-tagging" => *tags = Some(value.into()),
                "x-amz-object-lock-mode" => *mode = Some(value.to_owned().into()),
                "x-amz-object-lock-retain-until-date" => {
                    *until = Some(
                        Timestamp::parse(TimestampFormat::DateTime, value)
                            .map_err(|_| s3_error!(InvalidArgument))?,
                    )
                }
                "x-amz-object-lock-legal-hold" => *hold = Some(value.to_owned().into()),
                k if k.starts_with("x-amz-meta-") => {
                    metadata
                        .get_or_insert_default()
                        .insert(k[11..].into(), value.into());
                }
                _ => (),
            }
        }
        Ok(())
    }
    pub(crate) fn initiate(r: &mut S3Request<CreateMultipartUploadInput>) -> S3Result<()> {
        let Some(fields) = r.extensions.remove::<Self>() else {
            return Ok(());
        };
        let i = &mut r.input;
        if fields.0.contains_key("x-amz-server-side-encryption") {
            i.server_side_encryption = Some(ServerSideEncryption::from_static("AES256"));
        }
        fields.object(
            &mut i.metadata,
            &mut i.tagging,
            &mut i.object_lock_mode,
            &mut i.object_lock_retain_until_date,
            &mut i.object_lock_legal_hold_status,
        )?;
        if let Some(v) = fields.0.get("x-amz-checksum-algorithm") {
            i.checksum_algorithm = Some(
                v.to_str()
                    .map_err(|_| s3_error!(InvalidRequest))?
                    .to_owned()
                    .into(),
            );
        }
        if let Some(v) = fields.0.get("x-amz-checksum-type") {
            i.checksum_type = Some(
                v.to_str()
                    .map_err(|_| s3_error!(InvalidRequest))?
                    .to_owned()
                    .into(),
            );
        }
        Ok(())
    }
    pub(crate) fn put(r: &mut S3Request<PutObjectInput>) -> S3Result<()> {
        let Some(fields) = r.extensions.remove::<Self>() else {
            return Ok(());
        };
        let i = &mut r.input;
        if let Some(class) = fields.0.get("x-amz-storage-class") {
            i.storage_class = Some(
                class
                    .to_str()
                    .map_err(|_| s3_error!(InvalidRequest))?
                    .to_owned()
                    .into(),
            );
        }
        if fields.0.contains_key("x-amz-server-side-encryption") {
            i.server_side_encryption = Some(ServerSideEncryption::from_static("AES256"));
        }
        fields.object(
            &mut i.metadata,
            &mut i.tagging,
            &mut i.object_lock_mode,
            &mut i.object_lock_retain_until_date,
            &mut i.object_lock_legal_hold_status,
        )?;
        for (k, v) in &fields.0 {
            let slot = match k.as_str() {
                "x-amz-sdk-checksum-algorithm" => {
                    r.headers.insert(k, v.clone());
                    continue;
                }
                "x-amz-checksum-crc32" => &mut i.checksum_crc32,
                "x-amz-checksum-crc32c" => &mut i.checksum_crc32c,
                "x-amz-checksum-crc64nvme" => &mut i.checksum_crc64nvme,
                "x-amz-checksum-sha256" => &mut i.checksum_sha256,
                _ => continue,
            };
            *slot = Some(v.to_str().map_err(|_| s3_error!(InvalidRequest))?.into());
        }
        Ok(())
    }
}
