//! Bucket preferences are subordinate to the installation's private-only policy.
use super::*;
use serde::{Serialize, de::DeserializeOwned};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS owner_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),id TEXT NOT NULL);
INSERT OR IGNORE INTO owner_identity VALUES(1,lower(hex(randomblob(32))));
CREATE TABLE IF NOT EXISTS bucket_settings(
 bucket TEXT NOT NULL REFERENCES buckets(name) ON DELETE CASCADE,
 kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(bucket,kind));";

pub(super) fn save<T: Serialize>(db: &Connection, b: &str, kind: &str, value: &T) -> S3Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO bucket_settings VALUES(?,?,?)",
        params![b, kind, serde_json::to_string(value).map_err(internal)?],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn get<T: DeserializeOwned>(
    db: &Connection,
    b: &str,
    kind: &str,
) -> S3Result<Option<T>> {
    db.query_row(
        "SELECT value FROM bucket_settings WHERE bucket=? AND kind=?",
        [b, kind],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(internal)?
    .map(|v| serde_json::from_str(&v).map_err(internal))
    .transpose()
}

// DELETE resets the bucket to the server-wide AES256 floor. An explicit
// rule additionally requires authenticated readback before publishing writes.
/// SSE-C writes are blocked unless PutBucketEncryption set BlockedEncryptionTypes to NONE.
pub(super) fn customer_keys(db: &Connection, b: &str) -> S3Result<bool> {
    Ok(get::<String>(db, b, "customer_keys")?.as_deref() == Some("allowed"))
}

// Persist the ARN in the existing encryption slot. Older writers fail
// closed on a rule they do not understand instead of silently using AES256.
pub(super) fn default_kms(db: &Connection, b: &str) -> S3Result<Option<String>> {
    match get::<String>(db, b, "encryption")? {
        None => Ok(None),
        Some(rule) if rule == "AES256" => Ok(None),
        Some(rule)
            if rule.starts_with("arn:aws:kms:")
                && sealed_parts::bodies::enabled(db).map_err(internal)? =>
        {
            sealed_parts::kms::kek(&rule).map_err(|_| s3_error!(AccessDenied))?;
            Ok(Some(rule))
        }
        _ => Err(s3_error!(InternalError)),
    }
}
pub(super) fn explicit_aes(db: &Connection, b: &str) -> S3Result<bool> {
    match get::<String>(db, b, "encryption")?.as_deref() {
        None => Ok(false),
        Some(_) if sealed_parts::bodies::enabled(db).map_err(internal)? => {
            Ok(default_kms(db, b)?.is_none())
        }
        _ => Err(s3_error!(InternalError)),
    }
}

// Pin the tag set when ABAC is enabled. An older writer can change the
// legacy tag row, but a stale binding must never silently change a decision.
fn tag_state(db: &Connection, b: &str) -> S3Result<(TagSet, String)> {
    use sha2::{Digest, Sha256};
    let tags = get::<TagSet>(db, b, "tags")?.unwrap_or_default();
    tags::validate(&tags, 50)?;
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&tags).map_err(internal)?)
    );
    Ok((tags, fingerprint))
}

pub(super) fn abac_tags(db: &Connection, b: &str) -> S3Result<Option<TagSet>> {
    let Some(pin) = get::<String>(db, b, "abac")? else {
        return Ok(None);
    };
    let (tags, current) = tag_state(db, b)?;
    if pin != current {
        return Err(s3_error!(AccessDenied));
    }
    unique_keys(&tags)?;
    Ok(Some(tags))
}

pub(super) fn unique_keys(tags: &[Tag]) -> S3Result<()> {
    let mut seen = std::collections::HashSet::new();
    if tags
        .iter()
        .filter_map(|tag| tag.key.as_ref())
        .any(|k| !seen.insert(k.to_ascii_lowercase()))
    {
        return Err(s3_error!(InvalidTag));
    }
    Ok(())
}

pub(super) fn bind_tags(db: &Connection, b: &str) -> S3Result<()> {
    let (tags, pin) = tag_state(db, b)?;
    unique_keys(&tags)?;
    save(db, b, "abac", &pin)
}

pub(super) fn set_abac(db: &mut Connection, b: &str, enabled: bool) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, b)?;
    if enabled {
        if abac_tags(&tx, b)?.is_none() {
            bind_tags(&tx, b)?;
        }
    } else {
        // Removing an active condition must not widen an existing grant.
        if let Some(document) = get::<String>(&tx, b, "policy")?
            && policy::uses_bucket_tags(b, &document)?
        {
            return Err(s3_error!(InvalidRequest));
        }
        tx.execute(
            "DELETE FROM bucket_settings WHERE bucket=? AND kind='abac'",
            [b],
        )
        .map_err(write_error)?;
    }
    tx.commit().map_err(write_error)
}

fn allow_legacy_tagging(db: &Connection, b: &str, kind: &str) -> S3Result<()> {
    if kind == "tags" && get::<String>(db, b, "abac")?.is_some() {
        return Err(s3_error!(InvalidRequest));
    }
    Ok(())
}

impl Store {
    pub(super) async fn setting<T: DeserializeOwned + Send + 'static>(
        &self,
        b: String,
        kind: &'static str,
    ) -> S3Result<T> {
        self.snapshot(move |db| {
            bucket(&db, &b)?;
            if kind == "policy" {
                policy::management(&db, &b)?;
            }
            get(&db, &b, kind)?.ok_or_else(|| match kind {
                "tags" => s3_error!(NoSuchTagSet),
                "website" => s3_error!(NoSuchWebsiteConfiguration),
                "ownership" => s3_error!(OwnershipControlsNotFoundError),
                "policy" => s3_error!(NoSuchBucketPolicy),
                "lifecycle" => s3_error!(NoSuchLifecycleConfiguration),
                "public" => {
                    let mut e = S3Error::new(s3s::S3ErrorCode::Custom(
                        "NoSuchPublicAccessBlockConfiguration".into(),
                    ));
                    e.set_status_code(hyper::StatusCode::NOT_FOUND);
                    e
                }
                _ => s3_error!(InternalError),
            })
        })
        .await
    }

    pub(super) async fn set_setting<T: Serialize + Send + 'static>(
        &self,
        b: String,
        kind: &'static str,
        value: T,
    ) -> S3Result<()> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &b)?;
            if kind == "policy" {
                policy::management(&tx, &b)?;
            }
            allow_legacy_tagging(&tx, &b, kind)?;
            save(&tx, &b, kind, &value)?;
            tx.commit().map_err(write_error)
        })
        .await
    }

    /// Update the default and the customer key policy atomically.
    pub(super) async fn set_encryption(
        &self,
        b: String,
        customer_keys: bool,
        rule: Option<String>,
    ) -> S3Result<()> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &b)?;
            if let Some(rule) = rule {
                if rule != "AES256"
                    && (versions::enabled(&tx, &b)?
                        || get::<bool>(&tx, &b, "directory")?.is_some()
                        || tiering::lookup(&tx, &b, None)?.is_some()
                        || tx
                            .prepare("SELECT 1 FROM uploads WHERE bucket=?")
                            .map_err(internal)?
                            .exists([&b])
                            .map_err(internal)?)
                {
                    return Err(s3_error!(InvalidBucketState));
                }
                save(&tx, &b, "encryption", &rule)?;
            } else {
                tx.execute(
                    "DELETE FROM bucket_settings WHERE bucket=? AND kind='encryption'",
                    [&b],
                )
                .map_err(write_error)?;
            }
            if customer_keys {
                save(&tx, &b, "customer_keys", &"allowed")?;
            } else {
                tx.execute(
                    "DELETE FROM bucket_settings WHERE bucket=? AND kind='customer_keys'",
                    [b.as_str()],
                )
                .map_err(write_error)?;
            }
            tx.commit().map_err(write_error)
        })
        .await
    }

    pub(super) async fn clear_setting(&self, b: String, kind: &'static str) -> S3Result<()> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &b)?;
            if kind == "policy" {
                policy::management(&tx, &b)?;
            }
            allow_legacy_tagging(&tx, &b, kind)?;
            tx.execute(
                "DELETE FROM bucket_settings WHERE bucket=? AND kind=?",
                [b.as_str(), kind],
            )
            .map_err(write_error)?;
            tx.commit().map_err(write_error)
        })
        .await
    }

    pub(super) async fn existing(&self, b: String) -> S3Result<()> {
        self.snapshot(move |db| bucket(&db, &b)).await
    }
}

pub(super) fn ownership(mode: ObjectOwnership) -> S3Result<String> {
    if mode.as_str() != "BucketOwnerEnforced"
        && !(mode.as_str() == "BucketOwnerPreferred" && private_acl::enabled())
    {
        return Err(s3_error!(NotImplemented));
    }
    Ok(mode.as_str().to_owned())
}

pub(super) fn private_acl(db: &Connection) -> S3Result<(Owner, Grants)> {
    // One canonical owner for this installation. Never disclose a signing key.
    let id: String = db
        .query_row(
            "SELECT id FROM owner_identity WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(internal)?;
    Ok(owner_acl(id))
}

pub(super) fn owner_acl(id: String) -> (Owner, Grants) {
    let owner = Owner {
        id: Some(id.clone()),
        display_name: None,
    };
    let grant = Grant {
        grantee: Some(Grantee {
            id: Some(id),
            type_: Type::from_static("CanonicalUser"),
            display_name: None,
            email_address: None,
            uri: None,
        }),
        permission: Some(Permission::from_static("FULL_CONTROL")),
    };
    (owner, vec![grant])
}

pub(super) fn valid_config_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        && !matches!(id, "." | "..")
}
pub(super) fn config_error(name: &'static str, status: hyper::StatusCode) -> S3Error {
    let mut err = S3Error::new(s3s::S3ErrorCode::Custom(name.into()));
    err.set_status_code(status);
    err
}
pub(super) fn missing_config() -> S3Error {
    config_error("NoSuchConfiguration", hyper::StatusCode::NOT_FOUND)
}

pub(super) fn too_many_configs() -> S3Error {
    config_error("TooManyConfigurations", hyper::StatusCode::BAD_REQUEST)
}
