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

impl Store {
    pub(super) async fn setting<T: DeserializeOwned + Send + 'static>(
        &self,
        b: String,
        kind: &'static str,
    ) -> S3Result<T> {
        self.snapshot(move |db| {
            bucket(&db, &b)?;
            get(&db, &b, kind)?.ok_or_else(|| match kind {
                "tags" => s3_error!(NoSuchTagSet),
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
            save(&tx, &b, kind, &value)?;
            tx.commit().map_err(write_error)
        })
        .await
    }

    pub(super) async fn clear_setting(&self, b: String, kind: &'static str) -> S3Result<()> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &b)?;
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
    if mode.as_str() != "BucketOwnerEnforced" {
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
    Ok((owner, vec![grant]))
}

pub(super) fn valid_config_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        && !matches!(id, "." | "..")
}
fn config_error(name: &'static str, status: hyper::StatusCode) -> S3Error {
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
