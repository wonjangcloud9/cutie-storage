//! Operator-pinned local key-encryption keys. A request may select a configured
//! ARN, never a path, provider argument, URL or arbitrary key material.
use super::*;
use crate::security::{Principal, Profile};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use std::{collections::HashMap, sync::OnceLock};

type Failure = Box<dyn std::error::Error>;
static KEYS: OnceLock<HashMap<String, LessSafeKey>> = OnceLock::new();
const PREFIX: &str = "kms1:";

struct Commands(HashMap<String, Vec<String>>);
impl<'de> Deserialize<'de> for Commands {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Unique;
        impl<'de> Visitor<'de> for Unique {
            type Value = Commands;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("unique KMS ARNs and command arrays")
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Commands, M::Error> {
                let mut entries = HashMap::new();
                while let Some((arn, command)) = map.next_entry::<String, Vec<String>>()? {
                    if !valid(&arn)
                        || entries.len() >= 16
                        || command.is_empty()
                        || !std::path::Path::new(&command[0]).is_absolute()
                        || entries.insert(arn, command).is_some()
                    {
                        return Err(serde::de::Error::custom("invalid object key configuration"));
                    }
                }
                Ok(Commands(entries))
            }
        }
        deserializer.deserialize_map(Unique)
    }
}

fn valid(arn: &str) -> bool {
    let Some((account, id)) = arn
        .strip_prefix("arn:aws:kms:us-east-1:")
        .and_then(|s| s.split_once(":key/"))
    else {
        return false;
    };
    account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && id.len() == 36
        && id.bytes().enumerate().all(|(n, b)| {
            if matches!(n, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

pub(crate) async fn configure() -> std::result::Result<(), Failure> {
    use std::io::Read;
    let Some(file) = std::env::var_os("CUTIE_OBJECT_KMS_CONFIG") else {
        return Ok(());
    };
    let path = std::path::Path::new(&file);
    if !path.is_absolute() || !path.is_file() || std::env::var_os("CUTIE_SECURITY_FILE").is_none() {
        return Err(
            "object keys require an absolute configuration file and a security profile".into(),
        );
    }
    let mut json = Vec::new();
    std::fs::File::open(path)?
        .take(65537)
        .read_to_end(&mut json)?;
    if json.len() > 65536 {
        return Err("object key configuration too large".into());
    }
    let Commands(commands) =
        serde_json::from_slice(&json).map_err(|_| "invalid object key configuration")?;
    if commands.is_empty() {
        return Err("empty object key configuration".into());
    }
    let mut keys = HashMap::new();
    for (arn, command) in commands {
        let raw = Profile::read_raw_key(&None, &Some(command), Some(5))
            .await
            .map_err(|_| "object key provider failed")?;
        keys.insert(arn, key(raw.as_ref())?);
    }
    KEYS.set(keys)
        .map_err(|_| "object keys already configured")?;
    Ok(())
}

pub(in crate::store) fn kek(arn: &str) -> Result<&'static LessSafeKey> {
    KEYS.get()
        .and_then(|keys| keys.get(arn))
        .ok_or(Error::InvalidQuery)
}
fn context(arn: &str, aad: &[u8]) -> Vec<u8> {
    let mut data = b"cutie/object-kms/v1\0".to_vec();
    data.extend_from_slice(arn.as_bytes());
    data.push(0);
    data.extend_from_slice(aad);
    data
}
pub(in crate::store) fn fields(material: &str) -> Result<(&str, &str)> {
    material
        .strip_prefix(PREFIX)
        .and_then(|v| v.rsplit_once(':'))
        .ok_or(Error::InvalidQuery)
}

pub(in crate::store) fn decode(
    material: &str,
    aad: &[u8],
    table: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if customer::is(material) {
        if !matches!(table, "objects" | "upload_parts") {
            return Err(Error::InvalidQuery);
        }
        return customer::decode(material, aad);
    }
    if !material.starts_with(PREFIX) {
        return STANDARD
            .decode(material)
            .map(Zeroizing::new)
            .map_err(|_| Error::InvalidQuery);
    }
    if !matches!(table, "objects" | "upload_parts") {
        return Err(Error::InvalidQuery);
    }
    let (arn, encoded) = fields(material)?;
    let mut bytes = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| Error::InvalidQuery)?);
    if bytes.len() != 12 + 32 + TAG {
        return Err(Error::InvalidQuery);
    }
    let (nonce, payload) = bytes.split_at_mut(12);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::InvalidQuery)?;
    let plain = kek(arn)?
        .open_in_place(nonce, Aad::from(context(arn, aad)), payload)
        .map_err(|_| Error::InvalidQuery)?;
    Ok(Zeroizing::new(plain.to_vec()))
}
pub(in crate::store) fn wrap(arn: &str, aad: &[u8], raw: &mut [u8]) -> Result<String> {
    if raw.len() != 32 {
        return Err(Error::InvalidQuery);
    }
    let mut iv = [0; 12];
    rand::fill(&mut iv).map_err(|_| Error::InvalidQuery)?;
    let tag = kek(arn)?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(context(arn, aad)),
            raw,
        )
        .map_err(|_| Error::InvalidQuery)?;
    let bytes = [iv.as_slice(), raw, tag.as_ref()].concat();
    Ok(format!("{PREFIX}{arn}:{}", STANDARD.encode(bytes)))
}

// A missing or changed provider must fail verification even for logical
// copies where both databases contain identical ciphertext.
pub(crate) fn validate(db: &Connection) -> Result<()> {
    if !bodies::enabled(db)? {
        return Ok(());
    }
    let mut stmt = db.prepare(
        "SELECT o.rowid,s.material FROM sealed_live_v1 s JOIN objects o USING(bucket,key)
         WHERE substr(s.material,1,5)='kms1:'",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let aad = bodies::binding(db, "objects", row.get(0)?)?;
        decode(&row.get::<_, String>(1)?, &aad, "objects")?;
    }
    Ok(())
}

pub(super) fn present(db: &Connection, b: Option<&str>, k: Option<&str>) -> Result<bool> {
    if !bodies::enabled(db)? {
        return Ok(false);
    }
    let sql = match (b, k) {
        (Some(_), Some(_)) => {
            "SELECT 1 FROM sealed_live_v1 WHERE bucket=?1 AND key=?2 AND substr(material,1,5)='kms1:'"
        }
        (Some(_), None) => {
            "SELECT 1 FROM sealed_live_v1 WHERE bucket=?1 AND ?2 IS NULL AND substr(material,1,5)='kms1:'"
        }
        _ => {
            "SELECT 1 FROM sealed_live_v1 WHERE ?1 IS NULL AND ?2 IS NULL AND substr(material,1,5)='kms1:'"
        }
    };
    db.prepare_cached(sql)?.exists(params![b, k])
}

pub(crate) fn reject(db: &Connection, b: &str, k: Option<&str>) -> S3Result<()> {
    if present(db, Some(b), k).map_err(internal)? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}
pub(crate) fn identifier(db: &Connection, b: &str, k: &str, row: i64) -> S3Result<Option<String>> {
    if !present(db, Some(b), Some(k)).map_err(internal)? {
        return Ok(None);
    }
    let material: String = db
        .query_row(
            "SELECT material FROM sealed_live_v1 WHERE bucket=? AND key=?",
            params![b, k],
            |r| r.get(0),
        )
        .map_err(internal)?;
    let aad = bodies::binding(db, "objects", row).map_err(internal)?;
    decode(&material, &aad, "objects").map_err(|_| s3_error!(AccessDenied))?;
    Ok(Some(fields(&material).map_err(internal)?.0.to_owned()))
}

pub(in crate::store) fn requested<T>(
    store: &Store,
    req: &S3Request<T>,
    algo: Option<&ServerSideEncryption>,
    arn: Option<&str>,
) -> S3Result<Option<String>> {
    if algo.is_none_or(|v| v.as_str() != "aws:kms") {
        return if arn.is_some() {
            Err(s3_error!(InvalidArgument))
        } else {
            Ok(None)
        };
    }
    if !store.sealed_bodies
        || !minio_compat()
        || !req.headers.contains_key("authorization")
        || !matches!(req.extensions.get::<Principal>(), Some(Principal::Admin))
    {
        return Err(s3_error!(AccessDenied));
    }
    let arn = arn.ok_or_else(|| s3_error!(InvalidArgument))?;
    kek(arn).map_err(|_| s3_error!(AccessDenied))?;
    Ok(Some(arn.to_owned()))
}

// record() already applied the bucket rule to every publication, including
// internal writes. Reject incompatible overrides before the transaction commits.
pub(in crate::store) fn finish(
    tx: &Connection,
    b: &str,
    k: &str,
    requested: Option<String>,
    admin: bool,
    other: bool,
) -> S3Result<Option<String>> {
    if let Some(default) = controls::default_kms(tx, b)? {
        if !admin || other || requested.as_ref().is_some_and(|id| *id != default) {
            return Err(s3_error!(AccessDenied));
        }
        return Ok(Some(default));
    }
    if let Some(arn) = &requested {
        protect(tx, b, k, arn)?;
    }
    Ok(requested)
}

pub(in crate::store) fn protect(tx: &Connection, b: &str, k: &str, arn: &str) -> S3Result<()> {
    if versions::enabled(tx, b)?
        || controls::get::<bool>(tx, b, "directory")?.is_some()
        || tiering::state(tx, b, k)?.is_some()
    {
        return Err(s3_error!(InvalidBucketState));
    }
    let sql = "SELECT o.rowid,s.material FROM objects o JOIN sealed_live_v1 s USING(bucket,key)
             WHERE o.bucket=? AND o.key=?";
    let (row, material) = tx
        .query_row(sql, params![b, k], |r| {
            Ok((r.get::<_, i64>(0)?, Zeroizing::new(r.get::<_, String>(1)?)))
        })
        .optional()
        .map_err(internal)?
        .ok_or_else(|| s3_error!(NoSuchKey))?;
    let aad = bodies::binding(tx, "objects", row).map_err(internal)?;
    let mut raw = decode(&material, &aad, "objects").map_err(|_| s3_error!(AccessDenied))?;
    let envelope = wrap(arn, &aad, &mut raw).map_err(internal)?;
    let sql = "UPDATE sealed_live_v1 SET material=? WHERE bucket=? AND key=?";
    if tx
        .execute(sql, params![envelope, b, k])
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(InternalError));
    }
    // Verify the complete original body with the new envelope before
    // committing. A wrong key or corrupted frame rolls back the update.
    readback(tx, "objects", row)?;
    Ok(())
}

pub(crate) async fn update(
    store: &Store,
    r: S3Request<UpdateObjectEncryptionInput>,
) -> S3Result<()> {
    if !matches!(r.extensions.get::<Principal>(), Some(Principal::Admin))
        || !r.headers.contains_key("authorization")
    {
        return Err(s3_error!(AccessDenied));
    }
    if !store.sealed_bodies {
        return Err(s3_error!(NotImplemented));
    }
    config_xml::verify(&r, "ObjectEncryption")?;
    let i = r.input;
    let ObjectEncryption::SSEKMS(input) = i.object_encryption else {
        return Err(s3_error!(NotImplemented));
    };
    if i.version_id.is_some() || i.request_payer.is_some() || input.bucket_key_enabled.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let arn = input.kms_key_arn;
    kek(&arn).map_err(|_| s3_error!(AccessDenied))?;
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let (b, k) = (&i.bucket, &i.key);
            bucket(&tx, b)?;
            if versions::enabled(&tx, b)?
                || controls::get::<bool>(&tx, b, "directory")?.is_some()
                || tiering::state(&tx, b, k)?.is_some()
            {
                return Err(s3_error!(InvalidBucketState));
            }
            policy::read(&tx, b, k, None)?;
            policy::check(&tx, b, k, "s3:PutObject")?;
            policy::check(&tx, b, k, "s3:UpdateObjectEncryption")?;
            protect(&tx, b, k, &arn)?;
            tx.commit().map_err(write_error)
        })
        .await
}

#[test]
fn envelope_authenticates_body_and_arn() {
    let arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111";
    let second = arn.replace("11111111-", "22222222-");
    // Deliberately reuse the KEK to ensure the ARN itself is bound by AAD.
    let keys = HashMap::from([
        (arn.to_owned(), key(&[5; 32]).unwrap()),
        (second.clone(), key(&[5; 32]).unwrap()),
    ]);
    assert!(KEYS.set(keys).is_ok());
    let envelope = wrap(arn, b"object-one", &mut [7; 32]).unwrap();
    assert_ne!(envelope, wrap(arn, b"object-one", &mut [7; 32]).unwrap());
    assert_eq!(
        decode(&envelope, b"object-one", "objects")
            .unwrap()
            .as_slice(),
        &[7; 32]
    );
    assert!(decode(&envelope, b"object-two", "objects").is_err());
    assert!(decode(&envelope.replace(arn, &second), b"object-one", "objects").is_err());
    assert!(decode(&envelope, b"object-one", "history").is_err());
    assert!(decode(&envelope[..envelope.len() - 1], b"object-one", "objects").is_err());
}
