//! The encrypted catalog pins both the key format and the public salt.
//! The unprefixed test format used the catalog key directly. Never fall
//! back to it after a v2 authentication failure.
use super::*;
use aws_lc_rs::{hkdf, rand};
use zeroize::Zeroizing;

pub(super) const PREFIX: &str = "v2-";
const INFO: &[u8] = b"cutie-storage/external-body/v2/sqlcipher-256";

pub(super) fn fresh_id() -> Result<String, Error> {
    let mut salt = [0u8; 24];
    rand::fill(&mut salt).map_err(|_| "body randomness unavailable")?;
    let hex = salt.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(versioned_id(&hex))
}

pub(super) fn versioned_id(id: &str) -> String {
    if id.starts_with(PREFIX) {
        id.to_owned()
    } else {
        format!("{PREFIX}{id}")
    }
}

pub(super) fn body_key(master: &DbKey, id: &str) -> Result<DbKey, Error> {
    if !inventory::valid(id) {
        return Err("invalid external identifier".into());
    }
    let Some(salt) = id.strip_prefix(PREFIX) else {
        return Ok(master.clone());
    };
    // The profile has one canonical key encoding (x'…' with lowercase hex).
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt.as_bytes());
    let prk = salt.extract(master.as_bytes());
    let mut result = Zeroizing::new([0u8; 32]);
    prk.expand(&[INFO], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut result[..]))
        .map_err(|_| "external key derivation failed")?;
    crate::security::sqlcipher_key(&result)
}

#[test]
fn separate_file_keys_and_recognize_only_the_legacy_id() -> Result<(), Error> {
    let key = crate::security::sqlcipher_key(&[7; 32])?;
    let old = "1".repeat(48);
    let id = versioned_id(&old);
    let derived = body_key(&key, &id)?;
    assert!(body_key(&key, &old)? == key);
    assert!(derived != key);
    assert!(body_key(&key, &id)? == derived);
    assert!(body_key(&key, &fresh_id()?)? != derived);
    assert!(body_key(&crate::security::sqlcipher_key(&[8; 32])?, &id)? != derived);
    assert!(body_key(&key, &format!("v3-{old}")).is_err());
    assert!(body_key(&key, &format!("v2-{id}")).is_err());
    Ok(())
}
