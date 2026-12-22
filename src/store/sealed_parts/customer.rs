//! SSE-C: the per-body key of a live object is wrapped with a key the client
//! sends on every request. The server stores neither that key nor a digest of
//! it; only an authenticated envelope that opens with the right key.
//!
//! Scope: PutObject, GetObject and HeadObject on a live object in a bucket
//! without versioning, directory mode or tiering. Compatibility mode also supports CopyObject.
//! Compatibility multipart uploads require the key on every data request.
//! Renames and offline body key rotation refuse SSE-C objects.
use super::*;
use std::cell::RefCell;

const PREFIX: &str = "ssec1:";
pub(crate) type Key = Zeroizing<[u8; 32]>;

thread_local! {
    // Set only around Reader::open on the thread that opens the body.
    static SUPPLIED: RefCell<Option<Key>> = const { RefCell::new(None) };
}

/// Runs `f` with `key` available to body readers opened on this thread.
pub(crate) fn scope<T>(key: Option<&Key>, f: impl FnOnce() -> T) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            SUPPLIED.with(|s| *s.borrow_mut() = None);
        }
    }
    SUPPLIED.with(|s| *s.borrow_mut() = key.cloned());
    let _clear = Clear;
    f()
}

pub(crate) fn is(material: &str) -> bool {
    material.starts_with(PREFIX)
}

fn context(aad: &[u8]) -> Vec<u8> {
    let mut data = b"cutie/sse-c/v1\0".to_vec();
    data.extend_from_slice(aad);
    data
}

pub(crate) fn open_with(key: &[u8; 32], material: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = material.strip_prefix(PREFIX).ok_or(Error::InvalidQuery)?;
    let mut bytes = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| Error::InvalidQuery)?);
    if bytes.len() != 12 + 32 + TAG {
        return Err(Error::InvalidQuery);
    }
    let (iv, payload) = bytes.split_at_mut(12);
    let iv = Nonce::try_assume_unique_for_key(iv).map_err(|_| Error::InvalidQuery)?;
    let plain = super::key(key)?
        .open_in_place(iv, Aad::from(context(aad)), payload)
        .map_err(|_| Error::InvalidQuery)?;
    Ok(Zeroizing::new(plain.to_vec()))
}

/// The body key, using the key supplied for this thread.
pub(super) fn decode(material: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    SUPPLIED.with(|s| match s.borrow().as_ref() {
        Some(key) => open_with(key, material, aad),
        None => Err(Error::InvalidQuery),
    })
}

pub(crate) fn wrap(key: &[u8; 32], aad: &[u8], raw: &mut [u8]) -> Result<String> {
    if raw.len() != 32 {
        return Err(Error::InvalidQuery);
    }
    let mut iv = [0; 12];
    rand::fill(&mut iv).map_err(|_| Error::InvalidQuery)?;
    let tag = super::key(key)?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(context(aad)),
            raw,
        )
        .map_err(|_| Error::InvalidQuery)?;
    Ok(format!(
        "{PREFIX}{}",
        STANDARD.encode([iv.as_slice(), raw, tag.as_ref()].concat())
    ))
}

/// Validates the three SSE-C headers. Returns the key and its MD5 for the response.
pub(crate) fn parse(
    algorithm: Option<&str>,
    key: Option<&str>,
    md5: Option<&str>,
) -> S3Result<Option<(Key, String)>> {
    let (algorithm, key, md5) = match (algorithm, key, md5) {
        (None, None, None) => return Ok(None),
        (Some(a), Some(k), Some(m)) => (a, k, m),
        _ => {
            return Err(s3_error!(
                InvalidArgument,
                "SSE-C needs the algorithm, key and key MD5 headers together"
            ));
        }
    };
    if algorithm != "AES256" {
        return Err(s3_error!(
            InvalidEncryptionAlgorithmError,
            "SSE-C supports AES256 only"
        ));
    }
    let raw = Zeroizing::new(
        STANDARD
            .decode(key)
            .map_err(|_| s3_error!(InvalidArgument))?,
    );
    let mut out: Key = Zeroizing::new([0; 32]);
    if raw.len() != 32 {
        return Err(s3_error!(InvalidArgument, "the SSE-C key must be 256 bits"));
    }
    out.copy_from_slice(&raw);
    let digest = STANDARD.encode(<md5::Md5 as md5::Digest>::digest(out.as_ref()));
    if digest != md5 {
        return Err(s3_error!(
            InvalidArgument,
            "the SSE-C key MD5 does not match the key"
        ));
    }
    Ok(Some((out, digest)))
}

fn live(db: &Connection, b: &str, k: &str) -> S3Result<Option<(i64, Zeroizing<String>)>> {
    if !bodies::enabled(db).map_err(internal)? {
        return Ok(None);
    }
    db.query_row(
        "SELECT o.rowid,s.material FROM objects o JOIN sealed_live_v1 s USING(bucket,key)
         WHERE o.bucket=? AND o.key=?",
        params![b, k],
        |r| Ok((r.get(0)?, Zeroizing::new(r.get::<_, String>(1)?))),
    )
    .optional()
    .map_err(internal)
}

/// Wraps the body key of the object just written. Call inside the write transaction.
pub(crate) fn protect(db: &Connection, b: &str, k: &str, key: &Key) -> S3Result<()> {
    let (row, material) = live(db, b, k)?.ok_or_else(|| s3_error!(InternalError))?;
    if is(&material) || kms::fields(&material).is_ok() {
        return Err(s3_error!(InternalError));
    }
    let aad = bodies::binding(db, "objects", row).map_err(internal)?;
    let mut raw = Zeroizing::new(STANDARD.decode(material.as_str()).map_err(internal)?);
    let envelope = wrap(key, &aad, &mut raw).map_err(internal)?;
    if db
        .execute(
            "UPDATE sealed_live_v1 SET material=? WHERE bucket=? AND key=?",
            params![envelope, b, k],
        )
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(InternalError));
    }
    scope(Some(key), || readback(db, "objects", row))
}

/// Checks the supplied key against a live object before it is read.
/// Returns whether the object uses SSE-C.
pub(crate) fn check(
    db: &Connection,
    b: &str,
    k: &str,
    versioned_read: bool,
    supplied: Option<&Key>,
) -> S3Result<bool> {
    // A missing object answers NoSuchKey whatever key was sent.
    let exists = versioned_read
        || db
            .prepare_cached("SELECT 1 FROM objects WHERE bucket=? AND key=?")
            .and_then(|mut s| s.exists(params![b, k]))
            .map_err(internal)?;
    if !exists {
        return Ok(false);
    }
    let protected = match live(db, b, k)? {
        Some((row, material)) if is(&material) && !versioned_read => Some((row, material)),
        _ => None,
    };
    match (protected, supplied) {
        (None, None) => Ok(false),
        (None, Some(_)) => Err(s3_error!(
            InvalidRequest,
            "the object was not stored with a customer-provided key"
        )),
        (Some(_), None) => Err(s3_error!(
            InvalidRequest,
            "the object was stored with a customer-provided key; send the same key"
        )),
        (Some((row, material)), Some(key)) => {
            let aad = bodies::binding(db, "objects", row).map_err(internal)?;
            open_with(key, &material, &aad).map_err(|_| {
                if minio_compat() {
                    s3_error!(InvalidArgument)
                } else {
                    s3_error!(AccessDenied)
                }
            })?;
            Ok(true)
        }
    }
}

pub(super) fn present(db: &Connection, b: Option<&str>, k: Option<&str>) -> Result<bool> {
    if !bodies::enabled(db)? {
        return Ok(false);
    }
    db.prepare_cached(
        "SELECT 1 FROM sealed_live_v1 WHERE (?1 IS NULL OR bucket=?1) AND (?2 IS NULL OR key=?2)
         AND substr(material,1,6)='ssec1:'",
    )?
    .exists(params![b, k])
}

/// Refuses operations that would need the customer key without having it.
pub(crate) fn reject(db: &Connection, b: &str, k: Option<&str>) -> S3Result<()> {
    if present(db, Some(b), k).map_err(internal)? {
        return Err(s3_error!(
            InvalidRequest,
            "the operation is not supported for objects with a customer-provided key"
        ));
    }
    Ok(())
}

#[test]
fn envelope_opens_only_with_the_same_key_and_object() {
    let key: Key = Zeroizing::new([9; 32]);
    let envelope = wrap(&key, b"object-one", &mut [7; 32]).unwrap();
    assert_eq!(
        open_with(&key, &envelope, b"object-one")
            .unwrap()
            .as_slice(),
        &[7; 32]
    );
    assert!(open_with(&[8; 32], &envelope, b"object-one").is_err());
    assert!(open_with(&key, &envelope, b"object-two").is_err());
    assert!(
        decode(&envelope, b"object-one").is_err(),
        "no key supplied on this thread"
    );
    let opened = scope(Some(&key), || {
        decode(&envelope, b"object-one").map(|v| v.to_vec())
    });
    assert_eq!(opened.unwrap(), vec![7; 32]);
    assert!(
        decode(&envelope, b"object-one").is_err(),
        "the scope clears the key"
    );
    let md5 = STANDARD.encode(<md5::Md5 as md5::Digest>::digest([9; 32]));
    let encoded = STANDARD.encode([9; 32]);
    assert!(
        parse(Some("AES256"), Some(&encoded), Some(&md5))
            .unwrap()
            .is_some()
    );
    assert!(parse(Some("AES256"), Some(&encoded), Some("AAAA")).is_err());
    assert!(parse(Some("aws:kms"), Some(&encoded), Some(&md5)).is_err());
    assert!(parse(Some("AES256"), None, Some(&md5)).is_err());
    assert!(parse(None, None, None).unwrap().is_none());
}

#[test]
fn fuzz_customer_key_headers() {
    let key = STANDARD.encode([9u8; 32]);
    let md5 = STANDARD.encode(<md5::Md5 as md5::Digest>::digest([9u8; 32]));
    let seeds: Vec<Vec<u8>> = vec![format!("AES256|{key}|{md5}").into_bytes()];
    let seeds: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
    let dictionary: &[&[u8]] = &[b"|", b"=", b"A", b"/", b"+", b"AES256"];
    crate::fuzzing::run("sse-c", 6, 20_000, &seeds, dictionary, |data| {
        let text = String::from_utf8_lossy(data);
        let mut parts = text.splitn(3, '|');
        let (a, k, m) = (parts.next(), parts.next(), parts.next());
        if let Ok(Some((parsed, digest))) = parse(a, k, m) {
            assert_eq!(
                digest,
                STANDARD.encode(<md5::Md5 as md5::Digest>::digest(parsed.as_ref()))
            );
        }
    });
}
