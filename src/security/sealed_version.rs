//! Offline recovery of explicitly selected versions. Never open the live writer or infer a
//! current version. An encrypted copy carries evidence, not S3 enforcement.
use super::{DbKey, Error, offline_key, publish_copy, recovery_space, snapshot, unlock};
use aws_lc_rs::{hkdf, rand};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct Selection {
    bucket: String,
    key: String,
    version_id: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Extent {
    offset: u64,
    object_bytes: u64,
    object_sha256: String,
    parent_sealed_sha256: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extent: Option<Extent>,
    selection: Selection,
    snapshot_sha256: String,
    etag: String,
    updated: i64,
    legal_hold: bool,
    retention_mode: Option<String>,
    retain_until_ms: Option<i64>,
    bytes: u64,
    sha256: String,
}

fn segment(mut record: Record, pin: &str, offset: u64, bytes: u64) -> Record {
    record.extent = Some(Extent {
        offset,
        object_bytes: record.bytes,
        object_sha256: std::mem::take(&mut record.sha256),
        parent_sealed_sha256: pin.to_owned(),
    });
    record.bytes = bytes;
    record
}

fn derived(master: &DbKey, id: &str, partial: bool) -> Result<DbKey, Error> {
    if id.len() != 48
        || !id
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return Err("invalid sealed version identifier".into());
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes());
    let prk = salt.extract(master.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    let context: &[u8] = if partial {
        b"cutie-storage/sealed-range/v1/sqlcipher-256"
    } else {
        b"cutie-storage/sealed-version/v1/sqlcipher-256"
    };
    prk.expand(&[context], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key[..]))
        .map_err(|_| "version key derivation failed")?;
    super::sqlcipher_key(&key)
}

fn open(file: &Path, key: &DbKey, write: bool) -> Result<Connection, Error> {
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    // Resolve parent aliases such as /var on macOS, but never follow the leaf.
    let parent = file
        .parent()
        .filter(|v| !v.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = parent
        .canonicalize()?
        .join(file.file_name().ok_or("missing file name")?);
    let db = Connection::open_with_flags(resolved, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    unlock(&db, Some(key))?;
    db.execute_batch("PRAGMA trusted_schema=OFF")?;
    if write {
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE")?;
    } else {
        db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    }
    Ok(db)
}

fn transfer(
    mut input: impl Read,
    mut output: impl Write,
    folder: Option<&Path>,
) -> Result<String, Error> {
    let mut buffer = Zeroizing::new(vec![0u8; 256 * 1024]);
    let mut sha = Sha256::new();
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if let Some(path) = folder {
            recovery_space::remaining(path)?;
        }
        output.write_all(&buffer[..n])?;
        sha.update(&buffer[..n]);
    }
    Ok(format!("{:x}", sha.finalize()))
}

fn private(path: &Path) -> Result<fs::File, Error> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn read_record(db: &Connection) -> Result<Record, Error> {
    let header: String = db.query_row("SELECT header FROM manifest_v1 WHERE id=1", [], |r| {
        r.get(0)
    })?;
    let record: Record = serde_json::from_str(&header)?;
    let blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
    if blob.len() as u64 != record.bytes || transfer(blob, std::io::sink(), None)? != record.sha256
    {
        return Err("sealed body verification failed".into());
    }
    Ok(record)
}

mod batch;
mod bucket;
mod recovery;
mod segments;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    file: String,
    sealed_sha256: String,
}

fn write_version(
    folder: &Path,
    master: &DbKey,
    record: &mut Record,
    source: impl Read,
) -> Result<Pin, Error> {
    write_from(folder, master, record, |blob| {
        transfer(source, blob, Some(folder))
    })
}

fn write_from(
    folder: &Path,
    master: &DbKey,
    record: &mut Record,
    fill: impl FnOnce(rusqlite::blob::Blob<'_>) -> Result<String, Error>,
) -> Result<Pin, Error> {
    let mut salt = [0u8; 24];
    rand::fill(&mut salt).map_err(|_| "version randomness unavailable")?;
    let id = hex_id(&salt);
    let key = derived(master, &id, record.extent.is_some())?;
    let staging = folder.join("version.partial");
    let suffix = if record.extent.is_some() {
        "cr1"
    } else {
        "cv1"
    };
    let name = format!("{id}.{suffix}");
    private(&staging)?;
    {
        let mut db = open(&staging, &key, true)?;
        let tx = db.transaction()?;
        tx.execute_batch(
            "CREATE TABLE sealed_v1(id INTEGER PRIMARY KEY CHECK(id=1),data BLOB NOT NULL);
            CREATE TABLE manifest_v1(id INTEGER PRIMARY KEY CHECK(id=1),header TEXT NOT NULL)",
        )?;
        tx.execute(
            "INSERT INTO sealed_v1 VALUES(1,zeroblob(?))",
            [i64::try_from(record.bytes)?],
        )?;
        let blob = tx.blob_open("main", "sealed_v1", "data", 1, false)?;
        let sha = fill(blob)?;
        if !record.sha256.is_empty() && record.sha256 != sha {
            return Err("source body mismatch".into());
        }
        record.sha256 = sha;
        tx.execute(
            "INSERT INTO manifest_v1 VALUES(1,?)",
            [serde_json::to_string(&record)?],
        )?;
        tx.commit()?;
    }
    if read_record(&open(&staging, &key, false)?)? != *record {
        return Err("sealed record mismatch".into());
    }
    let (digest, _) = snapshot::fingerprint(&staging)?;
    recovery_space::remaining(folder)?;
    #[cfg(test)]
    crate::recovery::interrupt("version-staged");
    publish_copy(&staging, &folder.join(&name))?;
    Ok(Pin {
        file: name,
        sealed_sha256: digest,
    })
}

fn seal(dest: &Path, master: &DbKey, mut record: Record, source: impl Read) -> Result<(), Error> {
    snapshot::fresh(dest)?;
    let folder = dest.parent().ok_or("missing output directory")?;
    let pin = write_version(folder, master, &mut record, source)?;
    println!(
        "{}",
        serde_json::json!({"file":pin.file,"sealed_sha256":pin.sealed_sha256,"bytes":record.bytes,"sha256":record.sha256})
    );
    Ok(())
}

fn hex_id(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut id = String::with_capacity(48);
    for b in bytes {
        write!(id, "{b:02x}").unwrap();
    }
    id
}

fn extract(dest: &Path, record: &Record, db: &Connection) -> Result<(), Error> {
    recovery_space::check_version(dest, record.bytes, true)?;
    snapshot::fresh(dest)?;
    let folder = dest.parent().ok_or("missing output directory")?;
    let stage = folder.join("body.partial");
    let result = (|| -> Result<(), Error> {
        let mut out = private(&stage)?;
        let blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
        let hash = transfer(blob, &mut out, Some(folder))?;
        out.sync_all()?;
        drop(out);
        let (stored, len) = snapshot::fingerprint(&stage)?;
        if hash != record.sha256 || hash != stored || len != record.bytes {
            return Err("extracted body mismatch".into());
        }
        recovery_space::remaining(folder)?;
        #[cfg(test)]
        crate::recovery::interrupt("body-staged");
        publish_copy(&stage, &folder.join("body"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}

fn select(db: &Connection, sel: &Selection, digest: &str) -> Result<(i64, Record), Error> {
    Ok(db.query_row(
        "SELECT seq,etag,updated,hold,mode,until_ms,length(data) FROM history
            WHERE bucket=? AND key=? AND id=? AND etag IS NOT NULL",
        params![sel.bucket, sel.key, sel.version_id],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                Record {
                    extent: None,
                    selection: Selection {
                        bucket: sel.bucket.clone(),
                        key: sel.key.clone(),
                        version_id: sel.version_id.clone(),
                    },
                    snapshot_sha256: digest.to_owned(),
                    etag: r.get(1)?,
                    updated: r.get(2)?,
                    legal_hold: r.get(3)?,
                    retention_mode: r.get(4)?,
                    retain_until_ms: r.get(5)?,
                    bytes: u64::from(r.get::<_, u32>(6)?),
                    sha256: String::new(),
                },
            ))
        },
    )?)
}

fn verified(
    source: &Path,
    digest: &str,
    source_key: &DbKey,
) -> Result<(Connection, Record), Error> {
    let partial = source.extension() == Some(OsStr::new("cr1"));
    let suffix = if partial { ".cr1" } else { ".cv1" };
    let id = source
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|s| s.strip_suffix(suffix))
        .ok_or("expected .cv1 or .cr1 file")?;
    let key = derived(source_key, id, partial)?;
    for ext in ["-journal", "-wal", "-shm"] {
        let mut sidecar = source.as_os_str().to_owned();
        sidecar.push(ext);
        match Path::new(&sidecar).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => return Err("unexpected version sidecar".into()),
        }
    }
    if !source.symlink_metadata()?.is_file() || snapshot::fingerprint(source)?.0 != digest {
        return Err("sealed SHA256 mismatch".into());
    }
    let db = open(source, &key, false)?;
    let record = read_record(&db)?;
    if partial != record.extent.is_some() {
        return Err("sealed file type mismatch".into());
    }
    if let Some(extent) = &record.extent {
        let valid_hash =
            |hash: &str| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        if record.bytes == 0
            || record.bytes >= extent.object_bytes
            || extent.offset > extent.object_bytes - record.bytes
            || !valid_hash(&extent.object_sha256)
            || !valid_hash(&extent.parent_sealed_sha256)
        {
            return Err("invalid sealed range provenance".into());
        }
    }
    Ok((db, record))
}

fn read_selection(many: bool) -> Result<Vec<Selection>, Error> {
    let limit = if many { 8 * 1024 * 1024 } else { 16384 };
    let mut request = Vec::new();
    std::io::stdin()
        .lock()
        .take(limit + 1)
        .read_to_end(&mut request)?;
    if request.len() as u64 > limit {
        return Err("version selection too large".into());
    }
    let selections: Vec<Selection> = if many {
        serde_json::from_slice(&request).map_err(|_| "expected JSON array of version selections")?
    } else {
        vec![
            serde_json::from_slice(&request)
                .map_err(|_| "expected bucket, key and version_id on stdin")?,
        ]
    };
    let mut seen = std::collections::HashSet::new();
    if !(1..=1000).contains(&selections.len())
        || selections
            .iter()
            .any(|item| item.version_id.is_empty() || !seen.insert(item))
    {
        return Err("expected 1 to 1000 distinct explicit versions".into());
    }
    Ok(selections)
}

async fn replacement(profile: OsString, old: &DbKey) -> Result<DbKey, Error> {
    use subtle::ConstantTimeEq;
    let next = offline_key(profile.into()).await?;
    if bool::from(old.as_bytes().ct_eq(next.as_bytes())) {
        return Err("expected a different version key".into());
    }
    Ok(next)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Action {
    Plan,
    Seal,
    SealMany,
    PlanBucket,
    SealBucket,
    CheckBucket,
    CheckSet,
    CheckRotation,
    Check,
    Inspect,
    Extract,
    Recover,
    RecoverSet,
    CheckRange,
    SealRange,
    Split,
    CheckParts,
    Join,
    RekeySet,
    Rekey,
}

impl Action {
    pub(crate) fn parse(value: &OsStr) -> Option<Self> {
        Some(match value.to_str()? {
            "--plan-versions" => Self::Plan,
            "--plan-bucket-versions" => Self::PlanBucket,
            "--seal-bucket-versions" => Self::SealBucket,
            "--check-bucket-versions" => Self::CheckBucket,
            "--seal-version" => Self::Seal,
            "--seal-versions" => Self::SealMany,
            "--verify-version-set-rotation" => Self::CheckRotation,
            "--check-version-set" => Self::CheckSet,
            "--check-sealed-version" => Self::Check,
            "--inspect-sealed-version" => Self::Inspect,
            "--extract-version" => Self::Extract,
            "--recover-from-set" => Self::RecoverSet,
            "--recover-version" => Self::Recover,
            "--check-version-range" => Self::CheckRange,
            "--seal-version-range" => Self::SealRange,
            "--split-version" => Self::Split,
            "--check-version-parts" => Self::CheckParts,
            "--join-version" => Self::Join,
            "--rekey-version-set" => Self::RekeySet,
            "--rekey-version" => Self::Rekey,
            _ => return None,
        })
    }

    pub(crate) async fn run(self, dest: &Path, args: Vec<OsString>) -> Result<(), Error> {
        use Action::*;
        // Only these commands take a second profile. Never treat user range
        // text or a chunk size as a key-provider configuration path.
        let separate = matches!(
            self,
            Seal | SealMany
                | SealBucket
                | CheckBucket
                | CheckRotation
                | Rekey
                | RekeySet
                | SealRange
                | Split
                | Join
        );
        let lengths = match self {
            CheckBucket | CheckRotation => 5..=5,
            SealRange | Split => 4..=4,
            Recover | RecoverSet => 2..=3,
            CheckRange => 3..=3,
            _ if separate => 3..=3,
            _ => 2..=2,
        };
        if !lengths.contains(&args.len()) {
            return Err("invalid sealed recovery arguments (see docs/sealed-versions.md)".into());
        }
        let source = Path::new(&args[0]);
        let digest = args[1]
            .to_str()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("invalid SHA256")?
            .to_ascii_lowercase();
        if !matches!(
            self,
            Check | CheckSet | CheckRotation | CheckBucket | CheckRange | CheckParts | Inspect
        ) && env::var_os("CUTIE_DATA").is_none()
        {
            return Err("set CUTIE_DATA to a private recovery directory".into());
        }
        let profile = env::var_os("CUTIE_SECURITY_FILE").ok_or("security profile required")?;
        let source_profile = if separate { &args[2] } else { &profile };
        let source_key = offline_key(source_profile.into()).await?;
        if matches!(self, Join | CheckParts) {
            return segments::read(
                source,
                &digest,
                &source_key,
                (self == Join).then_some((dest, profile)),
            )
            .await;
        }
        if self == RecoverSet {
            let requested = read_selection(false)?;
            return batch::recover(
                source,
                &digest,
                &source_key,
                &requested[0],
                args.get(2),
                dest,
            );
        }
        if self == CheckRotation {
            let next_digest = args[4]
                .to_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("invalid target SHA256")?
                .to_ascii_lowercase();
            let next = replacement(profile, &source_key).await?;
            return batch::verify_rotation(
                (source, &digest, &source_key),
                (Path::new(&args[3]), &next_digest, &next),
            );
        }
        if self == RekeySet {
            return batch::rotate(source, &digest, &source_key, dest, profile).await;
        }
        if self == CheckSet {
            return batch::verify(source, &digest, &source_key);
        }
        if matches!(
            self,
            Seal | SealMany | Plan | PlanBucket | SealBucket | CheckBucket
        ) {
            let planning = matches!(self, Plan | PlanBucket);
            let many = self != Seal;

            snapshot::validate_archive(source, &source_key, &digest)?;
            let db = open(source, &source_key, false)?;
            let requested = if matches!(self, PlanBucket | SealBucket | CheckBucket) {
                bucket::inventory(&db)?
            } else {
                read_selection(many)?
            };
            if many {
                let entries = requested
                    .iter()
                    .map(|sel| select(&db, sel, &digest))
                    .collect::<Result<Vec<_>, _>>()?;
                if self == CheckBucket {
                    let master = replacement(profile, &source_key).await?;
                    return bucket::compare(
                        &db,
                        entries,
                        Path::new(&args[3]),
                        args[4].to_str().ok_or("invalid manifest digest")?,
                        &master,
                    );
                }
                let bytes = entries.iter().map(|(_, rec)| rec.bytes).sum::<u64>();
                recovery_space::version_set(dest, bytes, entries.len() as u64, planning)?;
                if planning {
                    return Ok(());
                }
                let master = if self == SealBucket {
                    replacement(profile, &source_key).await?
                } else {
                    offline_key(profile.into()).await?
                };
                return batch::create(dest, &master, &db, entries, bytes);
            }
            let (seq, record) = select(&db, &requested[0], &digest)?;
            recovery_space::check_version(dest, record.bytes, false)?;
            let master = offline_key(profile.into()).await?;
            let blob = crate::store::sealed_parts::Reader::open(&db, "history", seq)?;
            return seal(dest, &master, record, blob);
        }
        let (db, record) = verified(source, &digest, &source_key)?;
        if self == Split {
            return segments::split(&db, record, &digest, &args[3], dest, &source_key, profile)
                .await;
        }
        if self == SealRange {
            return recovery::seal_range(
                &db,
                record,
                &digest,
                &args[3],
                dest,
                &source_key,
                profile,
            )
            .await;
        }
        if record.extent.is_some()
            && (matches!(self, Extract | CheckRange) || (self == Recover && args.len() != 2))
        {
            return Err("use --recover-version without an extra range for a sealed range".into());
        }
        if matches!(self, Recover | CheckRange) {
            return recovery::run(
                &db,
                &record,
                &digest,
                args.get(2),
                (self == Recover).then_some(dest),
            );
        }
        if self == Inspect {
            println!("{}", serde_json::to_string(&record)?);
            return Ok(());
        }
        if self == Rekey {
            recovery_space::check_version(dest, record.bytes, false)?;
            let blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
            return seal(
                dest,
                &replacement(profile, &source_key).await?,
                record,
                blob,
            );
        }
        if record.extent.is_some() {
            return recovery::run(&db, &record, &digest, None, None);
        }
        if self == Extract {
            extract(dest, &record, &db)?;
        }
        println!(
            "{}",
            serde_json::json!({"verified":true,"bytes":record.bytes,"sha256":record.sha256,
       "snapshot_sha256":record.snapshot_sha256,"legal_hold":record.legal_hold,
       "retention_mode":record.retention_mode,"retain_until_ms":record.retain_until_ms})
        );
        Ok(())
    }
}
