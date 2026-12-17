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

#[derive(Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct Selection {
    bucket: String,
    key: String,
    version_id: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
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

fn derived(master: &DbKey, id: &str) -> Result<DbKey, Error> {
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
    prk.expand(
        &[b"cutie-storage/sealed-version/v1/sqlcipher-256"],
        hkdf::HKDF_SHA256,
    )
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
    let mut salt = [0u8; 24];
    rand::fill(&mut salt).map_err(|_| "version randomness unavailable")?;
    let id = hex_id(&salt);
    let key = derived(master, &id)?;
    let staging = folder.join("version.partial");
    let name = format!("{id}.cv1");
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
        let sha = transfer(source, blob, Some(folder))?;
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
    let id = source
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|s| s.strip_suffix(".cv1"))
        .ok_or("expected .cv1 file")?;
    let key = derived(source_key, id)?;
    for ext in ["cv1-journal", "cv1-wal", "cv1-shm"] {
        match source.with_extension(ext).symlink_metadata() {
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

pub(crate) async fn run(dest: &Path, command: &OsStr, args: Vec<OsString>) -> Result<(), Error> {
    let planning = command == "--plan-versions";
    let many = command == "--seal-versions" || planning;
    let exporting = command == "--seal-version" || command == "--seal-versions";
    let rotating = command == "--rekey-version" || command == "--rekey-version-set";
    let extracting = command == "--extract-version";
    if args.len() != if exporting || rotating { 3 } else { 2 } {
        return Err("expected FILE SHA256 and a source profile for seal or rekey".into());
    }
    let source = Path::new(&args[0]);
    let digest = args[1]
        .to_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("invalid SHA256")?
        .to_ascii_lowercase();
    if (planning || exporting || rotating || extracting) && env::var_os("CUTIE_DATA").is_none() {
        return Err("set CUTIE_DATA to a new private directory".into());
    }
    let profile = env::var_os("CUTIE_SECURITY_FILE").ok_or("security profile required")?;
    let source_key = offline_key(args.get(2).unwrap_or(&profile).into()).await?;
    if command == "--rekey-version-set" {
        return batch::rotate(source, &digest, &source_key, dest, profile).await;
    }
    if command == "--check-version-set" {
        return batch::verify(source, &digest, &source_key);
    }
    if exporting || planning {
        let requested = read_selection(many)?;
        snapshot::validate_archive(source, &source_key, &digest)?;
        let db = open(source, &source_key, false)?;
        if many {
            let entries = requested
                .iter()
                .map(|sel| select(&db, sel, &digest))
                .collect::<Result<Vec<_>, _>>()?;
            let bytes = entries.iter().map(|(_, rec)| rec.bytes).sum::<u64>();
            recovery_space::version_set(dest, bytes, entries.len() as u64, planning)?;
            if planning {
                return Ok(());
            }
            let master = offline_key(profile.into()).await?;
            return batch::create(dest, &master, &db, entries, bytes);
        }
        let (seq, record) = select(&db, &requested[0], &digest)?;
        recovery_space::check_version(dest, record.bytes, false)?;
        let master = offline_key(profile.into()).await?;
        let blob = db.blob_open("main", "history", "data", seq, true)?;
        return seal(dest, &master, record, blob);
    }
    let (db, record) = verified(source, &digest, &source_key)?;
    if command == "--inspect-sealed-version" {
        println!("{}", serde_json::to_string(&record)?);
        return Ok(());
    }
    if rotating {
        recovery_space::check_version(dest, record.bytes, false)?;
        let blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
        return seal(
            dest,
            &replacement(profile, &source_key).await?,
            record,
            blob,
        );
    }
    if extracting {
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
