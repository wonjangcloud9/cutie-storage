//! Split and join encrypted transport files with bounded memory. A part is
//! meaningful only at its recorded offset in one exact pinned parent.
use super::*;
use std::io::{Seek, SeekFrom};

pub(super) async fn split(
    db: &Connection,
    record: Record,
    pin: &str,
    arg: &OsString,
    dest: &Path,
    old: &DbKey,
    profile: OsString,
) -> Result<(), Error> {
    if record.extent.is_some() {
        return Err("expected a complete sealed version".into());
    }
    let size = arg
        .to_str()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| (1..=1024).contains(v))
        .ok_or("expected part size in MiB (1 to 1024)")?
        * 1024
        * 1024;
    let count = record.bytes.div_ceil(size);
    if !(2..=1000).contains(&count) {
        return Err("expected between 2 and 1000 parts".into());
    }
    recovery_space::version_set(dest, record.bytes, count, false)?;
    let next = replacement(profile, old).await?;
    batch::publish(dest, record.bytes, "parts", |stage| {
        let mut pins = Vec::with_capacity(count as usize);
        for n in 0..count {
            let offset = n * size;
            let len = (record.bytes - offset).min(size);
            let mut part = segment(record.clone(), pin, offset, len);
            let mut blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
            blob.seek(SeekFrom::Start(offset))?;
            pins.push(write_version(stage, &next, &mut part, blob.take(len))?);
        }
        Ok(pins)
    })
}

// Authenticate each segment, then check order, provenance, coverage and
// the concatenated plaintext digest independently of the transport manifest.
fn scan(
    folder: &Path,
    pins: &[Pin],
    master: &DbKey,
    mut output: impl Write,
    dest: Option<&Path>,
) -> Result<Record, Error> {
    let mut original = None;
    let mut parent = None;
    let mut next = 0;
    let mut hash = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0u8; 256 * 1024]);
    for pin in pins {
        let (db, mut record) = verified(&folder.join(&pin.file), &pin.sealed_sha256, master)?;
        let extent = record.extent.take().ok_or("expected sealed part")?;
        if extent.offset != next {
            return Err("gap, overlap or reordered part".into());
        }
        next += record.bytes;
        record.bytes = extent.object_bytes;
        record.sha256 = extent.object_sha256;
        if parent.get_or_insert(extent.parent_sealed_sha256.clone()) != &extent.parent_sealed_sha256
            || original.get_or_insert_with(|| record.clone()) != &record
        {
            return Err("inconsistent version part origins".into());
        }
        let mut blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
        loop {
            let n = blob.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            if let Some(path) = dest {
                recovery_space::remaining(path)?;
            }
            output.write_all(&buffer[..n])?;
            hash.update(&buffer[..n]);
        }
    }
    let record = original.ok_or("missing parts")?;
    if next != record.bytes || format!("{:x}", hash.finalize()) != record.sha256 {
        return Err("incomplete or inconsistent version parts".into());
    }
    Ok(record)
}

pub(super) async fn read(
    folder: &Path,
    digest: &str,
    master: &DbKey,
    output: Option<(&Path, OsString)>,
) -> Result<(), Error> {
    let pins = batch::manifest(folder, digest, ".cr1")?;
    let mut record = scan(folder, &pins, master, std::io::sink(), None)?;
    let mut receipt = serde_json::json!({"verified":true,"parts":pins.len(),"manifest_sha256":digest,
        "bytes":record.bytes,"sha256":record.sha256,"legal_hold":record.legal_hold,
        "snapshot_sha256":record.snapshot_sha256,"retention_mode":record.retention_mode,
        "retain_until_ms":record.retain_until_ms});
    if let Some((dest, profile)) = output {
        recovery_space::check_version(dest, record.bytes, false)?;
        let next = replacement(profile, master).await?;
        snapshot::fresh(dest)?;
        let stage = dest.parent().ok_or("missing output folder")?;
        let pin = write_from(stage, &next, &mut record, |blob| {
            let repeated = scan(folder, &pins, master, blob, Some(stage))?;
            Ok(repeated.sha256)
        })?;
        receipt["file"] = pin.file.into();
        receipt["sealed_sha256"] = pin.sealed_sha256.into();
    }
    println!("{receipt}");
    Ok(())
}
