//! Verify a snapshot once for a bounded request. The external manifest pin
//! commits to the exact order, including versions with identical plaintext.
use super::*;
use std::collections::HashSet;

pub(super) fn create(
    dest: &Path,
    master: &DbKey,
    db: &Connection,
    entries: Vec<(i64, Record)>,
    bytes: u64,
) -> Result<(), Error> {
    publish(dest, bytes, "versions", |stage| {
        let mut pins = Vec::with_capacity(entries.len());
        for (seq, mut record) in entries {
            let blob = db.blob_open("main", "history", "data", seq, true)?;
            pins.push(write_version(stage, master, &mut record, blob)?);
        }
        Ok(pins)
    })
}

pub(super) fn publish(
    dest: &Path,
    bytes: u64,
    name: &str,
    write: impl FnOnce(&Path) -> Result<Vec<Pin>, Error>,
) -> Result<(), Error> {
    snapshot::fresh(dest)?;
    let folder = dest.parent().ok_or("missing output directory")?;
    let stage = folder.join(format!("{name}.partial"));
    fs::create_dir(&stage)?;
    let pins = write(&stage)?;
    let manifest = stage.join("manifest.json");
    {
        let mut file = private(&manifest)?;
        file.write_all(&serde_json::to_vec(&pins)?)?;
        file.sync_all()?;
    }
    let digest = snapshot::fingerprint(&manifest)?.0;
    #[cfg(unix)]
    fs::File::open(&stage)?.sync_all()?;
    recovery_space::remaining(folder)?;
    #[cfg(test)]
    crate::recovery::interrupt("set-staged");
    fs::rename(stage, folder.join(name))?;
    #[cfg(test)]
    crate::recovery::interrupt("set-published");
    #[cfg(unix)]
    fs::File::open(folder)?.sync_all()?;
    println!(
        "{}",
        serde_json::json!({(name):pins.len(),"bytes":bytes,"manifest_sha256":digest})
    );
    Ok(())
}

pub(super) fn manifest(folder: &Path, digest: &str, suffix: &str) -> Result<Vec<Pin>, Error> {
    let file = folder.join("manifest.json");
    let meta = file.symlink_metadata()?;
    if !folder.symlink_metadata()?.is_dir() || !meta.is_file() || meta.len() > 256 * 1024 {
        return Err("invalid version set".into());
    }
    let raw = fs::read(file)?;
    if format!("{:x}", Sha256::digest(&raw)) != digest {
        return Err("version manifest SHA256 mismatch".into());
    }
    let pins: Vec<Pin> = serde_json::from_slice(&raw)?;
    if !(1..=1000).contains(&pins.len()) {
        return Err("invalid version count".into());
    }
    let mut files = HashSet::new();
    for pin in &pins {
        // Validate the entire basename before joining any manifest input.
        if Path::new(&pin.file).file_name() != Some(OsStr::new(&pin.file))
            || !pin.file.ends_with(suffix)
            || !files.insert(&pin.file)
        {
            return Err("invalid or duplicate sealed file".into());
        }
    }
    for entry in fs::read_dir(folder)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| "unexpected version set entry")?;
        if name != "manifest.json" && !files.contains(&name) {
            return Err("unexpected version set entry".into());
        }
    }
    Ok(pins)
}

fn validate(
    folder: &Path,
    digest: &str,
    master: &DbKey,
    mut visit: impl FnMut(&Pin, Connection, &Record),
) -> Result<(Vec<Pin>, u64), Error> {
    let pins = manifest(folder, digest, ".cv1")?;
    let mut selections = HashSet::new();
    let mut snapshots = HashSet::new();
    let mut bytes = 0u64;
    for pin in &pins {
        let (db, record) = verified(&folder.join(&pin.file), &pin.sealed_sha256, master)?;
        visit(pin, db, &record);
        bytes = bytes
            .checked_add(record.bytes)
            .ok_or("version set too large")?;
        snapshots.insert(record.snapshot_sha256);
        if snapshots.len() != 1 || !selections.insert(record.selection) {
            return Err("mixed snapshots or duplicate selection".into());
        }
    }
    Ok((pins, bytes))
}

pub(super) fn recover(
    folder: &Path,
    digest: &str,
    master: &DbKey,
    target: &Selection,
    range: Option<&OsString>,
    dest: &Path,
) -> Result<(), Error> {
    // Retain the selected read transaction. Publish no plaintext until the
    // whole set has passed integrity, uniqueness and provenance checks.
    let mut selected = None;
    validate(folder, digest, master, |pin, db, record| {
        if &record.selection == target {
            selected = Some((db, record.clone(), pin.sealed_sha256.clone()));
        }
    })?;
    let (db, record, pin) = selected.ok_or("missing version in set")?;
    recovery::run(&db, &record, &pin, range, Some(dest))
}

pub(super) fn verify(folder: &Path, digest: &str, master: &DbKey) -> Result<(), Error> {
    let (pins, bytes) = validate(folder, digest, master, |_, _, _| {})?;
    println!(
        "{}",
        serde_json::json!({"verified":true,"versions":pins.len(),"bytes":bytes,"manifest_sha256":digest})
    );
    Ok(())
}

pub(super) async fn rotate(
    source: &Path,
    digest: &str,
    old: &DbKey,
    dest: &Path,
    profile: OsString,
) -> Result<(), Error> {
    let (pins, bytes) = validate(source, digest, old, |_, _, _| {})?;
    recovery_space::version_set(dest, bytes, pins.len() as u64, false)?;
    let next = replacement(profile, old).await?;
    publish(dest, bytes, "versions", |stage| {
        let mut rotated = Vec::with_capacity(pins.len());
        for pin in pins {
            let (db, mut record) = verified(&source.join(pin.file), &pin.sealed_sha256, old)?;
            let blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
            rotated.push(write_version(stage, &next, &mut record, blob)?);
        }
        Ok(rotated)
    })
}
