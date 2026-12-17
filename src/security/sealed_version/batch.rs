//! Verify a snapshot once for a bounded request. The external manifest pin
//! commits to the exact order, including versions with identical plaintext.
use super::*;
use std::collections::HashSet;

const PAGE: usize = 1000;
pub(super) const MAX_VERSIONS: usize = PAGE * 10;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    pages_v1: Vec<String>,
}

fn write_manifest(stage: &Path, pins: &[Pin]) -> Result<(), Error> {
    let raw = if pins.len() <= PAGE {
        serde_json::to_vec(pins)?
    } else {
        let mut pages_v1 = Vec::new();
        for (i, page) in pins.chunks(PAGE).enumerate() {
            let bytes = serde_json::to_vec(page)?;
            let mut file = private(&stage.join(format!("page-{i}.json")))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            pages_v1.push(format!("{:x}", Sha256::digest(&bytes)));
        }
        serde_json::to_vec(&Index { pages_v1 })?
    };
    let mut file = private(&stage.join("manifest.json"))?;
    file.write_all(&raw)?;
    file.sync_all()?;
    Ok(())
}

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
            let blob = crate::store::sealed_parts::Reader::open(db, "history", seq)?;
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
    write_manifest(&stage, &pins)?;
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

fn pinned(file: &Path, digest: &str) -> Result<Vec<u8>, Error> {
    if !file.symlink_metadata()?.is_file() {
        return Err("invalid manifest file".into());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let input = options.open(file)?;
    if !input.metadata()?.is_file() {
        return Err("expected a regular manifest file".into());
    }
    let mut raw = Vec::new();
    input.take(256 * 1024 + 1).read_to_end(&mut raw)?;
    if raw.len() > 256 * 1024 || format!("{:x}", Sha256::digest(&raw)) != digest {
        return Err("version manifest SHA256 mismatch".into());
    }
    Ok(raw)
}

pub(super) fn manifest(folder: &Path, digest: &str, suffix: &str) -> Result<Vec<Pin>, Error> {
    if !folder.symlink_metadata()?.is_dir() {
        return Err("invalid version set".into());
    }
    let raw = pinned(&folder.join("manifest.json"), digest)?;
    let mut files = HashSet::new();
    let pins = if let Ok(index) = serde_json::from_slice::<Index>(&raw) {
        let count = index.pages_v1.len();
        if suffix != ".cv1" || !(2..=MAX_VERSIONS / PAGE).contains(&count) {
            return Err("invalid page count or type".into());
        }
        let mut all = Vec::new();
        for (i, hash) in index.pages_v1.iter().enumerate() {
            // Never accept a page path from an external manifest.
            let name = format!("page-{i}.json");
            let page: Vec<Pin> = serde_json::from_slice(&pinned(&folder.join(&name), hash)?)?;
            if !(1..=PAGE).contains(&page.len()) || (i + 1 < count && page.len() != PAGE) {
                return Err("invalid version page length".into());
            }
            files.insert(name);
            all.extend(page);
        }
        all
    } else {
        let list: Vec<Pin> = serde_json::from_slice(&raw)?;
        if !(1..=PAGE).contains(&list.len()) {
            return Err("invalid version count".into());
        }
        list
    };
    for pin in &pins {
        // Validate the entire basename before joining any manifest input.
        if Path::new(&pin.file).file_name() != Some(OsStr::new(&pin.file))
            || !pin.file.ends_with(suffix)
            || !files.insert(pin.file.clone())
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

// Check both independently pinned sets before the old wrapping key is retired.
// Compare the authenticated records, never the (deliberately different) file hashes.
pub(super) fn verify_rotation(
    (source, old_pin, old): (&Path, &str, &DbKey),
    (target, new_pin, next): (&Path, &str, &DbKey),
) -> Result<(), Error> {
    let mut records = Vec::new();
    let (before, bytes) = validate(source, old_pin, old, |_, _, record| {
        records.push(record.clone())
    })?;
    let names: HashSet<_> = before.iter().map(|pin| &pin.file).collect();
    let mut expected = records.into_iter();
    let mut matched = true;
    let (after, total) = validate(target, new_pin, next, |pin, _, record| {
        matched &= !names.contains(&pin.file) && expected.next().as_ref() == Some(record);
    })?;
    if !matched || before.len() != after.len() || total != bytes {
        return Err("version set rotation mismatch".into());
    }
    println!(
        "{}",
        serde_json::json!({"verified":true,"versions":before.len(),"bytes":bytes,
        "source_manifest_sha256":old_pin, "manifest_sha256":new_pin})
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

#[test]
fn bounded_pages_bind_the_whole_manifest() {
    let mut salt = [0; 16];
    rand::fill(&mut salt).unwrap();
    let dir = env::temp_dir().join(format!("cutie-index-{}", hex_id(&salt)));
    fs::create_dir(&dir).unwrap();
    let pins: Vec<_> = (0..MAX_VERSIONS)
        .map(|i| Pin {
            file: format!("{i:048x}.cv1"),
            sealed_sha256: format!("{i:064x}"),
        })
        .collect();
    write_manifest(&dir, &pins).unwrap();
    let root = dir.join("manifest.json");
    let digest = snapshot::fingerprint(&root).unwrap().0;
    let loaded = manifest(&dir, &digest, ".cv1").unwrap();
    assert_eq!(loaded.len(), MAX_VERSIONS);
    assert_eq!(loaded[PAGE].file, pins[PAGE].file);
    assert!(manifest(&dir, &digest, ".cr1").is_err());
    fs::copy(dir.join("page-0.json"), dir.join("page-9.json")).unwrap();
    assert!(manifest(&dir, &digest, ".cv1").is_err());
    let mut index: Index = serde_json::from_slice(&fs::read(&root).unwrap()).unwrap();
    index.pages_v1[9] = index.pages_v1[0].clone();
    fs::write(&root, serde_json::to_vec(&index).unwrap()).unwrap();
    let digest = snapshot::fingerprint(&root).unwrap().0;
    assert!(manifest(&dir, &digest, ".cv1").is_err());
    #[cfg(unix)]
    {
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(pinned(&alias, &digest).is_err());
    }
    fs::remove_dir_all(dir).unwrap();
}
