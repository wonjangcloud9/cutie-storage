//! Full encrypted generations. Never modify an existing recovery directory.
use super::{DbKey, Error, export, publish_copy};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

fn fresh(dest: &Path) -> Result<(), Error> {
    let dir = dest.parent().ok_or("missing snapshot directory")?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    fs::File::open(
        dir.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

pub(super) fn finish(
    staging: &Path,
    dest: &Path,
    key: &DbKey,
    expected: Option<&str>,
) -> Result<(), Error> {
    let mut hash = Sha256::new();
    let bytes = io::copy(&mut fs::File::open(staging)?, &mut hash)?;
    let digest = format!("{:x}", hash.finalize());
    if expected.is_some_and(|v| v != digest) {
        return Err("snapshot SHA256 mismatch".into());
    }
    crate::store::bodies::all(staging, Some(key))?;
    publish_copy(staging, dest)?;
    println!(
        "{}",
        serde_json::json!({"snapshot_sha256":digest,"bytes":bytes})
    );
    Ok(())
}

pub fn create(source: &Path, previous: &DbKey, dest: &Path, key: &DbKey) -> Result<(), Error> {
    fresh(dest)?;
    fs::File::create_new(dest.with_extension("snapshot"))?.sync_all()?;
    export(source, Some(previous), dest, key, true)
}

pub fn restore(source: &Path, expected: &str, dest: &Path, key: &DbKey) -> Result<(), Error> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 64 hexadecimal digits".into());
    }
    if !source.symlink_metadata()?.is_file() {
        return Err("expected regular snapshot file".into());
    }
    let mut input = fs::File::open(source)?;
    fresh(dest)?;
    let staging = dest.with_extension("encrypting");
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(&staging)?;
    io::copy(&mut input, &mut out)?;
    out.sync_all()?;
    drop(out);
    finish(&staging, dest, key, Some(&expected.to_ascii_lowercase()))
}
