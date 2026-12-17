//! Full encrypted generations. Never modify an existing recovery directory.
use super::{DbKey, Error, export, publish_copy, recovery_space};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

pub(super) fn fresh(dest: &Path) -> Result<(), Error> {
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

pub(super) fn fingerprint(path: &Path) -> Result<(String, u64), Error> {
    let mut hash = Sha256::new();
    let bytes = io::copy(&mut fs::File::open(path)?, &mut hash)?;
    Ok((format!("{:x}", hash.finalize()), bytes))
}

pub fn validate_archive(path: &Path, key: &DbKey, expected: &str) -> Result<(), Error> {
    if !path
        .with_extension("snapshot")
        .symlink_metadata()?
        .is_file()
        || !path.symlink_metadata()?.is_file()
    {
        return Err("expected sealed archive".into());
    }
    for ext in ["db-wal", "db-journal", "db-shm"] {
        if path.with_extension(ext).try_exists()? {
            return Err("unexpected archive sidecar".into());
        }
    }
    if !fingerprint(path)?.0.eq_ignore_ascii_case(expected) {
        return Err("snapshot SHA256 mismatch".into());
    }
    crate::store::bodies::validate_all(path, Some(key), false)
}

pub(super) fn finish(
    staging: &Path,
    dest: &Path,
    key: &DbKey,
    expected: Option<&str>,
) -> Result<(), Error> {
    let (digest, bytes) = fingerprint(staging)?;
    if expected.is_some_and(|v| v != digest) {
        return Err("snapshot SHA256 mismatch".into());
    }
    crate::store::bodies::all(staging, Some(key))?;
    recovery_space::remaining(staging)?;
    publish_copy(staging, dest)?;
    println!(
        "{}",
        serde_json::json!({"snapshot_sha256":digest,"bytes":bytes})
    );
    Ok(())
}

pub(super) fn seed(
    base: &Path,
    digest: &str,
    out: &mut fs::File,
    staging: &Path,
) -> Result<(), Error> {
    use std::io::{Read, Write};
    if !base.symlink_metadata()?.is_file()
        || digest.len() != 64
        || !digest.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("expected private base snapshot and SHA256".into());
    }
    let mut input = fs::File::open(base)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        recovery_space::remaining(staging)?;
    }
    if !format!("{:x}", hash.finalize()).eq_ignore_ascii_case(digest) {
        return Err("base snapshot SHA256 mismatch".into());
    }
    out.sync_all()?;
    Ok(())
}

pub fn create(
    source: &Path,
    previous: &DbKey,
    dest: &Path,
    key: &DbKey,
    base: Option<(&Path, &str)>,
) -> Result<(), Error> {
    fresh(dest)?;
    fs::File::create_new(dest.with_extension("snapshot"))?.sync_all()?;
    let mode = match base {
        None => super::Export::Full,
        Some((path, hash)) => super::Export::Incremental(path, hash),
    };
    export(source, Some(previous), dest, key, mode)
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
    // finish() verifies the on-disk digest. Bound the copy between free
    // space checks without computing a second hash of the input stream.
    if std::env::var_os("CUTIE_RECOVERY_RESERVE_MIB").is_some() {
        use std::io::Read;
        const BLOCK: u64 = 1024 * 1024;
        while io::copy(&mut (&mut input).take(BLOCK), &mut out)? == BLOCK {
            recovery_space::remaining(&staging)?;
        }
    } else {
        io::copy(&mut input, &mut out)?;
    }
    out.sync_all()?;
    drop(out);
    finish(&staging, dest, key, Some(&expected.to_ascii_lowercase()))
}

// Count the file length (including retained frames). A soft limit cannot
// guarantee free space between polls. It must never change the primary.
pub(super) fn watch_export(
    online_source: Option<&Path>,
    staging: &Path,
    db: &rusqlite::Connection,
    work: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::{Duration, Instant};
    if online_source.is_none() && std::env::var_os("CUTIE_RECOVERY_RESERVE_MIB").is_none() {
        return work();
    }
    recovery_space::remaining(staging)?;
    let max = match online_source.and_then(|_| std::env::var_os("CUTIE_SNAPSHOT_MAX_WAL_BYTES")) {
        Some(v) => Some(
            v.to_str()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .ok_or("expected positive CUTIE_SNAPSHOT_MAX_WAL_BYTES")?,
        ),
        None => None,
    };
    let path = online_source.map(|source| {
        let mut path = source.as_os_str().to_owned();
        path.push("-wal");
        path
    });
    let size = || {
        let Some(path) = &path else {
            return Ok(0);
        };
        match fs::metadata(path) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    };
    let start = Instant::now();
    let initial = size()?;
    let exceeded = |bytes| max.is_some_and(|n| bytes > n);
    if exceeded(initial) {
        return Err("snapshot WAL limit exceeded before export".into());
    }
    let cancel = db.get_interrupt_handle();
    std::thread::scope(|scope| -> Result<(), Error> {
        let (stop, done) = channel::<()>();
        let monitor =
            std::thread::Builder::new().spawn_scoped(scope, move || -> io::Result<u64> {
                let mut peak = initial;
                loop {
                    let finished = !matches!(
                        done.recv_timeout(Duration::from_millis(100)),
                        Err(RecvTimeoutError::Timeout)
                    );
                    if let Err(e) = recovery_space::remaining(staging) {
                        cancel.interrupt();
                        return Err(e);
                    }
                    match size() {
                        Ok(bytes) => peak = peak.max(bytes),
                        Err(e) => {
                            cancel.interrupt();
                            return Err(e);
                        }
                    }
                    if exceeded(peak) {
                        cancel.interrupt();
                    }
                    if finished {
                        return Ok(peak);
                    }
                }
            })?;
        if online_source.is_some() {
            eprintln!("Snapshot read view pinned");
        }
        let result = work();
        drop(stop);
        let peak = monitor.join().map_err(|_| "snapshot monitor failed")??;
        if online_source.is_some() {
            eprintln!(
                "Snapshot WAL initial_bytes={initial} peak_bytes={peak} elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
        if exceeded(peak) {
            return Err("snapshot WAL limit exceeded during export".into());
        }
        result
    })
}
