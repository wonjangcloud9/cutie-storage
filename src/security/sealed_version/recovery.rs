//! Restore a verified selection without publishing a prefix. A restart may
//! append only to a matching private stage, after comparing its entire prefix.
use super::*;
use std::io::{Seek, SeekFrom};

struct SelectionRange {
    start: u64,
    len: u64,
    name: &'static str,
}

impl SelectionRange {
    fn parse(arg: Option<&OsString>, size: u64) -> Result<Self, Error> {
        let Some(raw) = arg else {
            return Ok(Self {
                start: 0,
                len: size,
                name: "body",
            });
        };
        let raw = raw.to_str().ok_or("invalid byte range")?;
        let range = s3s::dto::Range::parse(raw).map_err(|_| "expected a single bytes range")?;
        let span = crate::store::download::byte_span(&range, size)
            .map_err(|_| "unsatisfiable byte range")?;
        Ok(Self {
            start: span.start,
            len: span.end - span.start,
            name: "range",
        })
    }

    fn reader<'a>(&self, db: &'a Connection) -> Result<impl Read + 'a, Error> {
        let mut blob = db.blob_open("main", "sealed_v1", "data", 1, true)?;
        blob.seek(SeekFrom::Start(self.start))?;
        Ok(blob.take(self.len))
    }
}

// Issue a separately keyed file that physically contains only the selected
// bytes. Do not let an overlong suffix accidentally delegate the whole object.
pub(super) async fn seal_range(
    db: &Connection,
    record: Record,
    pin: &str,
    arg: &OsString,
    dest: &Path,
    source_key: &DbKey,
    profile: OsString,
) -> Result<(), Error> {
    if record.extent.is_some() {
        return Err("expected a complete sealed version".into());
    }
    let span = SelectionRange::parse(Some(arg), record.bytes)?;
    if span.len >= record.bytes {
        return Err("range must be a strict subset".into());
    }
    recovery_space::check_version(dest, span.len, false)?;
    let next = replacement(profile, source_key).await?;
    let record = segment(record, pin, span.start, span.len);
    seal(dest, &next, record, span.reader(db)?)
}

pub(super) fn run(
    db: &Connection,
    record: &Record,
    pin: &str,
    arg: Option<&OsString>,
    dest: Option<&Path>,
) -> Result<(), Error> {
    // verified() already authenticated the complete encrypted file and body,
    // including the bytes outside this range, under the same read transaction.
    let mut span = SelectionRange::parse(arg, record.bytes)?;
    let (offset, size, original) = if let Some(parent) = &record.extent {
        span.name = "range";
        (parent.offset, parent.object_bytes, &parent.object_sha256)
    } else {
        (span.start, record.bytes, &record.sha256)
    };
    let hash = if span.len == record.bytes {
        record.sha256.clone()
    } else {
        transfer(span.reader(db)?, std::io::sink(), None)?
    };
    let mut receipt = serde_json::json!({
        "verified":true, "bytes":span.len, "sha256":hash, "offset":offset,
        "object_bytes":size, "object_sha256":original,
        "sealed_sha256":pin, "snapshot_sha256":record.snapshot_sha256,
        "legal_hold":record.legal_hold, "retention_mode":record.retention_mode,
        "retain_until_ms":record.retain_until_ms
    });
    if let Some(parent) = &record.extent {
        receipt["parent_sealed_sha256"] = parent.parent_sealed_sha256.clone().into();
    }
    if arg.is_some() || record.extent.is_some() {
        receipt["content_range"] =
            format!("bytes {}-{}/{}", offset, offset + span.len - 1, size).into();
    }
    if let Some(dest) = dest {
        let reused = restore(db, &span, pin, &hash, dest)?;
        receipt["reused_bytes"] = reused.into();
        receipt["file"] = span.name.into();
    }
    println!("{receipt}");
    Ok(())
}

#[cfg(not(unix))]
fn restore(_: &Connection, _: &SelectionRange, _: &str, _: &str, _: &Path) -> Result<u64, Error> {
    Err("resumable recovery requires Unix file locks".into())
}

#[cfg(unix)]
fn restore(
    db: &Connection,
    span: &SelectionRange,
    pin: &str,
    hash: &str,
    dest: &Path,
) -> Result<u64, Error> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let folder = dest.parent().ok_or("missing recovery directory")?;
    let binding = format!("cutie-v1/{pin}/{}/{}/{}", span.name, span.start, span.len);
    let stage = folder.join(format!("{:x}.partial", Sha256::digest(binding)));
    let fresh = match folder.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            recovery_space::check_version(dest, span.len, true)?;
            snapshot::fresh(dest)?;
            true
        }
        Ok(_) => false,
        Err(e) => return Err(e.into()),
    };
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(folder)?;
    directory
        .try_lock()
        .map_err(|_| "recovery directory busy")?;
    // SAFETY: geteuid has no arguments or preconditions.
    let owner = unsafe { libc::geteuid() };
    let private_mode = |meta: &fs::Metadata| meta.uid() == owner && meta.mode() & 0o077 == 0;
    if !private_mode(&directory.metadata()?) {
        return Err("expected private recovery directory".into());
    }
    let mut entries = fs::read_dir(folder)?;
    if (!fresh
        && entries
            .next()
            .transpose()?
            .is_none_or(|entry| entry.path() != stage))
        || entries.next().is_some()
    {
        return Err("recovery directory does not match the pinned selection".into());
    }
    let mut out = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(fresh)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&stage)?;
    let meta = out.metadata()?;
    if !meta.is_file() || !private_mode(&meta) || meta.nlink() != 1 || meta.len() > span.len {
        return Err("invalid recovery stage".into());
    }
    let reused = meta.len();
    directory.sync_all()?;
    recovery_space::check_version(dest, span.len - reused, true)?;
    let mut input = span.reader(db)?;
    if reused > 0 {
        out.rewind()?;
        let prefix = transfer(input.by_ref().take(reused), std::io::sink(), None)?;
        if transfer(&mut out, std::io::sink(), None)? != prefix {
            return Err("recovery prefix mismatch".into());
        }
    }
    #[cfg(test)]
    if reused == 0 {
        transfer(input.by_ref().take(256 * 1024), &mut out, Some(folder))?;
        out.sync_all()?;
        crate::recovery::interrupt("range-prefix");
    }
    transfer(input, &mut out, Some(folder))?;
    out.sync_all()?;
    out.rewind()?;
    if out.metadata()?.len() != span.len || transfer(&mut out, std::io::sink(), None)? != hash {
        return Err("recovered range mismatch".into());
    }
    recovery_space::remaining(folder)?;
    #[cfg(test)]
    crate::recovery::interrupt("range-staged");
    let check = stage.symlink_metadata()?;
    if check.dev() != meta.dev() || check.ino() != meta.ino() || check.nlink() != 1 {
        return Err("recovery stage changed".into());
    }
    publish_copy(&stage, &folder.join(span.name))?;
    Ok(reused)
}
