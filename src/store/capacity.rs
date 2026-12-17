//! Estimate incremental space for body writes and the initial history copy.
//! No credit for reusable database pages or WAL frames: neither is guaranteed.
use super::*;
use std::io;

const MIB: u64 = 1024 * 1024;

/// Opt-in admission budget, not a filesystem quota. Never rely on pages
/// becoming reusable from an overwrite, an abort or a completed upload.
#[derive(Clone, Default)]
pub(crate) struct Reserve {
    pub bytes: u64,
    rejected: Arc<std::sync::atomic::AtomicU64>,
}

impl Reserve {
    pub(crate) fn configured() -> io::Result<Self> {
        let Some(value) = std::env::var_os("CUTIE_RESERVE_MIB") else {
            return Ok(Self::default());
        };
        let bytes = value
            .to_str()
            .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(|n| n.checked_mul(MIB))
            .ok_or_else(|| {
                io::Error::other(
                    "CUTIE_RESERVE_MIB must be a nonnegative integer MiB count that fits in bytes",
                )
            })?;
        if bytes > 0 && !cfg!(unix) {
            return Err(io::Error::other("CUTIE_RESERVE_MIB requires Unix"));
        }
        Ok(Self {
            bytes,
            ..Self::default()
        })
    }

    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn admit(&self, space: &Space, needed: u64) -> S3Result<()> {
        if needed > space.available_bytes {
            self.rejected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(s3_error!(
                ServiceUnavailable,
                "Insufficient storage headroom. Check the data volume before retrying."
            ));
        }
        Ok(())
    }

    // Before receiving an opt-in large request. The separate write-time
    // check sees the temporary file already consuming its space.
    pub(super) fn stage(
        &self,
        db: &Connection,
        destination: Option<&str>,
        bytes: u64,
    ) -> S3Result<()> {
        #[cfg(not(unix))]
        if self.bytes == 0 {
            return Ok(());
        }
        let history = destination
            .map(|b| versions::enabled(db, b))
            .transpose()?
            .unwrap_or(false);
        let space = Space::read(db).map_err(internal)?;
        let scratch = ingest::scratch_bytes(bytes);
        let required = if self.bytes == 0 {
            scratch
        } else {
            scratch.saturating_add(space.body_required(bytes, history, self))
        };
        self.admit(&space, required)
    }

    // Called inside the immediate write transaction after access checks.
    // Staged parts have no history copy until completion.
    pub(super) fn body(
        &self,
        db: &Connection,
        destination: Option<&str>,
        bytes: u64,
    ) -> S3Result<()> {
        if self.bytes == 0 {
            return Ok(());
        }
        let history = destination
            .map(|b| versions::enabled(db, b))
            .transpose()?
            .unwrap_or(false);
        let space = Space::read(db).map_err(internal)?;
        self.admit(&space, space.body_required(bytes, history, self))
    }
}

impl Space {
    fn body_required(&self, bytes: u64, history: bool, reserve: &Reserve) -> u64 {
        let amount = if history {
            bytes.saturating_mul(2)
        } else {
            bytes
        };
        self.growth(amount).saturating_add(reserve.bytes)
    }
}

#[cfg(unix)]
pub(super) fn available(path: &str) -> io::Result<u64> {
    let path = std::ffi::CString::new(path)?;
    let mut out = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL terminated and lives across the call. Only read the
    // fully initialized statvfs buffer after the OS reports success.
    let info = unsafe {
        if libc::statvfs(path.as_ptr(), out.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        out.assume_init()
    };
    let bytes = u128::from(info.f_bavail) * u128::from(info.f_frsize);
    u64::try_from(bytes).map_err(io::Error::other)
}

#[cfg(not(unix))]
pub(super) fn available(_: &str) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[derive(serde::Serialize)]
pub(crate) struct Space {
    pub available_bytes: u64,
    pending_growth_bytes: u64,
}

impl Space {
    pub fn read(db: &Connection) -> io::Result<Self> {
        let path = db
            .path()
            .ok_or_else(|| io::Error::other("missing database path"))?;
        let logical: u64 = db
            .query_row(
                "SELECT page_count * page_size FROM pragma_page_count,pragma_page_size",
                [],
                |row| row.get::<_, i64>(0).map(|n| n as u64),
            )
            .map_err(io::Error::other)?;
        let file = std::fs::metadata(path)?.len();
        Ok(Self {
            available_bytes: available(path)?,
            pending_growth_bytes: logical.saturating_sub(file),
        })
    }
    pub fn required(&self, bucket: &Inventory, reserve: &Reserve) -> u64 {
        if bucket.versioned {
            return 0;
        }
        self.growth(bucket.copy_bytes).saturating_add(reserve.bytes)
    }
    fn growth(&self, copy: u64) -> u64 {
        // Budget one copy in the main DB and one in the WAL, with a 25% margin
        // on both for page layout and frame overhead plus 4 MiB for schema growth.
        copy.saturating_add(copy.div_ceil(4))
            .saturating_mul(2)
            .saturating_add(4 * 1024 * 1024)
            .saturating_add(self.pending_growth_bytes)
    }
}

#[derive(serde::Serialize)]
pub(crate) struct Inventory {
    pub versioned: bool,
    pub objects: i64,
    pub body_bytes: i64,
    copy_bytes: u64,
}

pub fn inventory(db: &Connection, bucket: &str) -> rusqlite::Result<Inventory> {
    // Key and bucket names are stored in the history row and both indexes.
    // Include the stored metadata and allow 256 bytes per row for IDs and checksums.
    // Read-only reports can run before the first upgrade opens the DB.
    let tag_bytes: i64 = if db.table_exists(None, "object_tags")? {
        db.query_row(
            "SELECT coalesce(sum(octet_length(tags)+64),0) FROM object_tags WHERE bucket=?",
            [bucket],
            |r| r.get(0),
        )?
    } else {
        0
    };
    let annotation_bytes: i64 = if db.table_exists(None, "annotations")? {
        db.query_row(
            "SELECT coalesce(sum(octet_length(payload)+octet_length(name)+octet_length(key)+256),0)
            FROM annotations WHERE live=?",
            [bucket],
            |r| r.get(0),
        )?
    } else {
        0
    };
    db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM versioning WHERE bucket=?1),
        count(*),coalesce(sum(length(data)),0),
        coalesce(sum(length(data)+octet_length(metadata)+coalesce(octet_length(mime),0)
            +3*(octet_length(bucket)+octet_length(key))+256),0)
        FROM objects WHERE bucket=?1",
    )?
    .query_row([bucket], |row| {
        Ok(Inventory {
            versioned: row.get(0)?,
            objects: row.get(1)?,
            body_bytes: row.get(2)?,
            copy_bytes: (row.get::<_, i64>(3)? as u64)
                .saturating_add(tag_bytes as u64)
                .saturating_add(annotation_bytes as u64),
        })
    })
}

#[cfg(unix)]
pub(super) fn check(db: &Connection, b: &str, reserve: &Reserve) -> S3Result<()> {
    let usage = inventory(db, b).map_err(internal)?;
    let space = Space::read(db).map_err(internal)?;
    if reserve.bytes > 0 {
        return reserve.admit(&space, space.required(&usage, reserve));
    }
    if space.required(&usage, reserve) > space.available_bytes {
        return Err(s3_error!(
            InvalidRequest,
            "Insufficient free space for versioning. Check the admin console."
        ));
    }
    Ok(())
}

pub fn check_write(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
    bytes: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let reserve = Reserve::configured()?;
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, key)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    bucket(&db, name)?;
    let history = versions::enabled(&db, name)?;
    let space = Space::read(&db)?;
    let scratch = ingest::scratch_bytes(bytes);
    let required = space
        .body_required(bytes, history, &reserve)
        .saturating_add(scratch);
    let enough = required <= space.available_bytes;
    println!(
        "{}",
        serde_json::json!({
            "bucket":name, "versioned":history, "object_bytes":bytes, "scratch_bytes":scratch,
            "reserve_bytes":reserve.bytes, "space":space,
            "estimated_required_bytes":required, "sufficient":enough,
            "shortfall_bytes":required.saturating_sub(space.available_bytes)
        })
    );
    if !enough {
        return Err("insufficient free space for object publication".into());
    }
    Ok(())
}

pub fn report(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, key)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    bucket(&db, name)?;
    let usage = inventory(&db, name)?;
    let space = Space::read(&db)?;
    let reserve = Reserve::configured()?;
    let required = space.required(&usage, &reserve);
    let enough = required <= space.available_bytes;
    println!(
        "{}",
        serde_json::json!({
            "bucket":name,"reserve_bytes":reserve.bytes,"inventory":usage,"space":space,"estimated_required_bytes":required,
            "sufficient":enough,"shortfall_bytes":required.saturating_sub(space.available_bytes)
        })
    );
    if !enough {
        return Err("insufficient free space for versioning".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_budget_and_boundary() {
        let reserve = Reserve {
            bytes: 8 * MIB,
            ..Reserve::default()
        };
        let space = Space {
            available_bytes: 22 * MIB + 17,
            pending_growth_bytes: 17,
        };
        assert_eq!(space.body_required(2 * MIB, false, &reserve), 17 * MIB + 17);
        let exact = space.body_required(2 * MIB, true, &reserve);
        assert_eq!(exact, space.available_bytes);
        assert_eq!(space.body_required(u64::MAX, true, &reserve), u64::MAX);
        reserve.admit(&space, exact).unwrap();
        assert!(reserve.clone().admit(&space, exact + 1).is_err());
        assert_eq!(reserve.rejected(), 1);
    }

    #[test]
    fn estimates_include_checkpoint_and_round_up() {
        let space = Space {
            available_bytes: 0,
            pending_growth_bytes: 100,
        };
        let mut usage = Inventory {
            versioned: false,
            objects: 1,
            body_bytes: 1,
            copy_bytes: 1,
        };
        assert_eq!(
            space.required(&usage, &Reserve::default()),
            4 * 1024 * 1024 + 104
        );
        usage.copy_bytes = u64::MAX;
        assert_eq!(space.required(&usage, &Reserve::default()), u64::MAX);
        usage.versioned = true;
        assert_eq!(space.required(&usage, &Reserve::default()), 0);
    }
}
