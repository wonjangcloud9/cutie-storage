//! Estimate incremental space for the initial version history copy.
//! No credit for reusable database pages or WAL frames: neither is guaranteed.
use super::*;
use std::io;

#[cfg(unix)]
fn available(path: &str) -> io::Result<u64> {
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
fn available(_: &str) -> io::Result<u64> {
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
    pub fn required(&self, bucket: &Inventory) -> u64 {
        if bucket.versioned {
            return 0;
        }
        // Budget one copy in the main DB and one in the WAL, with a 25% margin
        // on both for page layout and frame overhead plus 4 MiB for schema growth.
        let copy = bucket.copy_bytes;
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
pub(super) fn check(db: &Connection, b: &str) -> S3Result<()> {
    let usage = inventory(db, b).map_err(internal)?;
    let space = Space::read(db).map_err(internal)?;
    if space.required(&usage) > space.available_bytes {
        return Err(s3_error!(
            InvalidRequest,
            "Insufficient free space for versioning. Check the admin console."
        ));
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
    let required = space.required(&usage);
    let enough = required <= space.available_bytes;
    println!(
        "{}",
        serde_json::json!({
            "bucket":name,"inventory":usage,"space":space,"estimated_required_bytes":required,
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
        assert_eq!(space.required(&usage), 4 * 1024 * 1024 + 104);
        usage.copy_bytes = u64::MAX;
        assert_eq!(space.required(&usage), u64::MAX);
        usage.versioned = true;
        assert_eq!(space.required(&usage), 0);
    }
}
