//! Estimate incremental space for body writes and the initial history copy.
//! No credit for reusable database pages or WAL frames: neither is guaranteed.
pub(crate) mod replay;
use super::*;
use std::io;

const MIB: u64 = 1024 * 1024;

#[derive(Default)]
struct Active {
    throttled: u64,
    count: usize,
    bytes: u64,
}

// Keep the charge through the blocking transaction, even if the HTTP
// future is cancelled. No lock is held during network or database I/O.
pub(super) struct Ticket {
    active: Arc<Mutex<Active>>,
    charge: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(|err| err.into_inner());
        active.count -= 1;
        active.bytes -= self.charge;
    }
}

struct EvidenceUsage {
    versions: u64,
    markers: u64,
    bytes: u64,
}

impl EvidenceUsage {
    // Account for immutable versions even when they are no longer visible in
    // objects. Read the same history snapshot as the write transaction.
    fn read(db: &Connection, bucket: &str) -> S3Result<Self> {
        db.query_row(
            "SELECT count(*), count(*)-count(etag), coalesce(sum(length(data)),0) FROM history WHERE bucket=?",
            [bucket],
            |r| Ok(Self { versions: r.get::<_, i64>(0)? as u64, markers: r.get::<_, i64>(1)? as u64, bytes: r.get::<_, i64>(2)? as u64 }),
        ).map_err(internal)
    }

    fn fits(&self, limits: crate::security::EvidenceLimits, incoming: u64) -> bool {
        self.versions < limits.max_versions.get()
            && incoming <= limits.max_bytes.get().saturating_sub(self.bytes)
    }
}

/// Opt-in admission budget, not a filesystem quota. Never rely on pages
/// becoming reusable from an overwrite, an abort or a completed upload.
#[derive(Clone, Default)]
pub(crate) struct Reserve {
    pub bytes: u64,
    extra_slots: usize,
    active: Arc<Mutex<Active>>,
    rejected: Arc<std::sync::atomic::AtomicU64>,
    pub(super) rates: Arc<Mutex<capacity_rate::Rates>>,
    evidence_rejections: Arc<std::sync::atomic::AtomicU64>,
}

impl Reserve {
    pub(crate) fn configured() -> io::Result<Self> {
        let slots = match std::env::var_os("CUTIE_LARGE_WRITES") {
            None => 1,
            Some(v) => v
                .to_str()
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| (1..=4).contains(n))
                .ok_or_else(|| io::Error::other("CUTIE_LARGE_WRITES must be 1..4"))?,
        };
        let value = std::env::var_os("CUTIE_RESERVE_MIB").unwrap_or_else(|| "0".into());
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
        if slots > 1 && bytes == 0 {
            return Err(io::Error::other(
                "CUTIE_LARGE_WRITES above 1 requires positive CUTIE_RESERVE_MIB",
            ));
        }
        if bytes > 0 && !cfg!(unix) {
            return Err(io::Error::other("CUTIE_RESERVE_MIB requires Unix"));
        }
        Ok(Self {
            bytes,
            extra_slots: slots - 1,
            ..Self::default()
        })
    }

    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn admit_evidence(
        &self,
        db: &Connection,
        bucket: &str,
        limits: crate::security::EvidenceLimits,
        bytes: u64,
    ) -> S3Result<()> {
        if !EvidenceUsage::read(db, bucket)?.fits(limits, bytes) {
            self.evidence_rejections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(s3_error!(InvalidRequest, "Evidence bucket limit exceeded"));
        }
        Ok(())
    }

    pub(super) fn evidence_rejections(&self) -> u64 {
        self.evidence_rejections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn large_write_metrics(&self) -> String {
        let active = self.active.lock().unwrap_or_else(|err| err.into_inner());
        format!(
            concat!(
                "# TYPE cutie_large_write_limit gauge\ncutie_large_write_limit {}\n",
                "# TYPE cutie_large_writes_active gauge\ncutie_large_writes_active {}\n",
                "# TYPE cutie_large_write_budget_bytes gauge\ncutie_large_write_budget_bytes {}\n",
                "# TYPE cutie_large_write_throttled_total counter\ncutie_large_write_throttled_total {}\n"
            ),
            self.extra_slots + 1,
            active.count,
            active.bytes,
            active.throttled
        )
    }

    // A relay part is useful only if the staged upload can still be
    // assembled into a live object and a locked history version.
    pub(super) fn relay_part(
        &self,
        db: &Connection,
        part: u64,
        total: u64,
        own: Option<&Ticket>,
    ) -> S3Result<()> {
        if self.bytes == 0 {
            return Ok(());
        }
        let space = Space::read(db).map_err(internal)?;
        let cost = space
            .growth(part + 2 * total)
            .saturating_add(4 * MIB)
            .saturating_add(self.bytes);
        self.admit_except(&space, cost, own)
    }

    fn admit(&self, space: &Space, needed: u64) -> S3Result<()> {
        self.admit_except(space, needed, None)
    }

    fn admit_except(&self, space: &Space, needed: u64, own: Option<&Ticket>) -> S3Result<()> {
        let booked = self
            .active
            .lock()
            .map_err(|_| s3_error!(InternalError))?
            .bytes;
        let others = booked
            .checked_sub(own.map_or(0, |t| t.charge))
            .ok_or_else(|| s3_error!(InternalError))?;
        self.check_space(space, needed.saturating_add(others))
    }

    fn book(&self, space: &Space, charge: u64) -> S3Result<Ticket> {
        let mut active = self.active.lock().map_err(|_| s3_error!(InternalError))?;
        if active.count > self.extra_slots {
            active.throttled = active.throttled.saturating_add(1);
            return Err(s3_error!(SlowDown));
        }
        let combined = active
            .bytes
            .checked_add(charge)
            .ok_or_else(|| s3_error!(ServiceUnavailable))?;
        self.check_space(space, combined.saturating_add(self.bytes))?;
        active.count += 1;
        active.bytes = combined;
        Ok(Ticket {
            active: self.active.clone(),
            charge,
        })
    }

    fn check_space(&self, space: &Space, needed: u64) -> S3Result<()> {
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

    // Charge the entire estimate until publication. This can count bytes
    // already written twice, deliberately preferring an early retry to ENOSPC.
    pub(super) fn stage(
        &self,
        db: &Connection,
        destination: Option<&str>,
        bytes: u64,
        network: bool,
    ) -> S3Result<Ticket> {
        #[cfg(not(unix))]
        if self.bytes == 0 {
            return self.book(
                &Space {
                    available_bytes: u64::MAX,
                    pending_growth_bytes: 0,
                },
                0,
            );
        }
        let history = destination
            .map(|b| versions::enabled(db, b))
            .transpose()?
            .unwrap_or(false);
        let space = Space::read(db).map_err(internal)?;
        let scratch = if network {
            ingest::scratch_bytes(bytes)
        } else {
            0
        };
        let growth = if self.bytes == 0 {
            0
        } else {
            space
                .body_required(bytes, history, self)
                .saturating_sub(self.bytes)
        };
        self.book(&space, scratch.saturating_add(growth))
    }

    // Called inside the immediate write transaction after access checks.
    // Staged parts have no history copy until completion.
    pub(super) fn body(
        &self,
        db: &Connection,
        destination: Option<&str>,
        bytes: u64,
    ) -> S3Result<()> {
        self.publish(db, destination, bytes, None)
    }

    pub(super) fn publish(
        &self,
        db: &Connection,
        destination: Option<&str>,
        bytes: u64,
        own: Option<&Ticket>,
    ) -> S3Result<()> {
        if self.bytes == 0 {
            return Ok(());
        }
        let history = destination
            .map(|b| versions::enabled(db, b))
            .transpose()?
            .unwrap_or(false);
        let space = Space::read(db).map_err(internal)?;
        self.admit_except(&space, space.body_required(bytes, history, self), own)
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
pub(crate) fn available(path: &str) -> io::Result<u64> {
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
pub(crate) fn available(_: &str) -> io::Result<u64> {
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
    evidence: Option<crate::security::EvidencePublisher>,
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
    let slots = if scratch > 0 {
        reserve.extra_slots + 1
    } else {
        1
    };
    let parallel = required
        .saturating_sub(reserve.bytes)
        .saturating_mul(slots as u64)
        .saturating_add(reserve.bytes);
    let enough = required <= space.available_bytes;
    let mut report = serde_json::json!({
        "bucket":name, "versioned":history, "object_bytes":bytes, "scratch_bytes":scratch,
        "planned_writes":slots,"parallel_required_bytes":parallel,"parallel_sufficient":parallel<=space.available_bytes,
        "reserve_bytes":reserve.bytes, "space":space,
        "estimated_required_bytes":required, "sufficient":enough,
        "shortfall_bytes":required.saturating_sub(space.available_bytes)
    });
    if let Some(publisher) = evidence {
        versions::require_lock(&db, name)?;
        let usage = EvidenceUsage::read(&db, name)?;
        let fits = publisher.0.is_none_or(|limits| usage.fits(limits, bytes));
        report["evidence"] = serde_json::json!({
            "versions":usage.versions,"delete_markers":usage.markers,"body_bytes":usage.bytes,
            "max_versions":publisher.0.map(|l|l.max_versions.get()),
            "max_bytes":publisher.0.map(|l|l.max_bytes.get()),
            "remaining_versions":publisher.0.map(|l|l.max_versions.get().saturating_sub(usage.versions)),
            "remaining_bytes":publisher.0.map(|l|l.max_bytes.get().saturating_sub(usage.bytes)),
            "puts_per_minute":publisher.0.and_then(|l|l.puts_per_minute),
            "within_limits":fits
        });
        if let Some(days) = publisher.0.and_then(|l| l.max_retention_days) {
            report["evidence"]["max_retention_days"] = serde_json::json!(days.get());
        }
        report["sufficient"] = serde_json::json!(fits && enough);
        report["parallel_sufficient"] =
            serde_json::json!(fits && parallel <= space.available_bytes);
        if !fits {
            println!("{report}");
            return Err("evidence bucket limit exceeded".into());
        }
    }
    println!("{report}");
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
    fn charge_held_across_clones_until_drop() {
        let budget = Reserve {
            bytes: 10,
            extra_slots: 1,
            ..Reserve::default()
        };
        let space = Space {
            available_bytes: 110,
            pending_growth_bytes: 0,
        };
        let first = budget.book(&space, 70).unwrap();
        let other = budget.clone();
        assert!(other.book(&space, 31).is_err());
        let second = other.book(&space, 30).unwrap();
        assert!(budget.book(&space, 0).is_err());
        assert_eq!(budget.rejected(), 1);
        assert!(budget.admit(&space, 11).is_err());
        budget.admit_except(&space, 80, Some(&first)).unwrap();
        assert!(other.admit_except(&space, 41, Some(&second)).is_err());
        drop(first);
        let third = other.book(&space, 70).unwrap();
        drop((third, second));
        budget.admit(&space, 110).unwrap();
        assert!(other.book(&space, u64::MAX).is_err());
    }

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
