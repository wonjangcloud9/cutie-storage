//! Local inspection of a bounded relay plan, with no listener or data mutation.
use super::*;
use crate::security::StagingLimits;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Read;

const PART: u64 = 8 * MIB;
const INPUT_LIMIT: u64 = 64 * 1024;

#[derive(Deserialize)]
struct Plan {
    scope: String,
    plan_sha256: String,
    batch: usize,
    saved_parts: u64,
    capacity: Batch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    bucket: String,
    put_mib: u64,
    // Null denotes a marker, while zero denotes an empty object.
    sizes: Vec<Option<u64>>,
    active_sha256: Option<String>,
    reconciled: bool,
}

#[derive(Default, serde::Serialize)]
struct Budget {
    versions: u64,
    markers: u64,
    body_bytes: u64,
    new_parts: u64,
    new_part_bytes: u64,
    largest_put: u64,
    largest_multipart: u64,
    scratch_bytes: u64,
}

impl Plan {
    fn budget(&self, name: &str) -> io::Result<Budget> {
        let invalid = || io::Error::other("invalid replay capacity plan");
        let batch = &self.capacity;
        if self.scope != "plan"
            || batch.bucket != name
            || !name.is_ascii()
            || !(32..=64).contains(&batch.put_mib)
            || self.plan_sha256.len() != 64
            || !self.plan_sha256.bytes().all(|v| v.is_ascii_hexdigit())
            || self.batch != batch.sizes.len() + usize::from(batch.reconciled)
            || (batch.active_sha256.is_some()
                && (batch.reconciled
                    || !batch
                        .sizes
                        .first()
                        .is_some_and(|n| n.is_some_and(|n| n > batch.put_mib * MIB))))
            || (self.saved_parts != 0 && batch.active_sha256.is_none())
            || self.batch > 1024
        {
            return Err(invalid());
        }
        let mut b = Budget::default();
        let mut saved = self.saved_parts;
        for (index, row) in batch.sizes.iter().enumerate() {
            let Some(n) = *row else {
                b.markers += 1;
                continue;
            };
            if n > MAX_BODY as u64 {
                return Err(invalid());
            }
            b.versions += 1;
            b.body_bytes += n;
            if n <= batch.put_mib * MIB {
                b.largest_put = b.largest_put.max(n);
                b.scratch_bytes = b.scratch_bytes.max(ingest::scratch_bytes(n));
            } else {
                let count = n.div_ceil(PART);
                if saved > count || (saved != 0 && index != 0) {
                    return Err(invalid());
                }
                b.largest_multipart = b.largest_multipart.max(n);
                b.new_parts += count - saved;
                b.new_part_bytes += n.saturating_sub(saved * PART);
                saved = 0;
            }
        }
        if saved != 0 {
            return Err(invalid());
        }
        Ok(b)
    }

    fn pin(&self) -> serde_json::Result<String> {
        let mut bytes = serde_json::to_vec(&(
            "cutie-replay-space-v1",
            &self.capacity.bucket,
            &self.plan_sha256,
            self.capacity.put_mib,
            self.saved_parts,
            &self.capacity.sizes,
            &self.capacity.active_sha256,
            self.capacity.reconciled,
        ))?;
        bytes.push(b'\n');
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

impl Budget {
    fn required(&self, space: &Space, reserve: &Reserve) -> u64 {
        // Both current and history can grow. Staged parts coexist with those
        // copies. Do not assume that deleted pages become reusable.
        let writes = self.versions + self.markers + self.new_parts;
        let copies = 2 * self.body_bytes + self.new_part_bytes;
        let growth = if writes == 0 {
            space.pending_growth_bytes
        } else {
            space.growth(copies).saturating_add((writes - 1) * 4 * MIB)
        };
        growth
            .saturating_add(self.scratch_bytes)
            .saturating_add(reserve.bytes)
    }
}

// These gates run after ownership checks inside the immediate write
// transaction. Bucket-wide accounting cannot be reset by obtaining new STS keys.
pub(crate) fn admit_upload(db: &Connection, bucket: &str, cap: StagingLimits) -> S3Result<()> {
    let held: i64 = db
        .query_row(
            "SELECT count(*) FROM uploads WHERE bucket=?",
            [bucket],
            |r| r.get(0),
        )
        .map_err(internal)?;
    // Includes the new session, still private to this transaction.
    if held > i64::from(cap.max_uploads.get()) {
        return Err(s3_error!(
            ServiceUnavailable,
            "Receiver staging limit reached"
        ));
    }
    Ok(())
}

pub(crate) fn admit_part(
    db: &Connection,
    bucket: &str,
    id: &str,
    number: i32,
    incoming: u64,
    cap: StagingLimits,
) -> S3Result<()> {
    let held: i64 = db
        .query_row(
            "SELECT coalesce(sum(length(p.data)),0) FROM uploads u
        JOIN upload_parts p ON u.id=p.upload WHERE u.bucket=? AND NOT (u.id=? AND p.number=?)",
            params![bucket, id, number],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if (held as u64).saturating_add(incoming) > cap.max_bytes.get() {
        return Err(s3_error!(
            ServiceUnavailable,
            "Receiver staging limit reached"
        ));
    }
    Ok(())
}

pub(crate) fn check(
    path: &std::path::Path,
    key: &crate::security::DbKey,
    profile: &crate::security::Profile,
    name: &str,
    put: usize,
    multipart: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > INPUT_LIMIT {
        return Err("plan exceeds 64 KiB".into());
    }
    let plan: Plan = serde_json::from_slice(&raw)?;
    let budget = plan.budget(name)?;
    let reserve = Reserve::configured()?;
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, Some(key))?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    versions::require_lock(&db, name)?;
    sealed_parts::check(&db, true)?;
    if !sealed_parts::bodies::enabled(&db)? || !sealed_parts::enabled(&db)? {
        return Err("encrypted bodies and parts required".into());
    }
    let default_lock:bool=db.query_row("SELECT mode IS NOT NULL OR days IS NOT NULL OR years IS NOT NULL FROM versioning WHERE bucket=?",[name],|r|r.get(0))?;
    if default_lock {
        return Err("receiver default retention conflicts with replay".into());
    }
    let (uploads, parts, bytes): (i64, i64, i64) = db.query_row(
        "SELECT count(distinct u.id), count(p.number), coalesce(sum(length(p.data)),0)
        FROM uploads u LEFT JOIN upload_parts p ON u.id=p.upload WHERE u.bucket=?",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let space = Space::read(&db)?;
    let required = budget.required(&space, &reserve);
    let active = if let Some(digest) = &plan.capacity.active_sha256 {
        let mut stmt = db.prepare("SELECT id FROM uploads WHERE bucket=?")?;
        let mut rows = stmt.query([name])?;
        let mut matched = None;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if format!("{:x}", Sha256::digest(id.as_bytes())) == *digest {
                matched = Some(id);
                break;
            }
        }
        let id = matched.ok_or("recorded upload is missing")?;
        let size: i64 = db.query_row(
            "SELECT coalesce(sum(length(data)),0) FROM upload_parts WHERE upload=?",
            [id],
            |r| r.get(0),
        )?;
        Some(u64::try_from(size)?)
    } else {
        None
    };
    let peak_bytes = u64::try_from(bytes)? - active.unwrap_or(0) + budget.largest_multipart;
    let peak_uploads =
        u64::try_from(uploads)? + u64::from(active.is_none() && budget.largest_multipart > 0);
    let staging_fits = budget.largest_multipart == 0
        || (profile.replica_multipart
            && profile.replica_staging_limits.is_none_or(|cap| {
                peak_uploads <= u64::from(cap.max_uploads.get())
                    && peak_bytes <= cap.max_bytes.get()
            }));
    let within = staging_fits
        && budget.largest_put <= put as u64
        && budget.largest_multipart <= multipart as u64;
    let enough = within && required <= space.available_bytes;
    let mut report = serde_json::json!({
        "bucket":name,"plan_sha256":plan.plan_sha256,"batch":budget,
        "staged":{"uploads":uploads,"parts":parts,"body_bytes":bytes},
        "staging_limits":profile.replica_staging_limits,"replica_multipart":profile.replica_multipart,
        "peak_uploads":peak_uploads,"peak_part_bytes":peak_bytes,"staging_sufficient":staging_fits,
        "put_limit_bytes":put,"multipart_limit_bytes":multipart,"within_limits":within,
        "space":space,"reserve_bytes":reserve.bytes,"estimated_required_bytes":required,
        "shortfall_bytes":required.saturating_sub(space.available_bytes),"sufficient":enough
    });
    if enough {
        report["capacity_sha256"] = plan.pin()?.into();
    }
    println!("{report}");
    if !enough {
        return Err("replay exceeds receiver limits or available storage".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_only_credits_recorded_parts() {
        let mut plan = Plan {
            scope: "plan".into(),
            plan_sha256: "a".repeat(64),
            batch: 4,
            saved_parts: 2,
            capacity: Batch {
                bucket: "safe".into(),
                put_mib: 32,
                active_sha256: Some("a".repeat(64)),
                reconciled: false,
                sizes: vec![Some(33 * MIB), Some(0), None, Some(9)],
            },
        };
        let b = plan.budget("safe").unwrap();
        assert_eq!(
            (b.versions, b.markers, b.new_parts, b.new_part_bytes),
            (3, 1, 3, 17 * MIB)
        );
        let space = Space {
            available_bytes: 0,
            pending_growth_bytes: 10,
        };
        assert_eq!(
            b.required(&space, &Reserve::default()),
            space.growth(83 * MIB + 18) + 24 * MIB
        );
        plan.saved_parts = 5;
        assert_eq!(plan.budget("safe").unwrap().new_part_bytes, 0);
        plan.saved_parts = 6;
        assert!(plan.budget("safe").is_err());
        plan.saved_parts = 0;
        plan.capacity.sizes[0] = Some(u64::MAX);
        assert!(plan.budget("safe").is_err());
    }
}
