//! Background scrub. Re-reads stored bodies at a bounded rate and compares each
//! with its ETag and stored checksums, the same test as `--check-all`.
//!
//! With a security profile SQLCipher already authenticates every page it reads.
//! The scrub also finds damage in data nobody has read for a long time.
use super::bodies::{Body, Outcome, verify};
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const MIB: i64 = 1024 * 1024;
// One snapshot reads at most this much, so it never pins the WAL for long.
const SNAPSHOT_BYTES: i64 = 64 * MIB;
const SNAPSHOT_ROWS: usize = 256;
pub const TICK: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct State {
    // (history table, last row id checked, byte credit)
    cursor: Mutex<(bool, i64, i64)>,
    verified_bytes: AtomicU64,
    verified_bodies: AtomicU64,
    mismatches: AtomicU64,
    skipped: AtomicU64,
    passes: AtomicU64,
    last_pass: AtomicU64,
}

/// Bytes per minute; 0 turns the scrub off.
pub fn rate() -> Result<u64, String> {
    lifecycle::setting("CUTIE_SCRUB_MIB_PER_MINUTE", 256, 0..=1_048_576).map(|m| m << 20)
}

struct Batch {
    history: bool,
    last: i64,
    used: i64,
    done: bool,
}

fn batch(db: Reader, history: bool, after: i64, budget: i64, state: &State) -> S3Result<Batch> {
    let (sql, parts) = if history {
        (
            "SELECT seq,bucket,key,length(data),etag,crc32,sha256 FROM history
             WHERE etag IS NOT NULL AND seq>? ORDER BY seq LIMIT ?",
            "history_parts",
        )
    } else {
        (
            "SELECT objects.rowid,bucket,key,length(data),etag,crc32,sha256 FROM objects
             LEFT JOIN object_checksums USING(bucket,key) WHERE objects.rowid>?
             ORDER BY objects.rowid LIMIT ?",
            "object_parts",
        )
    };
    let has_parts = db.table_exists(None, parts).map_err(internal)?;
    let mut stmt = db.prepare(sql).map_err(internal)?;
    let mut rows = stmt
        .query(params![after, SNAPSHOT_ROWS as i64])
        .map_err(internal)?;
    let (mut last, mut used, mut seen) = (after, 0, 0);
    while let Some(row) = rows.next().map_err(internal)? {
        seen += 1;
        let bucket: String = row.get(1).map_err(internal)?;
        let body = Body {
            history,
            id: row.get(0).map_err(internal)?,
            key: row.get(2).map_err(internal)?,
            size: row.get::<_, i64>(3).map_err(internal)? as usize,
            etag: row.get(4).map_err(internal)?,
            crc: row.get(5).map_err(internal)?,
            sha: row.get(6).map_err(internal)?,
        };
        last = body.id;
        used += body.size as i64;
        match verify(&db, &bucket, has_parts, &body) {
            Ok(Outcome::Verified) => {
                state.verified_bodies.fetch_add(1, Relaxed);
                state.verified_bytes.fetch_add(body.size as u64, Relaxed);
            }
            Ok(Outcome::Mismatched) => {
                state.mismatches.fetch_add(1, Relaxed);
                let table = if history {
                    "history seq"
                } else {
                    "objects rowid"
                };
                eprintln!(
                    "scrub: stored body does not match its checksums: bucket {bucket}, key sha256 {:x}, {table} {}",
                    sha2::Sha256::digest(body.key.as_bytes()),
                    body.id
                );
            }
            Ok(Outcome::NoLayout) | Err(_) => {
                state.skipped.fetch_add(1, Relaxed);
            }
        }
        if used >= budget.min(SNAPSHOT_BYTES) {
            break;
        }
    }
    Ok(Batch {
        history,
        last,
        used,
        done: seen < SNAPSHOT_ROWS && used < budget.min(SNAPSHOT_BYTES),
    })
}

impl Store {
    /// One scrub step: spend the byte credit earned since the last tick.
    pub(crate) async fn scrub_tick(&self, per_tick: i64) -> S3Result<()> {
        let state = self.scrub.clone();
        {
            let mut c = state.cursor.lock().map_err(internal)?;
            // Credit carries over at most one tick, so a pause never causes a burst.
            c.2 = (c.2 + per_tick).min(per_tick * 2);
        }
        loop {
            let (history, after, credit) = *state.cursor.lock().map_err(internal)?;
            if credit <= 0 {
                return Ok(());
            }
            let s = state.clone();
            let b = self
                .snapshot(move |db| batch(db, history, after, credit, &s))
                .await?;
            let mut c = state.cursor.lock().map_err(internal)?;
            c.1 = b.last;
            c.2 -= b.used.max(1);
            if b.done {
                if b.history {
                    state.passes.fetch_add(1, Relaxed);
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    state.last_pass.store(now, Relaxed);
                    *c = (false, 0, c.2);
                    // A finished pass waits for the next tick.
                    return Ok(());
                }
                *c = (true, 0, c.2);
            }
        }
    }

    pub(super) fn scrub_metrics(&self, out: &mut String) {
        let s = &self.scrub;
        for (name, kind, help, value) in [
            (
                "cutie_scrub_verified_bytes_total",
                "counter",
                "Bytes the scrub re-read and matched.",
                s.verified_bytes.load(Relaxed),
            ),
            (
                "cutie_scrub_verified_bodies_total",
                "counter",
                "Bodies the scrub re-read and matched.",
                s.verified_bodies.load(Relaxed),
            ),
            (
                "cutie_scrub_mismatches_total",
                "counter",
                "Bodies whose bytes no longer match their ETag or checksums.",
                s.mismatches.load(Relaxed),
            ),
            (
                "cutie_scrub_skipped_total",
                "counter",
                "Bodies the scrub could not check, such as multipart objects without a stored part layout.",
                s.skipped.load(Relaxed),
            ),
            (
                "cutie_scrub_passes_total",
                "counter",
                "Completed scrub passes over every stored body.",
                s.passes.load(Relaxed),
            ),
            (
                "cutie_scrub_last_pass_timestamp_seconds",
                "gauge",
                "Unix time the last scrub pass completed; 0 before the first.",
                s.last_pass.load(Relaxed),
            ),
        ] {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rate_is_bounded() {
        assert_eq!(super::rate().unwrap(), 256 << 20);
    }
}
