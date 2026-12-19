//! Keep WAL durability at FULL. Large multipart commits can return their
//! result before passive checkpoint I/O, while retaining the one writer lock.
use super::*;
use rusqlite::Transaction;
use std::time::Instant;
use tokio::sync::oneshot;

const DEFER_BYTES: i64 = 32 * 1024 * 1024;

// A streaming GET pins one WAL snapshot. While any snapshot is pinned SQLite
// cannot restart the log, so overlapping downloads let it grow by every byte
// written. Above the limit the writer signals this channel. Each stream then
// releases its snapshot at once and resumes on the same row.
static PRESSURE: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(0).0);
static RETRY: Mutex<Option<Instant>> = Mutex::new(None);
const ROUNDS: usize = 4;
const ROUND: Duration = Duration::from_millis(100);
const BACKOFF: Duration = Duration::from_secs(2);
// rusqlite's default, restored after a restart attempt.
const BUSY: Duration = Duration::from_secs(5);

pub(super) fn pressure() -> tokio::sync::watch::Receiver<u64> {
    PRESSURE.subscribe()
}

fn configured_limit() -> Result<u64, String> {
    match std::env::var_os("CUTIE_WAL_MIB") {
        None => Ok(256),
        Some(raw) => raw
            .to_str()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| (16..=1024 * 1024).contains(n))
            .ok_or_else(|| "CUTIE_WAL_MIB must be an integer from 16 to 1048576".into()),
    }
}

pub fn validate_wal_limit() -> Result<(), String> {
    configured_limit().map(drop)
}

fn wal_limit() -> u64 {
    static LIMIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| configured_limit().unwrap_or(256) * 1024 * 1024)
}

// Called with the writer lock held and no open transaction, so no frame is
// appended while readers move. A restart needs every reader off the old log:
// the first signal lets the checkpoint copy every frame, the next one moves
// streams that resumed before it finished. Never wait inside SQLite's busy
// handler: a stream leaves only on a new signal. Give up after four rounds and
// retry later, because a long listing may still hold its snapshot.
pub(super) fn relieve(db: &Connection, wal: &std::path::Path) {
    let Ok(size) = std::fs::metadata(wal).map(|m| m.len()) else {
        return;
    };
    if size <= wal_limit() {
        return;
    }
    let Ok(mut retry) = RETRY.lock() else {
        return;
    };
    if retry.is_some_and(|at| Instant::now() < at) || db.busy_timeout(Duration::ZERO).is_err() {
        return;
    }
    let started = Instant::now();
    let restarted = (0..ROUNDS).any(|_| {
        PRESSURE.send_modify(|epoch| *epoch += 1);
        let until = Instant::now() + ROUND;
        loop {
            let busy = db.query_row("PRAGMA main.wal_checkpoint(RESTART)", [], |r| {
                r.get::<_, i64>(0)
            });
            if matches!(busy, Ok(0)) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    if let Err(e) = db.busy_timeout(BUSY) {
        eprintln!("busy timeout restore failed: {e}");
    }
    *retry = (!restarted).then(|| Instant::now() + BACKOFF);
    let waited = started.elapsed().as_millis();
    if !restarted {
        eprintln!(
            "WAL restart deferred at {} MiB: a reader still holds its snapshot",
            size / (1024 * 1024)
        );
    } else if waited >= 500 {
        eprintln!(
            "WAL restarted at {} MiB after {waited} ms",
            size / (1024 * 1024)
        );
    }
}

#[derive(Default)]
pub(super) struct Checkpoint {
    previous: Option<i64>,
}

impl Checkpoint {
    pub(super) fn commit(&mut self, tx: Transaction<'_>, bytes: i64) -> S3Result<()> {
        if bytes >= DEFER_BYTES {
            let previous: i64 = tx
                .pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))
                .map_err(internal)?;
            if previous > 0 {
                self.previous = Some(previous);
                set_pages(&tx, 0).map_err(internal)?;
            }
        }
        tx.commit().map_err(write_error)
    }
}

fn set_pages(db: &Connection, pages: i64) -> rusqlite::Result<()> {
    let actual: i64 =
        db.pragma_update_and_check(None, "wal_autocheckpoint", pages, |row| row.get(0))?;
    if actual != pages {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}

fn passive(db: &Connection) {
    #[cfg(test)]
    crate::recovery::pause_checkpoint();
    let start = std::time::Instant::now();
    let result = db.query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    });
    match result {
        Ok((busy, frames, copied)) => eprintln!(
            "multipart WAL checkpoint: busy={busy} frames={frames} checkpointed={copied} elapsed_ms={}",
            start.elapsed().as_millis()
        ),
        Err(e) => eprintln!("multipart WAL checkpoint failed after commit: {e}"),
    }
}

impl Store {
    // A cancelled client must not cancel maintenance or leave autocheckpoint off.
    // Never report an already committed transaction as failed because of a later
    // checkpoint. The next regular commit can retry an incomplete checkpoint.
    pub(super) async fn run_completion<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Connection, &mut Checkpoint) -> S3Result<T> + Send + 'static,
    ) -> S3Result<(T, bool)> {
        let writer = self.writer.clone();
        let wal = self.wal_path();
        let (send, receive) = oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let Ok(mut db) = writer.lock() else {
                let _ = send.send(Err(internal("writer unavailable")));
                return;
            };
            let mut checkpoint = Checkpoint::default();
            let result = operation(&mut db, &mut checkpoint);
            if let Some(previous) = checkpoint.previous
                && let Err(e) = set_pages(&db, previous)
            {
                eprintln!("WAL autocheckpoint restore failed: {e}");
            }
            let deferred = checkpoint.previous.is_some() && result.is_ok();
            let _ = send.send(result.map(|value| (value, deferred)));
            if deferred {
                passive(&db);
            }
            relieve(&db, &wal);
        });
        receive.await.map_err(internal)?
    }
}
