//! Keep WAL durability at FULL. Large multipart commits can return their
//! result before passive checkpoint I/O, while retaining the one writer lock.
use super::*;
use rusqlite::Transaction;
use tokio::sync::oneshot;

const DEFER_BYTES: i64 = 32 * 1024 * 1024;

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
        });
        receive.await.map_err(internal)?
    }
}
