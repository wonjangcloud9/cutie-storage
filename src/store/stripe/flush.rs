//! One directory sync for all files that were renamed before it began.
//!
//! A shard is durable once its file and its directory entry are. Under load
//! many shards arrive together, and one sync of the directory covers them all.
use super::*;
use std::sync::{Condvar, Mutex};

#[derive(Default)]
struct State {
    /// Syncs that began and that ended. They differ while one runs.
    begun: u64,
    ended: u64,
    /// The last sync that failed. Its files may be gone after a power loss, even
    /// if a later sync succeeds.
    failed: Option<(u64, io::ErrorKind)>,
}
#[derive(Default)]
pub(super) struct Flush {
    state: Mutex<State>,
    changed: Condvar,
}
impl Flush {
    /// Return after a call of `sync` that began after this one.
    pub(super) fn wait(&self, sync: impl Fn() -> io::Result<()>) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| invalid())?;
        // One that runs already may have missed our file.
        let mine = state.begun + 1;
        while state.ended < mine {
            if state.begun > state.ended {
                state = self.changed.wait(state).map_err(|_| invalid())?;
                continue;
            }
            state.begun += 1;
            let turn = state.begun;
            drop(state);
            let result = sync();
            state = self.state.lock().map_err(|_| invalid())?;
            state.ended = turn;
            if let Err(e) = &result {
                state.failed = Some((turn, e.kind()));
            }
            self.changed.notify_all();
            if turn == mine {
                return result;
            }
        }
        // Usually ours, but a slow thread may wake after the next one.
        match state.failed {
            Some((turn, kind)) if turn >= mine => Err(kind.into()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn waiting_writers_share_a_sync_that_began_after_them() {
        let flush = Flush::default();
        let (written, synced, calls) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        std::thread::scope(|scope| {
            for _ in 0..64 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        let mine = written.fetch_add(1, Ordering::SeqCst) + 1;
                        flush
                            .wait(|| {
                                let seen = written.load(Ordering::SeqCst);
                                std::thread::sleep(Duration::from_micros(200));
                                calls.fetch_add(1, Ordering::SeqCst);
                                synced.fetch_max(seen, Ordering::SeqCst);
                                Ok(())
                            })
                            .unwrap();
                        assert!(synced.load(Ordering::SeqCst) >= mine);
                    }
                });
            }
        });
        let calls = calls.load(Ordering::SeqCst);
        assert!(calls < 64 * 20 / 4, "{calls} syncs");
    }

    #[test]
    fn everyone_who_waited_for_a_failed_sync_learns_of_it() {
        let flush = Flush::default();
        let results: Vec<_> = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        flush.wait(|| {
                            std::thread::sleep(Duration::from_millis(5));
                            Err(io::ErrorKind::StorageFull.into())
                        })
                    })
                })
                .collect();
            tasks.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(results.iter().all(Result::is_err));
        assert!(flush.wait(|| Ok(())).is_ok());
    }
}
