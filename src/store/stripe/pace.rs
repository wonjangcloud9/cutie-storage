//! How many pages a transfer keeps in memory at once.
//!
//! Several pages at a time hide the latency of the shard nodes, but only a
//! client that keeps up gains from them. With many slow clients they would fill
//! the memory of a gateway while its processor idles, which an autoscaler does
//! not see. So a download widens its window only while it waits for storage, and
//! all pages beyond the first of each transfer come from one shared budget.
use super::*;
use std::{
    collections::VecDeque,
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

static LEFT: LazyLock<Result<AtomicUsize, String>> =
    LazyLock::new(|| setting("CUTIE_STRIPE_BUFFERS", 64, 0..=4096).map(AtomicUsize::new));

pub(super) fn setting(
    name: &str,
    default: usize,
    range: std::ops::RangeInclusive<usize>,
) -> Result<usize, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        value => value
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| range.contains(n))
            .ok_or_else(|| {
                let (low, high) = (range.start(), range.end());
                format!("{name} must be an integer from {low} to {high}")
            }),
    }
}

/// A page beyond the first of a transfer. Dropping it returns the place.
pub(super) struct Extra(());
impl Extra {
    pub(super) fn check() -> Result<(), String> {
        LEFT.as_ref().map(drop).map_err(Clone::clone)
    }
    pub(super) fn take() -> Option<Self> {
        let left = LEFT.as_ref().ok()?;
        left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .ok()
            .map(|_| Self(()))
    }
}
impl Drop for Extra {
    fn drop(&mut self) {
        if let Ok(left) = LEFT.as_ref() {
            left.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Wait until a transfer may start one more page. `finish` waits for its oldest.
/// The first page needs no place, so no transfer can stall another.
pub(super) fn admit<T, E>(
    tasks: &mut VecDeque<T>,
    window: impl Fn() -> usize,
    mut finish: impl FnMut(T) -> Result<(), E>,
) -> Result<Option<Extra>, E> {
    loop {
        if tasks.len() < window()
            && !tasks.is_empty()
            && let Some(extra) = Extra::take()
        {
            return Ok(Some(extra));
        }
        match tasks.pop_front() {
            Some(task) => finish(task)?,
            None => return Ok(None),
        }
    }
}

/// The window of one download.
pub(super) struct Pace {
    window: usize,
    limit: usize,
}
impl Pace {
    // A client that takes longer for one page does not need the next early.
    const SLOW: Duration = Duration::from_millis(100);

    pub(super) fn new(limit: usize) -> Self {
        Self {
            window: limit.min(2),
            limit,
        }
    }
    pub(super) fn window(&self) -> usize {
        self.window
    }
    /// Learn from one page: whether it was ready in time, and how long the
    /// client took to accept it.
    pub(super) fn learn(&mut self, ready: bool, sending: Instant) {
        if sending.elapsed() > Self::SLOW {
            self.window = 1;
        } else if !ready {
            self.window = self.limit.min(self.window + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_quick_client_gets_a_wide_window() {
        let mut pace = Pace::new(4);
        for _ in 0..5 {
            pace.learn(false, Instant::now());
        }
        assert_eq!(pace.window(), 4);
        pace.learn(true, Instant::now());
        assert_eq!(pace.window(), 4);
        let long_ago = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        pace.learn(false, long_ago);
        assert_eq!(pace.window(), 1);
        pace.learn(false, Instant::now());
        assert_eq!(pace.window(), 2);
        assert_eq!(Pace::new(1).window(), 1);
    }

    #[test]
    fn extra_pages_come_back() {
        let held: Vec<_> = std::iter::from_fn(Extra::take).collect();
        assert_eq!(held.len(), 64);
        drop(held);
        assert!(Extra::take().is_some());
    }
}
