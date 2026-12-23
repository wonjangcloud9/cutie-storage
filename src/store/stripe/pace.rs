//! How many pages a transfer keeps in memory at once.
//!
//! Several pages at a time hide the latency of the shard nodes, but only a
//! client that keeps up gains from them. With many slow clients they would fill
//! the memory of a gateway while its processor idles, which an autoscaler does
//! not see. So a download widens its window only while it waits for storage, and
//! all pages beyond the first of each transfer come from one shared budget.
use super::*;
use hyper::body::Bytes;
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

// A client that takes longer for one page does not need the next one early.
const SLOW: Duration = Duration::from_millis(100);
// What the HTTP layer gets at once. It may copy this.
const FRAME: usize = 256 * 1024;

type Task<'a> = std::thread::ScopedJoinHandle<'a, io::Result<Bytes>>;
type Sent = io::Result<(Bytes, Option<Extra>)>;

/// The two ends of one download. The client's end asks for every page and tells
/// how long it took for the last one, so the other end knows what to read early.
pub(super) fn download(limit: usize, until: disk::Until) -> (Feed, Download) {
    let (pages, received) = tokio::sync::mpsc::unbounded_channel();
    let (asks, asked) = std::sync::mpsc::channel();
    let feed = Feed {
        pages,
        asks: asked,
        asked: 0,
        started: 0,
        sent: 0,
        ahead: 1,
        limit,
    };
    let download = Download {
        pages: received,
        asks,
        page: Bytes::new(),
        place: None,
        since: None,
        _until: until,
    };
    (feed, download)
}

/// Reads pages in order, at most `ahead` before they are asked for.
pub(super) struct Feed {
    pages: tokio::sync::mpsc::UnboundedSender<Sent>,
    asks: std::sync::mpsc::Receiver<Duration>,
    asked: usize,
    started: usize,
    sent: usize,
    ahead: usize,
    limit: usize,
}
impl Feed {
    fn hear(&mut self, wait: bool) -> io::Result<()> {
        use std::sync::mpsc::TryRecvError;
        let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
        if wait {
            let spent = self.asks.recv().map_err(|_| gone())?;
            self.learn(spent);
        }
        loop {
            match self.asks.try_recv() {
                Ok(spent) => self.learn(spent),
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Err(gone()),
            }
        }
    }
    fn learn(&mut self, spent: Duration) {
        self.asked += 1;
        if spent > SLOW {
            self.ahead = 0;
        } else if self.ahead == 0 {
            self.ahead = 1;
        }
    }
    /// Wait until the next page may be read, and deliver finished ones.
    pub(super) fn admit(
        &mut self,
        tasks: &mut VecDeque<(Task, Option<Extra>)>,
    ) -> io::Result<Option<Extra>> {
        loop {
            self.hear(false)?;
            // A page that the client waits for needs no place in the budget.
            let extra = (self.started >= self.asked).then(Extra::take);
            if extra.is_none()
                || self.started < self.asked + self.ahead && matches!(extra, Some(Some(_)))
            {
                self.started += 1;
                return Ok(extra.flatten());
            }
            drop(extra);
            match tasks.pop_front() {
                Some(task) => self.deliver(task)?,
                None => self.hear(true)?,
            }
        }
    }
    pub(super) fn deliver(&mut self, (task, place): (Task, Option<Extra>)) -> io::Result<()> {
        let bytes = disk::joined(task)?;
        self.hear(false)?;
        if self.asked > self.sent && self.ahead > 0 {
            // The client had to wait.
            self.ahead = self.limit.min(self.ahead + 1);
        }
        self.sent += 1;
        self.pages
            .send(Ok((bytes, place)))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    pub(super) fn fail(&self, error: io::Error) {
        // Nobody listens to it when the client is gone.
        let _ = self.pages.send(Err(error));
    }
}

/// The client's end.
pub(in crate::store) struct Download {
    pages: tokio::sync::mpsc::UnboundedReceiver<Sent>,
    asks: std::sync::mpsc::Sender<Duration>,
    page: Bytes,
    // The page keeps its place in the budget until it is sent.
    place: Option<Extra>,
    since: Option<Instant>,
    // A client that left needs no more pages.
    _until: disk::Until,
}
impl Download {
    pub(in crate::store) async fn next(&mut self) -> Option<io::Result<Bytes>> {
        if self.page.is_empty() {
            // Let go of the old page before another one is read.
            self.page = Bytes::new();
            self.place = None;
            let spent = self.since.map(|since| since.elapsed());
            let _ = self.asks.send(spent.unwrap_or_default());
            match self.pages.recv().await? {
                Ok((page, place)) => (self.page, self.place) = (page, place),
                Err(e) => return Some(Err(e)),
            }
            self.since = Some(Instant::now());
        }
        Some(Ok(self.page.split_to(FRAME.min(self.page.len()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Send `count` pages to a client that takes `pause` for each frame. Returns
    /// the most pages that were read but not yet asked for.
    fn transfer(count: usize, limit: usize, pause: Duration) -> usize {
        let (mut feed, mut download) = download(limit, disk::Until(disk::Patience::none()));
        let reader = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut got = Vec::new();
                while let Some(frame) = download.next().await {
                    got.extend_from_slice(&frame.unwrap());
                    std::thread::sleep(pause);
                }
                got
            })
        });
        let mut most = 0;
        std::thread::scope(|scope| {
            let mut tasks = VecDeque::new();
            for n in 0..count {
                let extra = feed.admit(&mut tasks).unwrap();
                if n > 2 {
                    most = most.max(feed.started - feed.asked.min(feed.started));
                }
                let task = scope.spawn(move || {
                    std::thread::sleep(Duration::from_millis(2));
                    Ok(Bytes::from(vec![n as u8; 3]))
                });
                tasks.push_back((task, extra));
            }
            tasks.into_iter().try_for_each(|t| feed.deliver(t)).unwrap();
        });
        drop(feed);
        let wanted: Vec<_> = (0..count).flat_map(|n| [n as u8; 3]).collect();
        assert_eq!(reader.join().unwrap(), wanted);
        most
    }

    #[test]
    fn only_a_quick_client_gets_pages_early() {
        assert_eq!(transfer(6, 4, Duration::from_millis(130)), 0);
        assert!((2..=4).contains(&transfer(60, 4, Duration::ZERO)));
        assert!(transfer(20, 1, Duration::ZERO) <= 1);
    }

    #[test]
    fn a_client_that_leaves_ends_the_download() {
        let (mut feed, download) = download(4, disk::Until(disk::Patience::none()));
        drop(download);
        assert!(feed.admit(&mut VecDeque::new()).is_err());
    }

    #[test]
    fn extra_pages_come_back() {
        let held: Vec<_> = std::iter::from_fn(Extra::take).collect();
        assert!(held.len() > 32);
        drop(held);
        assert!(Extra::take().is_some());
    }
}
