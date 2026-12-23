//! Connection budgets and stall timers. Never bound a healthy transfer by
//! wall-clock time: every timer here measures a peer that stopped making
//! progress, so a slow link can finish a large object.
use crate::leftover::{Leftover, Linger, Unread};
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use std::{
    collections::HashMap,
    env,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Sleep,
};

fn number(
    name: &str,
    default: usize,
    range: std::ops::RangeInclusive<usize>,
) -> Result<usize, String> {
    let Some(raw) = env::var_os(name) else {
        return Ok(default);
    };
    raw.to_str()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| range.contains(n))
        .ok_or_else(|| {
            format!(
                "{name} must be an integer from {} to {}",
                range.start(),
                range.end()
            )
        })
}

#[derive(Clone)]
pub struct Limits {
    pub connections: usize,
    pub per_address: usize,
    pub reads: usize,
    pub writes: usize,
    pub control: usize,
    pub queue: Duration,
    pub idle: Duration,
    pub head: Duration,
    pub drain: Duration,
    pub age: Option<Duration>,
}

impl Limits {
    /// `stripe` engines store bodies page by page, so a slow upload costs little
    /// memory. The default engine keeps fewer, larger ones.
    pub fn configured(stripe: bool) -> Result<Self, String> {
        let connections = number("CUTIE_CONNECTIONS", 1024, 16..=65536)?;
        // One address can never take the last eighth, so a single misbehaving
        // client or proxy leaves room for health checks and other callers.
        let per_address = number(
            "CUTIE_CONNECTIONS_PER_ADDRESS",
            connections - connections / 8,
            1..=connections,
        )?;
        Ok(Self {
            connections,
            per_address,
            reads: number("CUTIE_READ_SLOTS", 64, 1..=4096)?,
            writes: number("CUTIE_WRITE_SLOTS", if stripe { 64 } else { 12 }, 1..=4096)?,
            control: number("CUTIE_CONTROL_SLOTS", 32, 1..=4096)?,
            queue: Duration::from_millis(number("CUTIE_QUEUE_MS", 1500, 0..=60_000)? as u64),
            idle: Duration::from_secs(number("CUTIE_IDLE_SECONDS", 60, 5..=3600)? as u64),
            head: Duration::from_secs(number("CUTIE_KEEPALIVE_SECONDS", 30, 1..=600)? as u64),
            // Time for transfers in progress to finish after SIGTERM.
            drain: Duration::from_secs(number("CUTIE_DRAIN_SECONDS", 8, 1..=3600)? as u64),
            // Clients reuse connections for hours. Unless they reconnect now and
            // then, gateways that an autoscaler adds receive no work from them.
            age: Some(number(
                "CUTIE_CONNECTION_SECONDS",
                if stripe { 120 } else { 0 },
                0..=86_400,
            )?)
            .filter(|n| *n > 0)
            .map(|n| Duration::from_secs(n as u64)),
        })
    }
}

/// How long one connection takes requests. Connections that opened together get
/// limits from 75% to 100% of `age`, so they do not all return at once.
pub fn lifetime(age: Duration) -> Duration {
    static OPENED: AtomicU32 = AtomicU32::new(0);
    // Steps of the golden ratio spread any number of neighbours evenly.
    let step = OPENED
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9e37_79b9);
    age.mul_f64(0.75 + 0.25 * f64::from(step) / f64::from(u32::MAX))
}

/// Wait briefly for a request slot. A burst queues; sustained overload still
/// receives 503 SlowDown so SDK backoff can spread the load.
pub async fn admit(pool: &Arc<Semaphore>, wait: Duration) -> Option<OwnedSemaphorePermit> {
    if let Ok(permit) = pool.clone().try_acquire_owned() {
        return Some(permit);
    }
    if wait.is_zero() {
        return None;
    }
    tokio::time::timeout(wait, pool.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

/// Count open sockets per peer address. Dropping the ticket returns the slot.
#[derive(Default, Clone)]
pub struct Peers(Arc<Mutex<HashMap<IpAddr, usize>>>);

pub struct Ticket(Peers, IpAddr);

impl Peers {
    pub fn enter(&self, address: IpAddr, limit: usize) -> Option<Ticket> {
        let mut open = self.0.lock().ok()?;
        let count = open.entry(address).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Ticket(self.clone(), address))
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Ok(mut open) = self.0.0.lock()
            && let Some(count) = open.get_mut(&self.1)
        {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.1);
            }
        }
    }
}

struct Stall(Duration, Option<Pin<Box<Sleep>>>);

impl Stall {
    fn progress(&mut self) {
        self.1 = None;
    }
    // Pending until the peer has made no progress for the whole limit.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        let limit = self.0;
        self.1
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)))
            .as_mut()
            .poll(cx)
            .is_ready()
    }
}

/// When a connection last carried bytes, in milliseconds since the first use.
#[derive(Clone, Default)]
pub struct Pulse(Arc<AtomicU64>);

impl Pulse {
    /// A client that was silent for so long is unlikely to send a request in
    /// the very moment in which its connection closes.
    const QUIET: u64 = 1000;

    fn now() -> u64 {
        static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
        START.elapsed().as_millis() as u64
    }
    fn beat(&self) {
        self.0.store(Self::now(), Ordering::Relaxed);
    }
    /// Only bytes count. hyper also flushes when there is nothing to send, each
    /// time it is polled, and that would keep a silent connection open.
    fn wrote(&self, poll: &Poll<io::Result<usize>>) {
        if matches!(poll, Poll::Ready(Ok(n)) if *n > 0) {
            self.beat();
        }
    }
    /// Wait until the connection has been silent for a while.
    pub async fn quiet(&self) {
        loop {
            let silent = Self::now().saturating_sub(self.0.load(Ordering::Relaxed));
            match Self::QUIET.checked_sub(silent) {
                Some(left) if left > 0 => tokio::time::sleep(Duration::from_millis(left)).await,
                _ => return,
            }
        }
    }
}

/// Close a socket whose peer accepts no response bytes for the idle limit.
/// Reads pass through: hyper bounds the request head and `Timed` bounds the body,
/// so a long server-side operation is never mistaken for a stalled client.
pub struct Idle<S> {
    io: S,
    stall: Stall,
    shut: bool,
    linger: Linger,
    pulse: Pulse,
}

impl<S> Idle<S> {
    pub fn new(io: S, limit: Duration, unread: Unread, pulse: Pulse) -> Self {
        pulse.beat();
        Self {
            pulse,
            io,
            stall: Stall(limit, None),
            shut: false,
            linger: Linger::new(unread),
        }
    }
    fn settle<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match poll {
            Poll::Pending if self.stall.expired(cx) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer stopped reading",
            ))),
            Poll::Pending => Poll::Pending,
            ready => {
                self.stall.progress();
                ready
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Idle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.pulse.beat();
        }
        poll
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Idle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.io).poll_write(cx, buf);
        self.pulse.wrote(&poll);
        self.settle(cx, poll)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.pulse.wrote(&poll);
        self.settle(cx, poll)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.io).poll_flush(cx);
        self.settle(cx, poll)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shut {
            let poll = Pin::new(&mut self.io).poll_shutdown(cx);
            std::task::ready!(self.settle(cx, poll))?;
            self.shut = true;
        }
        let this = &mut *self;
        this.linger.poll(&mut this.io, cx).map(Ok)
    }
}

/// Fail a request body whose sender is silent for the idle limit. The timer
/// runs only while a handler is waiting for the next frame.
pub struct Timed {
    // Taken only when it is dropped.
    body: Option<Incoming>,
    stall: Stall,
    leftover: Leftover,
}

impl Timed {
    pub fn new(body: Incoming, limit: Duration, leftover: Leftover) -> Self {
        Self {
            body: Some(body),
            stall: Stall(limit, None),
            leftover,
        }
    }
}

impl Drop for Timed {
    fn drop(&mut self) {
        if let Some(body) = self.body.take() {
            self.leftover.abandon(body);
        }
    }
}

impl HttpBody for Timed {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let Some(body) = &mut self.body else {
            return Poll::Ready(None);
        };
        let poll = Pin::new(body).poll_frame(cx);
        self.leftover.asked();
        match poll {
            Poll::Pending if self.stall.expired(cx) => Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request body stalled",
            )))),
            Poll::Pending => Poll::Pending,
            Poll::Ready(frame) => {
                self.stall.progress();
                if frame.is_none() || self.is_end_stream() {
                    self.leftover.finished();
                }
                Poll::Ready(frame.map(|f| f.map_err(io::Error::other)))
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(|b| b.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(SizeHint::new, |b| b.size_hint())
    }
}

/// Keep a request slot until the streamed response ends or its connection drops.
/// With keep-alive a connection outlives its requests, so the slot belongs to
/// the body and an idle socket holds none.
struct Guarded {
    body: s3s::Body,
    permit: Option<OwnedSemaphorePermit>,
}

impl HttpBody for Guarded {
    type Data = Bytes;
    type Error = s3s::StdError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let poll = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(poll, Poll::Ready(None | Some(Err(_)))) {
            self.permit = None;
        }
        poll
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A buffered response no longer uses storage, so its slot returns at once.
pub fn hold(response: &mut hyper::Response<s3s::Body>, permit: OwnedSemaphorePermit) {
    if response.body().bytes().is_some() {
        return;
    }
    let body = std::mem::take(response.body_mut());
    *response.body_mut() = s3s::Body::http_body_unsync(Guarded {
        body,
        permit: Some(permit),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn connections_that_open_together_end_apart() {
        let age = Duration::from_secs(100);
        let mut ends: Vec<_> = (0..16).map(|_| lifetime(age)).collect();
        ends.sort();
        assert!(ends[0] >= Duration::from_secs(75) && ends[15] <= age);
        assert!(ends[15] - ends[0] > Duration::from_secs(15));
        assert!(
            ends.windows(2)
                .all(|w| w[1] - w[0] < Duration::from_secs(6))
        );
    }

    #[test]
    fn one_address_cannot_take_every_slot() {
        let peers = Peers::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let first = peers.enter(a, 2).unwrap();
        let _second = peers.enter(a, 2).unwrap();
        assert!(peers.enter(a, 2).is_none());
        assert!(peers.enter(b, 2).is_some());
        drop(first);
        assert!(peers.enter(a, 2).is_some());
        assert_eq!(peers.0.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_request_takes_a_released_slot_or_gives_up() {
        let pool = Arc::new(Semaphore::new(1));
        let held = admit(&pool, Duration::ZERO).await.unwrap();
        assert!(admit(&pool, Duration::ZERO).await.is_none());
        assert!(admit(&pool, Duration::from_millis(50)).await.is_none());
        let waiting = tokio::spawn({
            let pool = pool.clone();
            async move { admit(&pool, Duration::from_secs(5)).await.is_some() }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(held);
        assert!(waiting.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_times_out_but_progress_resets_the_timer() {
        // A 64-byte pipe: the reader decides when the writer makes progress.
        let (near, mut far) = tokio::io::duplex(64);
        let mut io = Idle::new(
            near,
            Duration::from_secs(10),
            Unread::default(),
            Pulse::default(),
        );
        io.write_all(&[0; 64]).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut buf = [0; 64];
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(8)).await;
                tokio::io::AsyncReadExt::read_exact(&mut far, &mut buf)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(far);
        });
        // Three writes each wait 8 s, 24 s in total, and all succeed.
        for _ in 0..3 {
            io.write_all(&[1; 64]).await.unwrap();
        }
        // The peer now reads nothing: the fourth write fails after the limit.
        let before = tokio::time::Instant::now();
        let error = io.write_all(&[2; 64]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(before.elapsed(), Duration::from_secs(10));
        reader.abort();
    }
}
