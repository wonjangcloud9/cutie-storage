//! What a refused request leaves behind. A server may answer before it has read
//! the whole body. The rest then sits in front of the next request, so the
//! connection either gets rid of it or ends, and the client must learn which.
use hyper::{
    Response,
    body::{Body as _, Incoming},
    header::{CONNECTION, HeaderValue},
};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const SMALL: u64 = 64 * 1024;
const WAIT: Duration = Duration::from_millis(500);

/// Set once the connection ends with a body that nobody read.
pub type Unread = Arc<AtomicBool>;

#[derive(Default)]
struct State {
    unfinished: bool,
    // The client sends its body only when somebody asks for it.
    on_demand: bool,
    body: Option<Incoming>,
}

/// Follows one request body until the response is ready.
#[derive(Clone, Default)]
pub struct Leftover(Arc<Mutex<State>>);

impl Leftover {
    pub fn new(body: &Incoming, on_demand: bool) -> Self {
        Self(Arc::new(Mutex::new(State {
            unfinished: !body.is_end_stream(),
            on_demand,
            body: None,
        })))
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn asked(&self) {
        self.state().on_demand = false;
    }
    pub fn finished(&self) {
        self.state().unfinished = false;
    }
    /// Take back a body that its reader gave up.
    pub fn abandon(&self, body: Incoming) {
        let mut state = self.state();
        state.unfinished &= !body.is_end_stream();
        state.body = Some(body);
    }
    /// Read a short rest, or announce the end of the connection.
    pub async fn settle<B>(&self, response: &mut Response<B>, unread: &Unread) {
        let (unfinished, on_demand, body) = {
            let mut state = self.state();
            (state.unfinished, state.on_demand, state.body.take())
        };
        if !unfinished {
            return;
        }
        if let Some(body) = body.filter(|b| !on_demand && b.size_hint().lower() <= SMALL)
            && tokio::time::timeout(WAIT, skip(body)).await == Ok(true)
        {
            return;
        }
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        unread.store(true, Ordering::Relaxed);
    }
}

async fn skip(mut body: Incoming) -> bool {
    let mut left = SMALL;
    while !body.is_end_stream() {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            None => break,
            Some(Ok(frame)) => {
                let size = frame.data_ref().map_or(0, |data| data.len() as u64);
                let Some(rest) = left.checked_sub(size) else {
                    return false;
                };
                left = rest;
            }
            Some(Err(_)) => return false,
        }
    }
    true
}

/// Closing a socket with unread bytes resets it, and the client may lose the
/// response. So keep reading for a while until the client has closed its side.
pub struct Linger {
    unread: Unread,
    timers: Option<[Pin<Box<tokio::time::Sleep>>; 2]>,
}
impl Linger {
    const TOTAL: Duration = Duration::from_secs(30);
    const SILENT: Duration = Duration::from_secs(5);

    pub fn new(unread: Unread) -> Self {
        Self {
            unread,
            timers: None,
        }
    }
    /// Call it after the write side is shut. `Ready` means that it may close.
    pub fn poll<S: tokio::io::AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        use std::task::Poll;
        if !self.unread.load(Ordering::Relaxed) {
            return Poll::Ready(());
        }
        let [total, silent] = self.timers.get_or_insert_with(|| {
            [Self::TOTAL, Self::SILENT].map(|t| Box::pin(tokio::time::sleep(t)))
        });
        let mut waste = [0; 16 * 1024];
        // Let other tasks run while a quick client goes on sending.
        for _ in 0..16 {
            if total.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            let mut buffer = tokio::io::ReadBuf::new(&mut waste);
            match Pin::new(&mut *io).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => silent
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Self::SILENT),
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => return silent.as_mut().poll(cx),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
