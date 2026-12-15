//! Optional local collector. A successful datagram send is not a durability receipt.
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Sink(Option<Arc<PathBuf>>);

impl Sink {
    pub fn new(path: Option<&Path>) -> io::Result<Self> {
        if path.is_some_and(|p| !p.is_absolute()) {
            return Err(io::Error::other("audit_socket must be absolute"));
        }
        let sink = Self(path.map(|p| Arc::new(p.to_owned())));
        sink.send(&json!({"event":"audit_start","time":now()}))?;
        Ok(sink)
    }

    fn send(&self, record: &Value) -> io::Result<()> {
        let Some(path) = &self.0 else { return Ok(()) };
        #[cfg(unix)]
        {
            // Resolve the socket again after a collector restart. Never wait on a full queue.
            let socket = std::os::unix::net::UnixDatagram::unbound()?;
            socket.set_nonblocking(true)?;
            let bytes = serde_json::to_vec(record)?;
            if socket.send_to(&bytes, path.as_ref())? != bytes.len() {
                return Err(io::Error::other("incomplete audit record"));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (path, record);
            Err(io::Error::other("audit_socket requires Unix"))
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

tokio::task_local! {
    pub static CURRENT: Context;
}

pub struct Context {
    sink: Sink,
    request: RefCell<Value>,
    peer: Option<SocketAddr>,
    id: String,
}

impl Context {
    pub fn new(sink: Sink, peer: Option<SocketAddr>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = format!(
            "{}-{}-{}",
            now(),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        Self {
            sink,
            request: RefCell::new(Value::Null),
            peer,
            id,
        }
    }

    pub fn authenticated(&self, request: Value) -> io::Result<()> {
        self.request.replace(request);
        if self.sink.0.is_none() {
            return Ok(());
        }
        self.sink.send(&json!({
            "event":"s3_authenticated","id":self.id,"time":now(),
            "peer":self.peer,"request":*self.request.borrow()
        }))
    }

    pub fn response(&self, console: bool, status: u16) {
        let record = json!({
            "event":if console {"console"} else {"s3"}, "id": self.id, "peer":self.peer,
            "status":status, "time":now(), "request":self.request.take()
        });
        eprintln!("{record}");
        if self.sink.send(&record).is_err() {
            eprintln!("audit response delivery failed: {}", self.id);
        }
    }
}
