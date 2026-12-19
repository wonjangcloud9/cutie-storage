//! Optional Unix collector with either datagrams or one acknowledged event per stream.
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
pub struct Sink {
    path: Option<Arc<PathBuf>>,
    ack_ms: Option<u64>,
}

impl Sink {
    pub async fn new(path: Option<&Path>, ack_ms: Option<u64>) -> io::Result<Self> {
        if path.is_some_and(|p| !p.is_absolute()) {
            return Err(io::Error::other("audit_socket must be absolute"));
        }
        if ack_ms.is_some_and(|n| path.is_none() || !(1..=5000).contains(&n)) {
            return Err(io::Error::other(
                "audit_ack_timeout_ms requires audit_socket and 1 through 5000 ms",
            ));
        }
        let sink = Self {
            path: path.map(|p| Arc::new(p.to_owned())),
            ack_ms,
        };
        sink.send(json!({"event":"audit_start","time":now()}))
            .await?;
        Ok(sink)
    }

    async fn send(&self, record: Value) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            let bytes = serde_json::to_vec(&record)?;
            if let Some(ms) = self.ack_ms {
                return tokio::time::timeout(std::time::Duration::from_millis(ms), async {
                    use sha2::{Digest, Sha256};
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut conn = tokio::net::UnixStream::connect(path.as_ref()).await?;
                    conn.write_all(&bytes).await?;
                    conn.shutdown().await?;
                    let mut receipt = [0u8; 32];
                    conn.read_exact(&mut receipt).await?;
                    if receipt[..] != Sha256::digest(&bytes)[..] {
                        return Err(io::Error::other("incorrect audit receipt"));
                    }
                    Ok(())
                })
                .await?;
            }
            // Resolve the socket again after a collector restart. Never wait on a full queue.
            let socket = std::os::unix::net::UnixDatagram::unbound()?;
            socket.set_nonblocking(true)?;
            if socket.send_to(&bytes, path.as_ref())? != bytes.len() {
                return Err(io::Error::other("incomplete audit record"));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (path, record, self.ack_ms);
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
    result: RefCell<Option<Value>>,
    peer: Option<SocketAddr>,
    tls_group: Option<&'static str>,
    id: String,
    trace: Option<(String, String)>,
}

// Unique per process and ordered by time. Clients receive it as x-amz-request-id,
// so a support report can be matched to one audit record.
pub fn request_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!(
        "{}-{}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

impl Context {
    pub fn new(sink: Sink, peer: Option<SocketAddr>, tls_group: Option<&'static str>) -> Self {
        let id = request_id();
        Self {
            sink,
            request: RefCell::new(Value::Null),
            result: RefCell::new(None),
            peer,
            tls_group,
            id,
            trace: None,
        }
    }

    /// Adds the W3C trace and span ids to every record of this request.
    pub fn traced(mut self, trace_id: String, span_id: String) -> Self {
        self.trace = Some((trace_id, span_id));
        self
    }

    fn stamp_trace(&self, record: &mut Value) {
        if let Some((trace, span)) = &self.trace {
            record["trace_id"] = trace.as_str().into();
            record["span_id"] = span.as_str().into();
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn authenticated(&self, request: Value) -> impl Future<Output = io::Result<()>> + use<> {
        self.request.replace(request);
        let sink = self.sink.clone();
        let id = self.id.clone();
        let record = sink.path.as_ref().map(|_| {
            let mut record = json!({
                "event":"s3_authenticated","id":self.id,"time":now(),
                "peer":self.peer,"tls_group":self.tls_group,"request":*self.request.borrow()
            });
            self.stamp_trace(&mut record);
            record
        });
        async move {
            match record {
                Some(record) => sink.send(record).await.inspect_err(|_| {
                    eprintln!("audit request delivery failed: {id}");
                }),
                None => Ok(()),
            }
        }
    }

    pub fn issued_session(&self, fingerprint: String, expires_at: i64) {
        self.result.replace(Some(json!({
            "issued_access_key_sha256":fingerprint, "expires_at_unix":expires_at
        })));
    }

    pub fn metrics(&self, actor: &str) {
        self.result
            .replace(Some(json!({"operation":"ScrapeMetrics","actor":actor})));
    }

    pub fn multipart(&self, phases: Value, deferred: bool) {
        self.result.replace(Some(
            json!({"multipart_ms":phases, "checkpoint_deferred":deferred}),
        ));
    }

    pub fn batch(&self, count: usize, failed: usize, algorithm: &str) {
        // The collector pairs the immutable request with its authenticated event.
        self.result.replace(Some(json!({
            "delete_checksum": algorithm, "delete_count": count, "delete_errors": failed
        })));
    }

    pub fn response(&self, console: bool, status: u16) -> impl Future<Output = ()> + use<> {
        let mut record = json!({
            "event":if console {"console"} else {"s3"}, "id": self.id, "peer":self.peer,"tls_group":self.tls_group,
            "status":status, "time":now(), "request":self.request.take()
        });
        if let Some(result) = self.result.take() {
            record["result"] = result;
        }
        self.stamp_trace(&mut record);
        eprintln!("{record}");
        crate::audit_export::record(&record);
        let sink = self.sink.clone();
        let id = self.id.clone();
        async move {
            if sink.send(record).await.is_err() {
                eprintln!("audit response delivery failed: {id}");
            }
        }
    }
}
