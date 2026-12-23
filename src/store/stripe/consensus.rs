//! etcd v3 JSON gateway. Linearizable reads and revision-checked transactions.
//! The cluster owns election and persistent Raft state. No local fallback.
use super::endpoint::Endpoint;
use super::*;
use base64::Engine as _;
use serde_json::{Value, json};
use std::{
    env,
    io::{BufRead, BufReader},
    net::TcpStream,
    sync::atomic::{AtomicI64, AtomicUsize, Ordering},
    time::Instant,
};
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

const LIMIT: usize = 2 * 1024 * 1024;
const VALUE_LIMIT: usize = 768 * 1024;
// What callers may gather for one transaction, with room for descriptors.
pub(super) const BATCH: usize = VALUE_LIMIT - 64 * 1024;

mod gc;
pub(super) use gc::{Pin, Run, Turn};
pub(super) struct Cluster {
    pub(super) gc: bool,
    endpoints: Vec<Endpoint>,
    tls: Option<Arc<ClientConfig>>,
    next: AtomicUsize,
    prefix: String,
    // The revision of the marker. Zero until this gateway is attached.
    fence: AtomicI64,
    growth: Option<Growth>,
    // The binding of all nodes that this gateway knows.
    knows: String,
    lease: Mutex<Option<String>>,
    idle: Vec<Mutex<Vec<Idle>>>,
    shared: Mutex<Option<(Arc<Pin>, Instant)>>,
}
/// What a gateway needs to follow its cluster to more nodes.
struct Growth {
    key: Arc<LessSafeKey>,
    nodes: Arc<network::Nodes>,
    id: String,
}
trait Wire: Read + Write + Send {
    fn socket(&self) -> &TcpStream;
}
impl Wire for TcpStream {
    fn socket(&self) -> &TcpStream {
        self
    }
}
impl Wire for StreamOwned<ClientConnection, TcpStream> {
    fn socket(&self) -> &TcpStream {
        &self.sock
    }
}
/// A connection between requests. TLS setup would otherwise dominate every
/// small metadata call. The age limits follow address and certificate changes.
struct Idle {
    wire: Box<dyn Wire>,
    opened: Instant,
    used: Instant,
}
const IDLE: Duration = Duration::from_secs(10);
const AGE: Duration = Duration::from_secs(300);
const SPARE: usize = 64;
impl Idle {
    // Silence is the only valid state here. Pending bytes or a closed peer
    // mean that this connection cannot carry another request.
    fn alive(&self) -> bool {
        if self.used.elapsed() > IDLE || self.opened.elapsed() > AGE {
            return false;
        }
        let socket = self.wire.socket();
        let silent = socket.set_nonblocking(true).is_ok()
            && matches!(socket.peek(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        socket.set_nonblocking(false).is_ok() && silent
    }
}

// Requests on one connection never overlap. Bound headers, chunks and total
// decoded bytes, and never follow redirects or inherit proxy settings. The
// flag tells whether the response ended exactly where the next can start.
fn line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    reader.take(8192).read_line(&mut line)?;
    Ok(line.strip_suffix("\r\n").ok_or_else(invalid)?.to_owned())
}
fn response(wire: impl Read) -> io::Result<(Value, bool)> {
    let mut r = BufReader::new(wire.take((LIMIT + 65536) as u64));
    let status = line(&mut r)?;
    if !status.starts_with("HTTP/1.1 200 ") {
        return Err(io::Error::other("etcd request refused"));
    }
    let mut reuse = true;
    let mut chunked = false;
    let mut length = None;
    loop {
        let header = line(&mut r)?;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').ok_or_else(invalid)?;
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| invalid())?)
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.trim().eq_ignore_ascii_case("chunked")
        }
        if name.eq_ignore_ascii_case("connection") {
            reuse &= value.trim().eq_ignore_ascii_case("keep-alive")
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let n = usize::from_str_radix(&line(&mut r)?, 16).map_err(|_| invalid())?;
            if n == 0 {
                // A trailer would follow. None is expected, so do not reuse.
                reuse = reuse && line(&mut r)?.is_empty();
                break;
            }
            if n > LIMIT - body.len() {
                return Err(invalid());
            }
            let pos = body.len();
            body.resize(pos + n, 0);
            r.read_exact(&mut body[pos..])?;
            if !line(&mut r)?.is_empty() {
                return Err(invalid());
            }
        }
    } else {
        let n = length.filter(|n| *n <= LIMIT).ok_or_else(invalid)?;
        body.resize(n, 0);
        r.read_exact(&mut body)?;
    }
    let mut v: Value = serde_json::from_slice(&body)?;
    // Lease renewal is a streaming call, whose messages are wrapped.
    if v["result"].is_object() {
        v = v["result"].take();
    }
    if !v["header"]["cluster_id"].is_string() {
        return Err(invalid());
    }
    Ok((v, reuse && r.buffer().is_empty()))
}
impl Cluster {
    pub(super) fn configured() -> Result<Option<Self>, Failure> {
        let Some(config) = env::var_os("CUTIE_ETCD_ENDPOINTS") else {
            if env::var_os("CUTIE_ETCD_NAMESPACE").is_some() {
                return Err("missing etcd endpoints".into());
            }
            return Ok(None);
        };
        let raw: Vec<String> =
            serde_json::from_str(config.to_str().ok_or("invalid etcd endpoints")?)?;
        if !(3..=7).contains(&raw.len()) {
            return Err("expected 3 to 7 distinct etcd endpoints".into());
        }
        let secure = raw[0].starts_with("https://");
        let scheme = if secure { "https://" } else { "http://" };
        let mut endpoints = Vec::new();
        for item in raw {
            let addr: Endpoint = item
                .strip_prefix(scheme)
                .ok_or("inconsistent etcd scheme")?
                .to_owned()
                .try_into()?;
            if !secure && !addr.is_loopback() || endpoints.contains(&addr) {
                return Err("invalid etcd endpoint, non-loopback requires mTLS".into());
            }
            endpoints.push(addr);
        }
        let tls = if secure {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(env::var("CUTIE_ETCD_CA")?)? {
                roots.add(cert?)?;
            }
            let chain = CertificateDer::pem_file_iter(env::var("CUTIE_ETCD_CERT")?)?
                .collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(env::var("CUTIE_ETCD_KEY")?)?;
            Some(Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)?,
            ))
        } else {
            None
        };
        let ns = env::var("CUTIE_ETCD_NAMESPACE")?;
        if ns.is_empty()
            || ns.len() > 64
            || !ns
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err("invalid etcd namespace".into());
        }
        Ok(Some(Self {
            gc: env::var_os("CUTIE_STRIPE_GC_SECONDS").is_some(),
            idle: endpoints.iter().map(|_| Mutex::default()).collect(),
            endpoints,
            tls,
            fence: AtomicI64::new(0),
            growth: None,
            knows: String::new(),
            lease: Mutex::new(None),
            shared: Mutex::new(None),
            next: AtomicUsize::new(0),
            prefix: format!("/cutie/stripe-v1/{ns}/"),
        }))
    }
    fn open(&self, addr: &Endpoint) -> io::Result<Box<dyn Wire>> {
        let stream = addr.connect(Duration::from_millis(600))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        Ok(if let Some(tls) = &self.tls {
            let conn = ClientConnection::new(tls.clone(), addr.server_name()?)
                .map_err(io::Error::other)?;
            Box::new(StreamOwned::new(conn, stream))
        } else {
            Box::new(stream)
        })
    }
    fn spare(&self, idx: usize) -> Option<Idle> {
        let mut idle = self.idle[idx].lock().ok()?;
        while let Some(found) = idle.pop() {
            if found.alive() {
                return Some(found);
            }
        }
        None
    }
    fn post(&self, idx: usize, op: &str, data: &[u8], spare: Option<Idle>) -> io::Result<Value> {
        let addr = &self.endpoints[idx];
        // Lease renewal is a stream. It keeps a connection of its own.
        let keep = !op.starts_with("lease/");
        let (mut wire, opened) = match spare {
            Some(idle) => (idle.wire, idle.opened),
            None => (self.open(addr)?, Instant::now()),
        };
        let mode = if keep { "keep-alive" } else { "close" };
        // One write, so that no small packet waits for an acknowledgement.
        let mut request = format!(
            "POST /v3/{op} HTTP/1.1\r\nHost: {addr}\r\nConnection: {mode}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            data.len()
        )
        .into_bytes();
        request.extend_from_slice(data);
        wire.write_all(&request)?;
        wire.flush()?;
        let (value, reuse) = response(&mut wire)?;
        if keep
            && reuse
            && let Ok(mut idle) = self.idle[idx].lock()
            && idle.len() < SPARE
        {
            let used = Instant::now();
            idle.push(Idle { wire, opened, used });
        }
        Ok(value)
    }
    /// Leaves are only worth their garbage when a collector removes it.
    pub(super) fn inline_limit(&self) -> usize {
        if self.gc {
            table::INLINE
        } else {
            VALUE_LIMIT / 2 - 64 * 1024
        }
    }
    pub(super) fn prefix(&self) -> &str {
        &self.prefix
    }
    pub(super) fn request(&self, op: &str, v: Value) -> io::Result<Value> {
        Ok(self.request_once(op, v)?.0)
    }
    // The flag is true when the first attempt was answered. Otherwise an earlier
    // one may have been applied before its reply was lost.
    fn request_once(&self, op: &str, v: Value) -> io::Result<(Value, bool)> {
        let path = if op.contains('/') {
            op.to_owned()
        } else {
            format!("kv/{op}")
        };
        let data = serde_json::to_vec(&v)?;
        let start = self.next.load(Ordering::Relaxed);
        for i in 0..self.endpoints.len() {
            let idx = (start + i) % self.endpoints.len();
            let spare = (!path.starts_with("lease/"))
                .then(|| self.spare(idx))
                .flatten();
            let reused = spare.is_some();
            let mut first = i == 0;
            let mut reply = self.post(idx, &path, &data, spare);
            if reply.is_err() && reused {
                // The peer may have closed it meanwhile. Ask the same member
                // again, but treat the first request as possibly applied.
                first = false;
                reply = self.post(idx, &path, &data, None);
            }
            if let Ok(v) = reply {
                self.next.store(idx, Ordering::Relaxed);
                return Ok((v, first));
            }
        }
        Err(io::Error::other("no etcd quorum response"))
    }
    fn key(&self, name: &str) -> String {
        STANDARD.encode(format!("{}{}", self.prefix, digest(name.as_bytes())))
    }
    pub(super) fn read(&self, name: &str) -> io::Result<(i64, Vec<u8>)> {
        self.whole(self.read_raw(name)?)
    }
    /// Two records of the same moment, in one request. The second may be absent.
    pub(super) fn read_two(&self, first: &str, second: &str) -> io::Result<(Row, Option<Row>)> {
        let ranges: Vec<_> = [first, second]
            .iter()
            .map(|name| json!({"request_range":{"key":self.key(name),"serializable":false}}))
            .collect();
        let reply = self.fenced(json!(ranges))?;
        let of = |i: usize| &reply["responses"][i]["response_range"];
        let first = self.whole(row(of(0))?)?;
        // Tell a missing record from a reply that is not whole.
        let second = of(1);
        if !second["header"]["revision"].is_string() {
            return Err(invalid());
        }
        if second["kvs"].is_null() && second["count"].as_str().unwrap_or("0") == "0" {
            return Ok((first, None));
        }
        Ok((first, Some(self.whole(row(second)?)?)))
    }
    // Put a value together that was too large for one record.
    fn whole(&self, (rev, value): Row) -> io::Result<Row> {
        if !value.starts_with(b"CUTIE_SEGMENTS_1/") {
            return Ok((rev, value));
        }
        let (token, len, h): (String, usize, String) = serde_json::from_slice(&value[17..])?;
        if len > MAX_RECORD + 28 || len <= VALUE_LIMIT / 2 || token.len() != 32 {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(len);
        for i in 0..len.div_ceil(VALUE_LIMIT / 2) {
            let (_, chunk) = self.read_raw(&format!("segment/{token}/{i}"))?;
            if chunk.len() != (len - bytes.len()).min(VALUE_LIMIT / 2) {
                return Err(invalid());
            }
            bytes.extend(chunk);
        }
        if digest(&bytes) != h {
            return Err(invalid());
        }
        Ok((rev, bytes))
    }
    /// Read under the topology that this gateway knows.
    fn fenced(&self, ranges: Value) -> io::Result<Value> {
        loop {
            let used = self.fence();
            let compare: Vec<_> = used
                .iter()
                .map(|rev| json!({"key":self.key("id"),"target":"MOD","result":"EQUAL","mod_revision":rev.to_string()}))
                .collect();
            let reply = self.request("txn", json!({"compare":compare,"success":ranges}))?;
            if reply["succeeded"] == true {
                return Ok(reply);
            }
            if !self.grown(used) {
                return Err(io::Error::other("gateway configuration is stale"));
            }
        }
    }
    fn read_raw(&self, name: &str) -> io::Result<(i64, Vec<u8>)> {
        let range = json!({"key":self.key(name),"serializable":false});
        let v = if self.fence().is_some() {
            let mut reply = self.fenced(json!([{"request_range":range}]))?;
            reply["responses"][0]["response_range"].take()
        } else {
            self.request("range", range)?
        };
        // An absent STS catalog is valid before the first issuance. Never
        // treat a malformed response or a missing segment as an empty store.
        if matches!(name, super::sessions::NAME | super::iam::NAME)
            && v["header"]["revision"].is_string()
            && v["kvs"].is_null()
            && v["count"].as_str().unwrap_or("0") == "0"
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        row(&v)
    }
    // Every retry retains the original comparisons. A lost acknowledgement
    // can yield a conflict but can never reapply a mutation to newer state.
    pub(super) fn commit(
        &self,
        checks: &[(&str, i64)],
        writes: &[(&str, Option<&[u8]>)],
    ) -> io::Result<()> {
        self.commit_with(checks, writes, Vec::new())
    }
    pub(super) fn commit_with(
        &self,
        checks: &[(&str, i64)],
        writes: &[(&str, Option<&[u8]>)],
        extra: Vec<Value>,
    ) -> io::Result<()> {
        let compare = checks.iter().map(|(name,rev)|json!({"key":self.key(name),"target":"MOD","result":"EQUAL","mod_revision":rev.to_string()})).collect();
        self.transact(compare, self.operations(writes, extra)?)
    }
    /// What a transaction has to do for these writes.
    pub(super) fn operations(
        &self,
        writes: &[(&str, Option<&[u8]>)],
        mut success: Vec<Value>,
    ) -> io::Result<Vec<Value>> {
        let mut total = 0;
        for (name, bytes) in writes {
            if self.gc
                && bytes.is_some()
                && (name.starts_with("part-") || name.starts_with("segment/"))
            {
                success.push(json!({"request_put":{"key":self.gc_key(&format!("index/{name}")),"value":"MQ=="}}));
            }
            let key = self.key(name);
            success.push(match bytes {
                Some(data) => {
                    // Large authenticated records use immutable segments. Only a small root
                    // switches in the CAS. A failed writer cannot change another reader's view.
                    let descriptor;
                    let data = if data.len() > VALUE_LIMIT / 2 {
                        let token = id()?;
                        for (i, piece) in data.chunks(VALUE_LIMIT / 2).enumerate() {
                            let key = format!("segment/{token}/{i}");
                            self.commit(&[(&key, 0)], &[(&key, Some(piece))])?;
                        }
                        descriptor = [
                            b"CUTIE_SEGMENTS_1/".as_slice(),
                            &serde_json::to_vec(&(token, data.len(), digest(data)))?,
                        ]
                        .concat();
                        descriptor.as_slice()
                    } else {
                        *data
                    };
                    total += data.len();
                    if total > VALUE_LIMIT {
                        return Err(io::Error::other("etcd catalog transaction exceeds 768 KiB"));
                    }
                    json!({"request_put":{"key":key,"value":STANDARD.encode(data)}})
                }
                None => json!({"request_delete_range":{"key":key}}),
            });
        }
        Ok(success)
    }
    // Adds the topology fence and the reclamation guard to every mutation.
    pub(super) fn transact(&self, compare: Vec<Value>, success: Vec<Value>) -> io::Result<()> {
        loop {
            let used = self.fence();
            match self.attempt(used, compare.clone(), &success) {
                // Nothing was written, so it may be sent again.
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy && self.grown(used) => {}
                result => return result,
            }
        }
    }
    fn attempt(
        &self,
        fence: Option<i64>,
        mut compare: Vec<Value>,
        success: &[Value],
    ) -> io::Result<()> {
        if let Some(rev) = fence {
            compare.push(json!({"key":self.key("id"),"target":"MOD","result":"EQUAL","mod_revision":rev.to_string()}));
        }
        if self.gc && fence.is_some() {
            self.guard_commit(&mut compare)?;
        }
        let mut pins = Vec::new();
        if self.gc
            && fence.is_some()
            && let Some(mine) = Self::held_pin()
        {
            pins.push(mine);
            pins.extend(group::others());
        }
        let look: Vec<_> = pins
            .iter()
            .map(|(key, _)| json!({"request_range":{"key":key,"keys_only":true}}))
            .collect();
        let (v, certain) = self.request_once(
            "txn",
            json!({"compare":compare,"success":success,"failure":look}),
        )?;
        if v["succeeded"] != true {
            let mut lost = false;
            for (i, (key, _)) in pins.iter().enumerate() {
                if v["responses"][i]["response_range"]["kvs"][0].is_null() {
                    self.forget(key);
                    lost = true;
                }
            }
            if lost {
                return Err(io::Error::other(LOST_PIN));
            }
            // Only a definite loss may be retried by the caller. After a lost
            // reply this conflict can be our own, already published write.
            return Err(io::Error::new(
                if certain {
                    io::ErrorKind::ResourceBusy
                } else {
                    io::ErrorKind::AlreadyExists
                },
                "catalog revision changed",
            ));
        }
        Ok(())
    }
    /// The generation that a marker names, and whether it was written for all
    /// nodes of a cluster that grows.
    pub(super) fn identify(
        &self,
        key: &LessSafeKey,
        nodes: &network::Nodes,
        marker: &[u8],
    ) -> io::Result<(String, bool)> {
        for wide in [false, true] {
            if wide && !nodes.grows() {
                break;
            }
            if let Ok(id) = unseal(key, &self.binding(nodes, wide), marker.to_vec()) {
                return Ok((String::from_utf8(id).map_err(|_| invalid())?, wide));
            }
        }
        Err(invalid())
    }
    /// Bind this gateway to the marker in etcd. `local` is its own copy, which
    /// may be older only if the same cluster has grown to the nodes known here.
    pub(super) fn attach(
        &mut self,
        key: &Arc<LessSafeKey>,
        nodes: &Arc<network::Nodes>,
        local: &Path,
    ) -> io::Result<String> {
        let mine = read(local, 128)?;
        let (rev, marker) = self.read("id")?;
        let (id, wide) = self.identify(key, nodes, &marker)?;
        if marker != mine {
            let same = |n: &network::Nodes| {
                self.identify(key, n, &mine)
                    .is_ok_and(|(mine, wide)| mine == id && !wide)
            };
            if !same(nodes) && !(1..4).any(|n| nodes.before(n).is_ok_and(|n| same(&n))) {
                return Err(invalid());
            }
            atomic(local, &marker)?;
        }
        if wide {
            nodes.widen();
        } else if nodes.grows() {
            self.growth = Some(Growth {
                key: key.clone(),
                nodes: nodes.clone(),
                id: id.clone(),
            });
        }
        self.knows = self.binding(nodes, true);
        self.fence.store(rev, Ordering::Release);
        Ok(id)
    }
    fn fence(&self) -> Option<i64> {
        Some(self.fence.load(Ordering::Acquire)).filter(|rev| *rev > 0)
    }
    /// Whether the cluster has grown since `used` was the fence. Then a request
    /// that etcd refused because of it may be sent again. Any other change of
    /// the marker keeps this gateway out.
    fn grown(&self, used: Option<i64>) -> bool {
        let Some(growth) = &self.growth else {
            return false;
        };
        if self.fence() != used {
            return true;
        }
        let range = json!({"key":self.key("id"),"serializable":false});
        let Ok((rev, marker)) = self.request("range", range).and_then(|v| row(&v)) else {
            return false;
        };
        if Some(rev) == used {
            return false;
        }
        match self.identify(&growth.key, &growth.nodes, &marker) {
            Ok((id, true)) if id == growth.id => {
                // Pages go to the new nodes before anything is committed.
                growth.nodes.widen();
                self.fence.store(rev, Ordering::Release);
                println!("The cluster has grown, new data uses all shard nodes");
                true
            }
            _ => false,
        }
    }
    /// Let the cluster use all nodes. Gateways that know them follow by
    /// themselves. This waits for others to end, and keeps out any that is left.
    /// False if the cluster uses them already.
    pub(super) fn expand(&self, key: &LessSafeKey, root: &Path) -> Result<bool, Failure> {
        let mut nodes = network::Nodes::configured()?.ok_or("expansion requires network nodes")?;
        let (rev, marker) = self.read("id")?;
        if !nodes.grows() {
            if self.identify(key, &nodes, &marker).is_ok() {
                return Ok(false);
            }
            // Only the final list is given. Find what the cluster uses so far.
            nodes = (1..4)
                .filter_map(|n| nodes.before(n).ok())
                .find(|n| n.grows() && self.identify(key, n, &marker).is_ok())
                .ok_or("the cluster uses other nodes or keys")?;
        }
        let (id, wide) = self
            .identify(key, &nodes, &marker)
            .map_err(|_| "the cluster uses other nodes or keys")?;
        if wide {
            return Ok(false);
        }
        let ready = nodes.disks(&id).len();
        if ready != nodes.count() {
            return Err(format!(
                "only {ready} of {} shard nodes answer, nothing was changed",
                nodes.count()
            )
            .into());
        }
        let target = self.binding(&nodes, true);
        let wait = pace::setting("CUTIE_EXPAND_WAIT_SECONDS", 240, 0..=86_400)?;
        let begin = Instant::now();
        loop {
            let others = self.strangers(&target)?;
            if others == 0 || wait == 0 {
                break;
            }
            if begin.elapsed() > Duration::from_secs(wait as u64) {
                return Err(format!(
                    "{others} running gateways do not know the new nodes, nothing was changed"
                )
                .into());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let marker = seal(key, &target, id.into_bytes())?;
        self.commit(&[("id", rev)], &[("id", Some(&marker))])?;
        if root.join("stripe-v1").try_exists()? {
            atomic(&root.join("stripe-v1"), &marker)?;
        }
        Ok(true)
    }
    pub(super) fn binding(&self, nodes: &network::Nodes, wide: bool) -> String {
        format!(
            "{}{}{}",
            self.prefix,
            nodes.binding(wide),
            if self.gc { "/guarded-gc-v1" } else { "" }
        )
    }
}
/// The marker of this request expired, so what it stored may be gone. Nothing
/// is published by this attempt and the client can send the request again.
pub(in crate::store) const LOST_PIN: &str = "stripe request marker expired";
type Row = (i64, Vec<u8>);
// The revision and the value of the only record in a reply.
fn row(v: &Value) -> io::Result<Row> {
    let kv = &v["kvs"][0];
    let revision = kv["mod_revision"]
        .as_str()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    if revision <= 0 {
        return Err(invalid());
    }
    let bytes = STANDARD
        .decode(kv["value"].as_str().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    Ok((revision, bytes))
}
pub(super) fn conflict(e: io::Error) -> S3Error {
    if matches!(
        e.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::ResourceBusy
    ) {
        s3_error!(OperationAborted)
    } else {
        internal(e)
    }
}
