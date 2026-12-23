//! Three shard roles, each served by an independent process. Gateways
//! authenticate requests before nodes allocate shard buffers. The node's
//! challenge prevents request replay and the gateway nonce prevents replay
//! of a previous durable acknowledgement, even by a fake challenge server.
use super::endpoint::Endpoint;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::HashMap,
    env,
    net::{SocketAddr, TcpStream},
    time::Instant,
};
const MAX: usize = (PAGE + 28) / 2;
const HEADER: usize = 1 + 32 + 32 + 32 + 4 + 32;
const ACK: usize = 4 + 32;
const TIME: Duration = Duration::from_secs(6);
const PREFIX: &[u8] = b"cutie/stripe-node/v1";

// A read asks for parity once a data shard is this late, and then leaves the
// late role alone for a while. Two good shards always end the wait.
const HEDGE: Duration = Duration::from_millis(100);
const AVOID: Duration = Duration::from_secs(5);

// A node keeps an authenticated connection a while longer than gateways do,
// so a gateway rarely picks one that is just being closed.
const KEEP: Duration = Duration::from_secs(20);
const REUSE: Duration = Duration::from_secs(10);
const DISK: &str = "stripe-disk";
const IDLE_NODE: usize = 256;
const IDLE_GATEWAY: usize = 16;

#[derive(Clone, Copy)]
enum Op {
    Page,
    Reclaim,
    Disk,
}
pub(super) struct Nodes {
    addresses: [Vec<Endpoint>; 3],
    // How many of them hold new pages until the cluster has grown.
    own: [usize; 3],
    wide: AtomicBool,
    /// Whether the scan removes copies from the nodes that no longer need them.
    pub(super) tidying: AtomicBool,
    key: hmac::Key,
    idle: Mutex<HashMap<Endpoint, Vec<(TcpStream, Instant)>>>,
    late: Mutex<[Option<Instant>; 3]>,
}
/// Bytes with their SHA-256. The hash is computed once, where they arrive, and
/// then serves every comparison.
pub(super) struct Hashed {
    pub(super) bytes: Vec<u8>,
    hash: [u8; 32],
}
impl Hashed {
    pub(super) fn new(bytes: Vec<u8>) -> Self {
        let hash = Sha256::digest(&bytes).into();
        Self { bytes, hash }
    }
    /// Compare with the expected size and hexadecimal hash.
    pub(super) fn is(&self, len: usize, hash: &str) -> bool {
        self.bytes.len() == len && raw_hash(hash).is_ok_and(|h| h == self.hash)
    }
}
fn raw_hash(hex: &str) -> io::Result<[u8; 32]> {
    let mut out = [0; 32];
    // Only lower case digits, exactly as they are written.
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid());
    }
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *byte = digit(pair[0]) << 4 | digit(pair[1]);
    }
    Ok(out)
}
/// A shard to store and its hexadecimal hash.
pub(super) type Copy<'a> = (&'a [u8], &'a str);
/// A shard and whether it came from another address than the first choice.
pub(super) type Shard = io::Result<(Hashed, bool)>;

// Writing a copy to a peer that does not answer would only cost more time.
fn unreachable(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionRefused
            | ConnectionReset
            | TimedOut
            | WouldBlock
            | HostUnreachable
            | NetworkUnreachable
            | NotFound
    )
}
fn key() -> Result<hmac::Key, Failure> {
    let p =
        PathBuf::from(env::var_os("CUTIE_NODE_KEY_FILE").ok_or("CUTIE_NODE_KEY_FILE required")?);
    if !p.is_absolute() {
        return Err("absolute node key path required".into());
    }
    let bytes = zeroize::Zeroizing::new(read(&p, 32)?);
    if bytes.len() != 32 {
        return Err("32 byte node key required".into());
    }
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
}
fn transcript(role: u8, index: usize, challenge: &[u8], header: &[u8], ack: &[u8]) -> Vec<u8> {
    [PREFIX, &[role, index as u8], challenge, header, ack].concat()
}
fn size(bytes: &[u8]) -> io::Result<usize> {
    let n = u32::from_be_bytes(bytes.try_into().map_err(|_| invalid())?) as usize;
    if n > MAX {
        return Err(invalid());
    }
    Ok(n)
}
struct Peer {
    socket: TcpStream,
    until: Instant,
}
impl Peer {
    fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nodelay(true)?;
        Ok(Self {
            socket,
            until: Instant::now() + TIME,
        })
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
    fn send(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.socket.set_write_timeout(Some(self.remaining()?))?;
            let n = self.socket.write(data)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[n..];
        }
        Ok(())
    }
    fn get(&mut self, mut data: &mut [u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.socket.set_read_timeout(Some(self.remaining()?))?;
            let n = self.socket.read(data)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            data = &mut data[n..];
        }
        Ok(())
    }
    fn payload(&mut self, info: &[u8]) -> io::Result<Hashed> {
        let mut out = vec![0; size(&info[..4])?];
        self.get(&mut out)?;
        let out = Hashed::new(out);
        if out.hash[..] != info[4..] {
            return Err(invalid());
        }
        Ok(out)
    }
}
impl Nodes {
    pub(super) fn binding(&self, wide: bool) -> String {
        let mut data = PREFIX.to_vec();
        data.extend_from_slice(b"/topology/");
        for (i, pool) in self.addresses.iter().enumerate() {
            data.push(i as u8);
            for addr in &pool[..if wide { pool.len() } else { self.own[i] }] {
                data.extend_from_slice(addr.to_string().as_bytes());
                data.push(0xff);
            }
        }
        digest(hmac::sign(&self.key, &data).as_ref())
    }
    /// The nodes of this cluster. While it grows, `CUTIE_NEXT_STRIPE_NODES` also
    /// names the ones to come: they are searched, but get no new pages yet.
    pub(super) fn configured() -> Result<Option<Self>, Failure> {
        let Some(own) = Self::from_var("CUTIE_STRIPE_NODES")? else {
            return Ok(None);
        };
        let Some(mut next) = Self::from_var("CUTIE_NEXT_STRIPE_NODES")? else {
            return Ok(Some(own));
        };
        let known = own.addresses.iter().zip(&next.addresses);
        if own.addresses == next.addresses || !known.clone().all(|(old, new)| new.starts_with(old))
        {
            return Err("only appending nodes to existing shard pools is supported".into());
        }
        next.own = own.own;
        Ok(Some(next))
    }
    /// The same nodes, of which only the first `count` of each role are in use.
    pub(super) fn before(&self, count: usize) -> Result<Self, Failure> {
        Ok(Self {
            addresses: self.addresses.clone(),
            own: self.addresses.each_ref().map(|pool| count.min(pool.len())),
            wide: AtomicBool::new(false),
            tidying: AtomicBool::new(false),
            key: key()?,
            idle: Mutex::default(),
            late: Mutex::default(),
        })
    }
    pub(super) fn grows(&self) -> bool {
        self.addresses
            .iter()
            .zip(self.own)
            .any(|(pool, own)| pool.len() > own)
    }
    /// Use all nodes from now on.
    pub(super) fn widen(&self) {
        self.wide.store(true, Ordering::Release);
    }
    pub(super) fn count(&self) -> usize {
        self.addresses.iter().map(Vec::len).sum()
    }
    fn from_var(name: &str) -> Result<Option<Self>, Failure> {
        let Some(paths) = env::var_os(name) else {
            return Ok(None);
        };
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Pool {
            Single(Endpoint),
            Many(Vec<Endpoint>),
        }
        let pools: [Pool; 3] = serde_json::from_str(paths.to_str().ok_or("invalid stripe nodes")?)?;
        let addresses = pools.map(|pool| match pool {
            Pool::Single(a) => vec![a],
            Pool::Many(list) => list,
        });
        let mut distinct = BTreeSet::new();
        if addresses.iter().any(|v| !(1..=4).contains(&v.len()))
            || addresses.iter().flatten().any(|a| !distinct.insert(a))
        {
            return Err("three shard roles with 1..4 distinct node addresses each required".into());
        }
        Ok(Some(Self {
            own: addresses.each_ref().map(Vec::len),
            wide: AtomicBool::new(false),
            tidying: AtomicBool::new(false),
            addresses,
            key: key()?,
            idle: Mutex::default(),
            late: Mutex::default(),
        }))
    }
    // The page identifier is random. Rotate a role's pool by the first 32 bits.
    // While the cluster grows, some gateways already place pages on the new
    // nodes. Those come last here until this gateway has heard of it.
    fn pool(&self, i: usize, id: &str) -> io::Result<impl Iterator<Item = &Endpoint>> {
        let pool = &self.addresses[i];
        let used = if self.wide.load(Ordering::Acquire) {
            pool.len()
        } else {
            self.own[i]
        };
        let start = u32::from_str_radix(id.get(..8).ok_or_else(invalid)?, 16)
            .map_err(|_| invalid())? as usize;
        Ok((0..pool.len()).map(move |offset| {
            &pool[if offset < used {
                (start + offset) % used
            } else {
                offset
            }]
        }))
    }
    /// Send or fetch a shard. The flag tells that a shard was found on another
    /// node than the first of its pool, or was sent there because the first one
    /// is away. A node that refuses it, for example because its disk is full, is
    /// not away.
    pub(super) fn exchange(
        &self,
        i: usize,
        cluster: &str,
        id: &str,
        body: Option<Copy>,
        primary_only: bool,
    ) -> Shard {
        let mut error = invalid();
        let (mut moved, reading) = (false, body.is_none());
        let limit = if primary_only { 1 } else { usize::MAX };
        for addr in self.pool(i, id)?.take(limit) {
            match self.request(addr, i, cluster, id, body, Op::Page) {
                Ok(bytes) => return Ok((bytes, moved)),
                Err(e) => {
                    moved |= reading || e.kind() != io::ErrorKind::UnexpectedEof;
                    error = e
                }
            }
        }
        Err(error)
    }
    /// Remove the copies of a page that are not where it is looked for first.
    /// Call it only when all shards are there, and have been for a while: a
    /// reader may have asked the first node just before it got its copy.
    pub(super) fn tidy(&self, cluster: &str, id: &str) -> io::Result<()> {
        for i in 0..3 {
            for addr in self.pool(i, id)?.skip(1) {
                self.reclaim_from(addr, i, cluster, id)?;
            }
        }
        Ok(())
    }
    fn reclaim_from(&self, addr: &Endpoint, i: usize, cluster: &str, id: &str) -> io::Result<()> {
        let reply = self.request(addr, i, cluster, id, None, Op::Reclaim)?;
        if !reply.bytes.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }
    /// The binding of a cluster whose roles have several nodes in use.
    pub(super) fn spread(&self) -> Option<String> {
        let used = self.wide.load(Ordering::Acquire) || !self.grows();
        (used && self.addresses.iter().any(|pool| pool.len() > 1)).then(|| self.binding(true))
    }
    fn avoided(&self) -> Option<usize> {
        let late = self.late.lock().ok()?;
        let recent = |i: &usize| late[*i].is_some_and(|at| at.elapsed() < AVOID);
        // With several slow roles there is nothing better to ask.
        let mut roles = (0..3).filter(recent);
        roles.next().filter(|_| roles.next().is_none())
    }
    fn avoid(&self, i: usize) {
        if let Ok(mut late) = self.late.lock() {
            late[i] = Some(Instant::now());
        }
    }
    /// Two good shards of a page, as fast as the two quickest roles answer.
    /// None means not asked, too late or not reachable. An error is a copy
    /// that its node could not deliver intact.
    pub(super) fn fetch(
        self: &Arc<Self>,
        cluster: &str,
        page: &Page,
        len: usize,
    ) -> [Option<Shard>; 3] {
        let (tx, rx) = std::sync::mpsc::channel();
        let ask = |i: usize| {
            let (nodes, tx) = (self.clone(), tx.clone());
            let (cluster, id, hash) = (cluster.to_owned(), page.id.clone(), page.hashes[i].clone());
            // Not scoped: the read returns while a slow peer still answers.
            std::thread::spawn(move || {
                let result = nodes.exchange(i, &cluster, &id, None, false);
                let result = result.and_then(|(bytes, moved)| {
                    if bytes.is(len, &hash) {
                        Ok((bytes, moved))
                    } else {
                        Err(invalid())
                    }
                });
                let _ = tx.send((i, result));
            });
        };
        let mut order = [0, 1, 2];
        if let Some(i) = self.avoided().filter(|i| *i < 2) {
            order.swap(i, 2);
        }
        let mut found = [None, None, None];
        let mut waiting = vec![order[0], order[1]];
        waiting.iter().for_each(|i| ask(*i));
        let mut spare = Some(order[2]);
        let mut good = 0;
        while good < 2 && !waiting.is_empty() {
            let wait = if spare.is_some() { HEDGE } else { 4 * TIME };
            match rx.recv_timeout(wait) {
                Ok((i, result)) => {
                    waiting.retain(|w| *w != i);
                    match result {
                        Ok(shard) => {
                            good += 1;
                            found[i] = Some(Ok(shard));
                            continue;
                        }
                        Err(e) if unreachable(&e) => self.avoid(i),
                        Err(e) => found[i] = Some(Err(e)),
                    }
                }
                Err(_) if spare.is_some() => waiting.iter().for_each(|i| self.avoid(*i)),
                Err(_) => break,
            }
            if let Some(i) = spare.take() {
                waiting.push(i);
                ask(i);
            }
        }
        found
    }
    pub(super) fn reclaim(&self, cluster: &str, id: &str) -> io::Result<()> {
        for (i, pool) in self.addresses.iter().enumerate() {
            for addr in pool {
                self.reclaim_from(addr, i, cluster, id)?;
            }
        }
        Ok(())
    }
    /// The identity of the disk of every node that answers.
    pub(super) fn disks(&self, cluster: &str) -> BTreeMap<String, String> {
        let none = "0".repeat(32);
        let mut found = BTreeMap::new();
        for (i, pool) in self.addresses.iter().enumerate() {
            for addr in pool {
                if let Ok(disk) = self.request(addr, i, cluster, &none, None, Op::Disk) {
                    found.insert(addr.to_string(), digest(&disk.bytes));
                }
            }
        }
        found
    }
    fn idle(&self, address: &Endpoint) -> Option<TcpStream> {
        let mut idle = self.idle.lock().ok()?;
        let spare = idle.get_mut(address)?;
        // The newest is last. If it is too old, all are.
        let (socket, since) = spare.pop()?;
        if since.elapsed() < REUSE {
            return Some(socket);
        }
        spare.clear();
        None
    }
    fn keep(&self, address: &Endpoint, socket: TcpStream) {
        if let Ok(mut idle) = self.idle.lock() {
            let spare = idle.entry(address.clone()).or_default();
            spare.retain(|(_, since)| since.elapsed() < REUSE);
            if spare.len() < IDLE_GATEWAY {
                spare.push((socket, Instant::now()));
            }
        }
    }
    // Pages never change under their identifier, so any request may be sent
    // again. A node that stopped answering is not asked twice, though.
    fn request(
        &self,
        address: &Endpoint,
        i: usize,
        cluster: &str,
        id: &str,
        body: Option<Copy>,
        op: Op,
    ) -> io::Result<Hashed> {
        if let Some(socket) = self.idle(address) {
            match self.request_on(socket, address, i, cluster, id, body, op) {
                Ok(data) => return Ok(data),
                Err(e) => {
                    // The others are probably dead too.
                    if let Ok(mut idle) = self.idle.lock() {
                        idle.remove(address);
                    }
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) {
                        return Err(e);
                    }
                }
            }
        }
        let socket = address.connect(Duration::from_millis(800))?;
        self.request_on(socket, address, i, cluster, id, body, op)
    }
    #[allow(clippy::too_many_arguments)]
    fn request_on(
        &self,
        socket: TcpStream,
        address: &Endpoint,
        i: usize,
        cluster: &str,
        id: &str,
        body: Option<Copy>,
        op: Op,
    ) -> io::Result<Hashed> {
        let (bytes, hash) = match body {
            Some((bytes, hash)) => (bytes, raw_hash(hash)?),
            None => (&[][..], Sha256::digest([]).into()),
        };
        if cluster.len() != 32 || id.len() != 32 || bytes.len() > MAX {
            return Err(invalid());
        }
        let mut header = [0; HEADER];
        header[0] = match op {
            Op::Page => u8::from(body.is_some()),
            Op::Reclaim => 2,
            Op::Disk => 3,
        };
        header[1..33].copy_from_slice(cluster.as_bytes());
        header[33..65].copy_from_slice(id.as_bytes());
        header[65..97].copy_from_slice(&random::<32>()?);
        header[97..101].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        header[101..].copy_from_slice(&hash);
        let mut peer = Peer::new(socket)?;
        let mut challenge = [0; 32];
        peer.get(&mut challenge)?;
        let tag = hmac::sign(&self.key, &transcript(0, i, &challenge, &header, &[]));
        peer.send(&header)?;
        peer.send(tag.as_ref())?;
        peer.send(bytes)?;
        let mut ack = [0; ACK];
        let mut mac = [0; 32];
        peer.get(&mut ack)?;
        peer.get(&mut mac)?;
        hmac::verify(
            &self.key,
            &transcript(1, i, &challenge, &header, &ack),
            &mac,
        )
        .map_err(|_| invalid())?;
        if body.is_some() && size(&ack[..4])? != 0 {
            return Err(invalid());
        }
        let data = peer.payload(&ack)?;
        self.keep(address, peer.socket);
        Ok(data)
    }
}
struct Node {
    root: PathBuf,
    flush: flush::Flush,
    index: usize,
    key: hmac::Key,
}
impl Node {
    fn check_marker(&self) -> io::Result<()> {
        let bytes = read(&self.root.join("stripe-volume"), 32)?;
        hmac::verify(&self.key, &transcript(2, self.index, &[], &[], &[]), &bytes)
            .map_err(|_| invalid())
    }
    // Answer one request. The connection comes back with the challenge for the
    // next one, which the gateway finds waiting when it needs the connection.
    fn serve(
        &self,
        stream: TcpStream,
        challenge: Option<[u8; 32]>,
    ) -> io::Result<(TcpStream, [u8; 32])> {
        let mut peer = Peer::new(stream)?;
        let challenge = match challenge {
            Some(sent) => sent,
            None => {
                let fresh = random::<32>()?;
                peer.send(&fresh)?;
                fresh
            }
        };
        let mut header = [0; HEADER];
        let mut tag = [0; 32];
        peer.get(&mut header)?;
        peer.get(&mut tag)?;
        hmac::verify(
            &self.key,
            &transcript(0, self.index, &challenge, &header, &[]),
            &tag,
        )
        .map_err(|_| invalid())?;
        if !header[1..65].iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid());
        }
        let name = std::str::from_utf8(&header[1..65]).map_err(|_| invalid())?;
        let path = self.root.join(format!("{name}.shard"));
        let data = peer.payload(&header[97..])?.bytes;
        self.check_marker()?;
        let result = match header[0] {
            0 if data.is_empty() => read(&path, MAX)?,
            3 if data.is_empty() => read(&self.root.join(DISK), 32)?,
            2 if data.is_empty() && env::var_os("CUTIE_STRIPE_GC_SECONDS").is_some() => {
                match fs::remove_file(path) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
                self.flush.wait(|| sync(&self.root))?;
                self.check_marker()?;
                Vec::new()
            }
            1 if !data.is_empty() => {
                atomic_with(&path, &data, |dir| self.flush.wait(|| sync(dir)))?;
                self.check_marker()?;
                Vec::new()
            }
            _ => return Err(invalid()),
        };
        let mut ack = [0; ACK];
        ack[..4].copy_from_slice(&(result.len() as u32).to_be_bytes());
        ack[4..].copy_from_slice(&Sha256::digest(&result));
        let tag = hmac::sign(
            &self.key,
            &transcript(1, self.index, &challenge, &header, &ack),
        );
        peer.send(&ack)?;
        peer.send(tag.as_ref())?;
        peer.send(&result)?;
        let next = random::<32>()?;
        peer.send(&next)?;
        Ok((peer.socket, next))
    }
    /// Serve a connection until its gateway leaves it unused. Waiting between
    /// requests takes neither a slot nor a thread.
    async fn converse(
        self: Arc<Self>,
        socket: tokio::net::TcpStream,
        mut permit: tokio::sync::OwnedSemaphorePermit,
        slots: Arc<tokio::sync::Semaphore>,
        idle: Arc<tokio::sync::Semaphore>,
    ) -> Result<(), Failure> {
        let mut socket = socket.into_std()?;
        let mut challenge = None;
        loop {
            socket.set_nonblocking(false)?;
            let node = self.clone();
            let served = tokio::task::spawn_blocking(move || {
                let _slot = permit;
                node.serve(socket, challenge)
            });
            let (used, next) = served.await??;
            used.set_nonblocking(true)?;
            let waiting = tokio::net::TcpStream::from_std(used)?;
            {
                let Ok(_place) = idle.clone().try_acquire_owned() else {
                    return Ok(());
                };
                let mut first = [0];
                // Nothing more to read means that the gateway closed it.
                if tokio::time::timeout(KEEP, waiting.peek(&mut first)).await?? == 0 {
                    return Ok(());
                }
            }
            permit = slots.clone().acquire_owned().await?;
            socket = waiting.into_std()?;
            challenge = Some(next);
        }
    }
}
// An orchestrator numbers replicas from zero. Ordinals 0, 3, 6 and 9 hold role
// zero, so adding three replicas appends one node to every pool.
fn role(index: Option<&str>, ordinal: Option<&str>) -> Result<usize, Failure> {
    match (index, ordinal) {
        (Some(v), None) => v.parse().ok().filter(|n| *n < 3),
        (None, Some(v)) => v.parse::<usize>().ok().filter(|n| *n < 12).map(|n| n % 3),
        _ => return Err("set exactly one of CUTIE_NODE_INDEX and CUTIE_NODE_ORDINAL".into()),
    }
    .ok_or_else(|| "node index must be 0 to 2, or node ordinal 0 to 11".into())
}

pub(crate) async fn serve() -> Result<(), Failure> {
    let root = PathBuf::from(env::var_os("CUTIE_DATA").ok_or("dedicated CUTIE_DATA required")?)
        .canonicalize()?;
    let index = role(
        env::var("CUTIE_NODE_INDEX").ok().as_deref(),
        env::var("CUTIE_NODE_ORDINAL").ok().as_deref(),
    )?;
    let capacity = match env::var("CUTIE_NODE_SLOTS") {
        Ok(v) => v
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=256).contains(n))
            .ok_or("CUTIE_NODE_SLOTS must be an integer from 1 to 256")?,
        Err(env::VarError::NotPresent) => 64,
        Err(e) => return Err(e.into()),
    };
    let address: SocketAddr = env::var("CUTIE_NODE_BIND")?.parse()?;
    let key = key()?;
    #[cfg(unix)]
    let _lock = crate::lock_directory(&root)?;
    let marker = root.join("stripe-volume");
    let expected = hmac::sign(&key, &transcript(2, index, &[], &[], &[]));
    if root.read_dir()?.next().is_none() {
        atomic(&marker, expected.as_ref())?
    } else if read(&marker, 32)? != expected.as_ref() {
        return Err("unexpected node directory, key or index".into());
    }
    // A replaced disk is known by a new identity, and gets its shards back.
    if !root.join(DISK).try_exists()? {
        atomic(&root.join(DISK), &random::<32>()?)?;
    }
    let node = Arc::new(Node {
        root,
        flush: Default::default(),
        index,
        key,
    });
    let slots = Arc::new(tokio::sync::Semaphore::new(capacity as usize));
    let idle = Arc::new(tokio::sync::Semaphore::new(IDLE_NODE));
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("Stripe node {index} listening {}", listener.local_addr()?);
    let stop = crate::shutdown();
    tokio::pin!(stop);
    loop {
        // Take a slot before accepting. A busy node leaves new peers in the
        // listen queue, so more gateways see latency instead of lost shards.
        let (permit, socket) = tokio::select! {
            _ = &mut stop => break,
            next = async {
                let permit = slots.clone().acquire_owned().await?;
                Ok::<_, Failure>((permit, listener.accept().await?.0))
            } => next?,
        };
        let (node, slots, idle) = (node.clone(), slots.clone(), idle.clone());
        tokio::spawn(async move {
            let _ = node.converse(socket, permit, slots, idle).await;
        });
    }
    let _all = slots.acquire_many(capacity).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Hashed, role};
    #[test]
    fn a_hash_is_compared_exactly() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let shard = Hashed::new(b"abc".to_vec());
        assert!(shard.is(3, hash));
        assert!(!shard.is(4, hash) && !shard.is(3, &hash.to_uppercase()));
        assert!(!shard.is(3, &hash[1..]) && !shard.is(3, &hash.replace("ad", "ae")));
        assert!(!shard.is(3, "") && !Hashed::new(b"abd".to_vec()).is(3, hash));
    }
    #[test]
    fn ordinals_rotate_through_the_three_roles() {
        let of = |n: &str| role(None, Some(n)).ok();
        assert_eq!(
            ["0", "1", "2", "3", "11"].map(of),
            [0, 1, 2, 0, 2].map(Some)
        );
        assert_eq!(role(Some("2"), None).unwrap(), 2);
        for (index, ordinal) in [
            (Some("3"), None),
            (None, Some("12")),
            (None, Some("x")),
            (Some("0"), Some("0")),
            (None, None),
        ] {
            assert!(role(index, ordinal).is_err());
        }
    }
}
