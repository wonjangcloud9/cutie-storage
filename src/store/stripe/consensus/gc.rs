//! Only initialized, guarded clusters can opt into collection. Every request
//! that touches pages holds a pin, and a sweep judges nothing while one exists.
//! A commit proves that its own pin still exists, so a paused writer whose pin
//! expired can never publish pages that a sweep may have removed. That makes
//! expiry safe: pins and the sweep lock belong to leases, and a killed process
//! stops neither the service nor reclamation.
use super::*;
use std::{collections::HashMap, time::Instant};

// A sweep must finish reading the live graph well inside its lease. Garbage
// proven under a valid lock can never become reachable again, because no pin
// existed at that moment and a commit without its pin is refused.
const SWEEP_LEASE: u64 = 60;
const PIN_LEASE: u64 = 60;
const RENEW: Duration = Duration::from_secs(15);
const SWEEP_LIMIT: Duration = Duration::from_secs(30);
// Records removed together, below etcd's limit of 128 operations.
const REMOVE: usize = 48;
// Requests of one gateway share a pin that starts new ones for this long, so
// that reads do not each cost two etcd writes. A sweep outwaits it.
const SHARE: Duration = Duration::from_millis(500);
const DRAIN: Duration = Duration::from_secs(2);
const PIN_WAIT: Duration = Duration::from_secs(10);

pub(in crate::store::stripe) struct Pin {
    raft: Arc<Cluster>,
    key: String,
    owner: String,
    exclusive: bool,
}

thread_local! {
    static HELD: std::cell::RefCell<Option<(String, String)>> = const { std::cell::RefCell::new(None) };
}
/// A pin whose key guards every commit made by the current thread.
pub(in crate::store::stripe) struct Held {
    _pin: Arc<Pin>,
    outer: Option<(String, String)>,
    // The guard belongs to one thread.
    _local: std::marker::PhantomData<*const ()>,
}
impl Held {
    fn new(pin: Arc<Pin>) -> Self {
        let mine = (pin.key.clone(), pin.owner.clone());
        Self {
            outer: HELD.with(|h| h.replace(Some(mine))),
            _pin: pin,
            _local: std::marker::PhantomData,
        }
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|h| h.replace(self.outer.take()));
    }
}

/// The right to do a job until its lease ends. Losing it is harmless: the jobs
/// check their work when they commit it.
pub(in crate::store::stripe) struct Turn(Option<(Arc<Cluster>, String)>);
impl Turn {
    pub(in crate::store::stripe) fn extend(&self) -> io::Result<()> {
        if let Some((raft, lease)) = &self.0 {
            raft.request("lease/keepalive", json!({"ID":lease}))?;
        }
        Ok(())
    }
}

/// What immutable records refer to, kept between the passes of one sweep.
#[derive(Default)]
struct Seen {
    parts: BTreeMap<String, Vec<String>>,
    leaves: BTreeMap<String, (Vec<String>, Vec<String>)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Sweep,
    Request,
    Upload,
}
impl Pin {
    /// Whether this key has existed without a gap. Keys are never made again,
    /// so one look is enough.
    pub(in crate::store::stripe) fn prove(&self) -> io::Result<()> {
        let found = self.raft.request("range", json!({"key":self.key}))?;
        if !found["header"]["revision"].is_string() {
            return Err(invalid());
        }
        if found["kvs"][0]["value"] != self.owner.as_str() {
            return Err(io::Error::other(LOST_PIN));
        }
        Ok(())
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let raft = self.raft.clone();
        let compare = json!({"key":self.key,"target":"VALUE","result":"EQUAL","value":self.owner});
        let remove = json!({"request_delete_range":{"key":self.key}});
        let release = move || {
            let body = json!({"compare":[compare],"success":[remove]});
            if raft.request("txn", body).is_err() {
                eprintln!("stripe GC pin release uncertain, it expires with this gateway's lease");
            }
        };
        if self.exclusive {
            release();
        } else {
            // The last request that used a shared pin need not wait for this.
            std::thread::spawn(release);
        }
    }
}

impl Cluster {
    pub(super) fn gc_key(&self, suffix: &str) -> String {
        STANDARD.encode(format!("{}gc/{suffix}", self.prefix))
    }

    fn grant(&self, seconds: u64) -> io::Result<String> {
        let lease = self.request("lease/grant", json!({"TTL":seconds.to_string()}))?;
        Ok(lease["ID"].as_str().ok_or_else(invalid)?.to_owned())
    }
    pub(in crate::store::stripe) fn collects(&self) -> bool {
        self.gc && self.fence.is_some()
    }
    // All pins of this process share one lease, renewed until it exits.
    fn pin_lease(self: &Arc<Self>) -> io::Result<String> {
        let mut lease = self.lease.lock().map_err(|_| invalid())?;
        if let Some(id) = lease.as_ref() {
            return Ok(id.clone());
        }
        let id = self.grant(PIN_LEASE)?;
        *lease = Some(id.clone());
        let (weak, current) = (Arc::downgrade(self), id.clone());
        std::thread::spawn(move || {
            let mut renewed = Instant::now();
            loop {
                std::thread::sleep(RENEW);
                let Some(raft) = weak.upgrade() else { return };
                let alive = raft
                    .request("lease/keepalive", json!({"ID":current}))
                    .map(|v| v["TTL"].as_str().is_some_and(|ttl| ttl != "0"));
                match alive {
                    Ok(true) => renewed = Instant::now(),
                    // Keep trying through a short outage, then start over.
                    Err(_) if renewed.elapsed() < Duration::from_secs(PIN_LEASE) => {}
                    _ => {
                        if let Ok(mut lease) = raft.lease.lock()
                            && lease.as_deref() == Some(&current)
                        {
                            *lease = None;
                        }
                        return;
                    }
                }
            }
        });
        Ok(id)
    }

    // A suspended process can outlive its lease. Forget it only when etcd says
    // that it is gone, because pins of running requests still depend on it.
    fn lease_lost(&self, used: &Option<String>) -> io::Result<bool> {
        let mut lease = self.lease.lock().map_err(|_| invalid())?;
        // Another request may have replaced it already.
        let Some(id) = lease.as_ref().filter(|_| *lease == *used) else {
            return Ok(used.is_some());
        };
        let state = self.request("lease/timetolive", json!({"ID":id}))?;
        let lost = state["TTL"].as_str().is_some_and(|ttl| ttl == "-1");
        if lost {
            *lease = None;
        }
        Ok(lost)
    }

    fn acquire(self: &Arc<Self>, role: Role) -> io::Result<Pin> {
        let token = id()?;
        let exclusive = role == Role::Sweep;
        let key = match role {
            Role::Sweep => self.gc_key("sweep"),
            Role::Request => self.gc_key(&format!("pin/{token}")),
            Role::Upload => self.gc_key(&format!("upload/{token}")),
        };
        let pin = Pin {
            raft: self.clone(),
            key,
            owner: STANDARD.encode(token),
            exclusive,
        };
        let lease = if exclusive {
            self.grant(SWEEP_LEASE)?
        } else {
            self.pin_lease()?
        };
        let mut success =
            vec![json!({"request_put":{"key":pin.key,"value":pin.owner,"lease":lease}})];
        if exclusive {
            success.push(json!({"request_put":{"key":self.gc_key("epoch"),"value":pin.owner}}));
        }
        let response=self.request("txn",json!({
            "compare":[{"key":self.key("id"),"target":"MOD","result":"EQUAL","mod_revision":self.fence.ok_or_else(invalid)?.to_string()},
                       {"key":self.gc_key("sweep"),"target":"MOD","result":"EQUAL","mod_revision":"0"}],
            "success":success
        }))?;
        if response["succeeded"] != true {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(pin)
    }

    // The server may process a timed-out commit after its caller dropped the pin.
    // Preserve these comparisons across retries, including segmented writes.
    pub(super) fn guard_commit(&self, compare: &mut Vec<Value>) -> io::Result<()> {
        if let Some(mine) = Self::held_pin() {
            for (key, owner) in std::iter::once(mine).chain(group::others()) {
                compare.push(json!({"key":key,"target":"VALUE","result":"EQUAL","value":owner}));
            }
            return Ok(());
        }
        let epoch = self.gc_key("epoch");
        let result = self.request("range", json!({"key":epoch,"keys_only":true}))?;
        if !result["header"]["revision"].is_string() {
            return Err(invalid());
        }
        let revision = match result.get("kvs") {
            None if result.get("count").is_none() || result["count"] == "0" => "0",
            Some(Value::Array(rows)) if rows.len() == 1 => {
                rows[0]["mod_revision"].as_str().ok_or_else(invalid)?
            }
            _ => return Err(invalid()),
        };
        compare.push(json!({"key":epoch,"target":"MOD","result":"EQUAL","mod_revision":revision}));
        compare.push(
            json!({"key":self.gc_key("sweep"),"target":"MOD","result":"EQUAL","mod_revision":"0"}),
        );
        Ok(())
    }
    /// The key and the owner of the pin that guards this thread.
    pub(in crate::store::stripe) fn held_pin() -> Option<(String, String)> {
        HELD.with(|h| h.borrow().clone())
    }
    // The key behind a shared pin went away with its lease. No other request
    // may join it.
    pub(super) fn forget(&self, key: &str) {
        let old = self
            .shared
            .lock()
            .ok()
            .and_then(|mut shared| shared.take_if(|(pin, _)| pin.key == key));
        drop(old);
    }
    fn busy(&self) -> io::Result<bool> {
        let result=self.request("range",json!({"key":self.gc_key("pin/"),"range_end":self.gc_key("pin0"),"limit":"1","keys_only":true}))?;
        if !result["header"]["revision"].is_string() {
            return Err(invalid());
        }
        Ok(result["kvs"].as_array().is_some_and(|a| !a.is_empty())
            || result["count"].as_str().is_some_and(|n| n != "0"))
    }

    pub(in crate::store::stripe) fn track_page(
        &self,
        id: &str,
        upload: Option<&Pin>,
    ) -> io::Result<()> {
        if !self.gc {
            return Ok(());
        }
        self.request(
            "put",
            json!({"key":self.gc_key(&format!("index/page/{id}")),
                "value":upload.map_or("MQ==", |pin| &pin.owner)}),
        )?;
        Ok(())
    }

    // Only enumerate records created by guarded writes. An unrelated etcd
    // key, a topology marker or a session catalog is never a deletion target.
    // Pages of an upload in progress come with the token of its key.
    fn candidates(&self) -> io::Result<(Vec<String>, HashMap<String, String>)> {
        let prefix = format!("{}gc/index/", self.prefix);
        let mut start = STANDARD.encode(&prefix);
        let mut out = Vec::new();
        let mut uploads = HashMap::new();
        loop {
            let page = self.request(
                "range",
                json!({"key":start,"range_end":self.gc_key("index0"),
                "limit":"512","sort_order":"ASCEND","sort_target":"KEY"}),
            )?;
            if let Some(rows) = page["kvs"].as_array() {
                for row in rows {
                    let raw = STANDARD
                        .decode(row["key"].as_str().ok_or_else(invalid)?)
                        .map_err(|_| invalid())?;
                    let key = std::str::from_utf8(&raw)
                        .map_err(|_| invalid())?
                        .strip_prefix(&prefix)
                        .ok_or_else(invalid)?;
                    let valid_id =
                        |v: &str| v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit());
                    let valid = if let Some(v) = key.strip_prefix("segment/") {
                        v.split_once('/').is_some_and(|(v, n)| {
                            valid_id(v) && n.parse::<usize>().is_ok_and(|i| i.to_string() == n)
                        })
                    } else {
                        key.strip_prefix("part-")
                            .or_else(|| key.strip_prefix("page/"))
                            .is_some_and(valid_id)
                    };
                    if !valid || out.last().is_some_and(|last: &String| last.as_str() >= key) {
                        return Err(invalid());
                    }
                    let value = row["value"].as_str().ok_or_else(invalid)?;
                    if key.starts_with("page/") && value != "MQ==" {
                        let token = STANDARD.decode(value).map_err(|_| invalid())?;
                        let token = String::from_utf8(token).map_err(|_| invalid())?;
                        uploads.insert(key.to_owned(), token);
                    }
                    out.push(key.to_owned());
                }
            }
            if page["more"] != true {
                break;
            }
            start = self.gc_key(&format!("index/{}\0", out.last().ok_or_else(invalid)?));
        }
        Ok((out, uploads))
    }
    // Uploads that may still turn their pages into a part.
    fn uploads(&self) -> io::Result<BTreeSet<String>> {
        let prefix = format!("{}gc/upload/", self.prefix);
        let page = self.request(
            "range",
            json!({"key":STANDARD.encode(&prefix),"range_end":self.gc_key("upload0"),
                "limit":"8192","keys_only":true}),
        )?;
        // Never judge by an incomplete list.
        if !page["header"]["revision"].is_string() || page["more"] == true {
            return Err(invalid());
        }
        let rows = page["kvs"].as_array().into_iter().flatten();
        rows.map(|row| {
            let raw = STANDARD
                .decode(row["key"].as_str().ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
            let key = std::str::from_utf8(&raw).map_err(|_| invalid())?;
            Ok(key.strip_prefix(&prefix).ok_or_else(invalid)?.to_owned())
        })
        .collect()
    }

    fn segments(&self, name: &str, live: &mut BTreeSet<String>) -> io::Result<()> {
        let (_, value) = self.read_raw(name)?;
        if let Some(raw) = value.strip_prefix(b"CUTIE_SEGMENTS_1/") {
            let (token, len, _): (String, usize, String) = serde_json::from_slice(raw)?;
            if len > MAX_RECORD + 28 || token.len() != 32 {
                return Err(invalid());
            }
            for i in 0..len.div_ceil(VALUE_LIMIT / 2) {
                live.insert(format!("segment/{token}/{i}"));
            }
        }
        Ok(())
    }
    // Everything reachable from the catalogs. Part records and catalog leaves
    // are immutable, so a second pass only loads those published after the first.
    fn mark(&self, l: &Layout, seen: &mut Seen) -> io::Result<BTreeSet<String>> {
        let mut live = BTreeSet::new();
        let buckets: BTreeSet<String> = l.load("buckets")?;
        self.segments("buckets", &mut live)?;
        for b in buckets {
            let name = format!("bucket-{b}");
            let (_, c) = l.catalog(&name)?;
            self.segments(&name, &mut live)?;
            for (id, upload) in &c.uploads {
                for part in l.parts(id, upload)?.values() {
                    self.mark_part(l, part, seen, &mut live)?;
                }
            }
            self.mark_table(l, &c.objects, std::slice::from_ref, seen, &mut live)?;
            self.mark_table(l, &c.features.history, Vec::as_slice, seen, &mut live)?;
        }
        Ok(live)
    }
    fn mark_table<V: table::Value>(
        &self,
        l: &Layout,
        table: &table::Table<V>,
        entries: impl Fn(&V) -> &[Entry],
        seen: &mut Seen,
        live: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        for leaf in table.leaves() {
            let name = leaf.saved().map(table::Saved::name);
            if let Some((segments, parts)) = name.as_ref().and_then(|n| seen.leaves.get(n)) {
                live.extend(segments.iter().cloned());
                for part in parts {
                    live.insert(part.clone());
                    live.extend(seen.parts.get(part).ok_or_else(invalid)?.iter().cloned());
                }
                continue;
            }
            let mut parts = Vec::new();
            for part in table
                .load(leaf)?
                .values()
                .flat_map(&entries)
                .flat_map(|e| &e.parts)
            {
                self.mark_part(l, part, seen, live)?;
                parts.push(format!("part-{}", part.id));
            }
            if let Some(name) = name {
                let mut segments = BTreeSet::from([name.clone()]);
                self.segments(&name, &mut segments)?;
                live.extend(segments.iter().cloned());
                let segments = segments.into_iter().collect();
                seen.leaves.insert(name, (segments, parts));
            }
        }
        Ok(())
    }
    fn mark_part(
        &self,
        l: &Layout,
        part: &PartRef,
        seen: &mut Seen,
        live: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        let name = format!("part-{}", part.id);
        if !live.insert(name.clone()) {
            return Ok(());
        }
        if !seen.parts.contains_key(&name) {
            let mut found = BTreeSet::new();
            for page in l.pages(part)? {
                found.insert(format!("page/{}", page.id));
            }
            self.segments(&name, &mut found)?;
            seen.parts.insert(name.clone(), found.into_iter().collect());
        }
        live.extend(seen.parts[&name].iter().cloned());
        Ok(())
    }
    fn remove(&self, l: &Layout, names: &[String]) -> io::Result<()> {
        let nodes = l.nodes.as_ref().ok_or_else(invalid)?;
        let pages: Vec<_> = names
            .iter()
            .filter_map(|n| n.strip_prefix("page/"))
            .collect();
        // Shards go first. Their index entry stays until all three are gone.
        std::thread::scope(|scope| {
            let tasks: Vec<_> = pages
                .chunks(REMOVE.div_ceil(8))
                .map(|ids| scope.spawn(|| ids.iter().try_for_each(|id| nodes.reclaim(&l.id, id))))
                .collect();
            let mut result = Ok(());
            for task in tasks {
                result = result.and(task.join().unwrap_or_else(|_| Err(invalid())));
            }
            result
        })?;
        let mut ops = Vec::new();
        for name in names {
            let index = self.gc_key(&format!("index/{name}"));
            ops.push(json!({"request_delete_range":{"key":index}}));
            if !name.starts_with("page/") {
                ops.push(json!({"request_delete_range":{"key":self.key(name)}}));
            }
        }
        let fence = self.fence.ok_or_else(invalid)?.to_string();
        let result = self.request("txn", json!({
            "compare":[{"key":self.key("id"),"target":"MOD","result":"EQUAL","mod_revision":fence}],
            "success":ops
        }))?;
        if result["succeeded"] != true {
            return Err(invalid());
        }
        Ok(())
    }
    fn collect(self: &Arc<Self>, l: &Layout) -> io::Result<()> {
        // Scan while the service runs. Only confirmed garbage takes the lock.
        let mut seen = Seen::default();
        let (mut garbage, owners) = self.candidates()?;
        let idle = |active: &BTreeSet<String>, name: &String| {
            owners.get(name).is_none_or(|t| !active.contains(t))
        };
        let active = self.uploads()?;
        let live = self.mark(l, &mut seen)?;
        garbage.retain(|name| !live.contains(name) && idle(&active, name));
        if garbage.is_empty() {
            return Ok(());
        }
        let guard = self.acquire(Role::Sweep)?;
        let begin = Instant::now();
        // New requests now wait. Give the ones in progress a moment to end.
        while self.busy()? {
            if begin.elapsed() > DRAIN {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Uploads before the live graph. One that ended in between has
        // published its part, or can never publish it.
        let active = self.uploads()?;
        let live = self.mark(l, &mut seen)?;
        if begin.elapsed() > SWEEP_LIMIT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        garbage.retain(|name| !live.contains(name) && idle(&active, name));
        // The proof outlives the lock: no pin existed, new requests only find
        // what is live, and identifiers are never used twice. The service goes
        // on while the garbage is removed.
        drop(guard);
        let mut count = 0;
        for batch in garbage.chunks(REMOVE) {
            self.remove(l, batch)?;
            count += batch.len();
        }
        if count > 0 {
            eprintln!("stripe GC reclaimed {count} records");
        }
        Ok(())
    }
}

impl Layout {
    /// Take the turn at a job that one gateway does for all. None while another
    /// has it, or had it less than `seconds` ago.
    pub(in crate::store::stripe) fn turn(
        &self,
        name: &str,
        seconds: u64,
    ) -> io::Result<Option<Turn>> {
        let Some(raft) = &self.raft else {
            let mut turns = self.turns.lock().map_err(|_| invalid())?;
            let wait = Duration::from_secs(seconds);
            if turns.get(name).is_some_and(|last| last.elapsed() < wait) {
                return Ok(None);
            }
            turns.insert(name.to_owned(), Instant::now());
            return Ok(Some(Turn(None)));
        };
        let key = raft.gc_key(&format!("turn/{name}"));
        let taken = raft.request("range", json!({"key":key,"keys_only":true}))?;
        if !taken["header"]["revision"].is_string() {
            return Err(invalid());
        }
        if taken["kvs"].as_array().is_some_and(|a| !a.is_empty()) {
            return Ok(None);
        }
        let lease = raft.grant(seconds)?;
        let response = raft.request(
            "txn",
            json!({
                "compare":[{"key":key,"target":"MOD","result":"EQUAL","mod_revision":"0"}],
                "success":[{"request_put":{"key":key,"value":STANDARD.encode(id()?),"lease":lease}}]
            }),
        )?;
        Ok((response["succeeded"] == true).then(|| Turn(Some((raft.clone(), lease)))))
    }
    pub(in crate::store::stripe) fn pin_gc(&self) -> io::Result<Option<Held>> {
        Ok(self.pin_stream()?.map(Held::new))
    }
    fn pin_stream(&self) -> io::Result<Option<Arc<Pin>>> {
        let Some(raft) = self.raft.as_ref().filter(|r| r.gc) else {
            return Ok(None);
        };
        // One request opens the pin and the others wait for it here.
        let arrived = Instant::now();
        let mut shared = raft.shared.lock().map_err(|_| invalid())?;
        if let Some((pin, opened)) = shared.as_ref()
            && opened.elapsed() < SHARE
        {
            return Ok(Some(pin.clone()));
        }
        if arrived.elapsed() > PIN_WAIT {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        *shared = None;
        // Count from before the request, never from after a slow reply.
        let opened = Instant::now();
        let pin = Arc::new(raft.open_pin(Role::Request)?);
        *shared = Some((pin.clone(), opened));
        drop(shared);
        // Let go even when no request follows. The last user removes the key.
        let (weak, mine) = (Arc::downgrade(raft), Arc::downgrade(&pin));
        std::thread::spawn(move || {
            std::thread::sleep(SHARE);
            let Some(raft) = weak.upgrade() else { return };
            let old = raft.shared.lock().ok().and_then(|mut shared| {
                shared.take_if(|(pin, _)| std::ptr::eq(Arc::as_ptr(pin), mine.as_ptr()))
            });
            drop(old);
        });
        Ok(Some(pin))
    }
    pub(in crate::store::stripe) fn pin_upload(&self) -> io::Result<Pin> {
        self.raft
            .as_ref()
            .ok_or_else(invalid)?
            .open_pin(Role::Upload)
    }
}
impl Cluster {
    fn open_pin(self: &Arc<Self>, role: Role) -> io::Result<Pin> {
        let raft = self;
        // A sweep is short. Wait for it instead of refusing the request.
        let begin = Instant::now();
        let mut renewed = false;
        loop {
            let used = raft.lease.lock().map_err(|_| invalid())?.clone();
            let error = match raft.acquire(role) {
                Ok(pin) => return Ok(pin),
                Err(e) => e,
            };
            if error.kind() == io::ErrorKind::WouldBlock && begin.elapsed() < PIN_WAIT {
                let wait = 10 + u64::from(random::<1>()?[0]) / 4;
                std::thread::sleep(Duration::from_millis(wait));
            } else if error.kind() != io::ErrorKind::WouldBlock
                && !renewed
                && raft.lease_lost(&used).unwrap_or(false)
            {
                renewed = true;
            } else {
                eprintln!("stripe request marker refused: {error}");
                return Err(error);
            }
        }
    }
}
impl Engine {
    pub(in crate::store::stripe) async fn stream_pin(&self) -> S3Result<Option<Arc<Pin>>> {
        if !self.layout.raft.as_ref().is_some_and(|r| r.gc) {
            return Ok(None);
        }
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            l.pin_stream().map_err(|_| s3_error!(ServiceUnavailable))
        })
        .await
        .map_err(internal)?
    }
    pub(crate) fn start_gc(&self) -> Result<(), Failure> {
        let Some(v) = env::var_os("CUTIE_STRIPE_GC_SECONDS") else {
            return Ok(());
        };
        let interval = v.to_str().ok_or("invalid GC interval")?.parse::<u64>()?;
        let raft = self.layout.raft.clone().ok_or("stripe GC requires Raft")?;
        if interval == 0 {
            return Ok(());
        }
        if interval > 604800 {
            return Err("invalid GC interval".into());
        }
        let weak = Arc::downgrade(&self.layout);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(interval)).await;
                let Some(l) = weak.upgrade() else { break };
                let r = raft.clone();
                match tokio::task::spawn_blocking(move || r.collect(&l)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("stripe GC incomplete, retry scheduled: {e}"),
                    Err(_) => eprintln!("stripe GC incomplete, retry scheduled"),
                }
            }
        });
        Ok(())
    }
}
