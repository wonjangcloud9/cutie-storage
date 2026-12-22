//! Only initialized, guarded clusters can opt into collection. Every request
//! that touches pages holds a pin, and a sweep deletes nothing while one exists.
//! A commit proves that its own pin still exists, so a paused writer whose pin
//! expired can never publish pages that a sweep may have removed. That makes
//! expiry safe: pins and the sweep lock belong to leases, and a killed process
//! stops neither the service nor reclamation.
use super::*;
use std::time::Instant;

// A sweep must finish reading the live graph well inside its lease. Garbage
// proven under a valid lock can never become reachable again, because no pin
// existed at that moment and a commit without its pin is refused.
const SWEEP_LEASE: u64 = 60;
const PIN_LEASE: u64 = 60;
const RENEW: Duration = Duration::from_secs(15);
const SWEEP_LIMIT: Duration = Duration::from_secs(30);
const RECLAIM: Duration = Duration::from_secs(1);
const DRAIN: Duration = Duration::from_secs(1);
const PIN_WAIT: Duration = Duration::from_secs(10);

pub(in crate::store::stripe) struct Pin {
    raft: Arc<Cluster>,
    key: String,
    owner: String,
}

thread_local! {
    static HELD: std::cell::RefCell<Option<(String, String)>> = const { std::cell::RefCell::new(None) };
}
/// A pin whose key guards every commit made by the current thread.
pub(in crate::store::stripe) struct Held {
    _pin: Pin,
    outer: Option<(String, String)>,
    // The guard belongs to one thread.
    _local: std::marker::PhantomData<*const ()>,
}
impl Held {
    fn new(pin: Pin) -> Self {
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

impl Drop for Pin {
    fn drop(&mut self) {
        let result = self.raft.request(
            "txn",
            json!({
                "compare":[{"key":self.key,"target":"VALUE","result":"EQUAL","value":self.owner}],
                "success":[{"request_delete_range":{"key":self.key}}]
            }),
        );
        if result.is_err() {
            eprintln!("stripe GC pin release uncertain, it expires with this gateway's lease");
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

    fn acquire(self: &Arc<Self>, exclusive: bool) -> io::Result<Pin> {
        let token = id()?;
        let key = if exclusive {
            self.gc_key("sweep")
        } else {
            self.gc_key(&format!("pin/{token}"))
        };
        let pin = Pin {
            raft: self.clone(),
            key,
            owner: STANDARD.encode(token),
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
        if let Some((key, owner)) = HELD.with(|h| h.borrow().clone()) {
            compare.push(json!({"key":key,"target":"VALUE","result":"EQUAL","value":owner}));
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
    fn busy(&self) -> io::Result<bool> {
        let result=self.request("range",json!({"key":self.gc_key("pin/"),"range_end":self.gc_key("pin0"),"limit":"1","keys_only":true}))?;
        if !result["header"]["revision"].is_string() {
            return Err(invalid());
        }
        Ok(result["kvs"].as_array().is_some_and(|a| !a.is_empty())
            || result["count"].as_str().is_some_and(|n| n != "0"))
    }

    pub(in crate::store::stripe) fn track_page(&self, id: &str) -> io::Result<()> {
        if !self.gc {
            return Ok(());
        }
        self.request(
            "put",
            json!({"key":self.gc_key(&format!("index/page/{id}")),"value":"MQ=="}),
        )?;
        Ok(())
    }

    // Only enumerate records created by guarded writes. An unrelated etcd
    // key, a topology marker or a session catalog is never a deletion target.
    fn candidates(&self) -> io::Result<Vec<String>> {
        let prefix = format!("{}gc/index/", self.prefix);
        let mut start = STANDARD.encode(&prefix);
        let mut out = Vec::new();
        loop {
            let page = self.request(
                "range",
                json!({"key":start,"range_end":self.gc_key("index0"),
                "limit":"512","keys_only":true,"sort_order":"ASCEND","sort_target":"KEY"}),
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
                    out.push(key.to_owned());
                }
            }
            if page["more"] != true {
                break;
            }
            start = self.gc_key(&format!("index/{}\0", out.last().ok_or_else(invalid)?));
        }
        Ok(out)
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
    // Everything reachable from the catalogs. Part records are immutable, so a
    // second pass only loads parts that were published after the first one.
    fn mark(
        &self,
        l: &Layout,
        parts: &mut BTreeMap<String, Vec<String>>,
    ) -> io::Result<BTreeSet<String>> {
        let mut live = BTreeSet::new();
        let buckets: BTreeSet<String> = l.load("buckets")?;
        self.segments("buckets", &mut live)?;
        for b in buckets {
            let name = format!("bucket-{b}");
            let c: Catalog = l.load(&name)?;
            self.segments(&name, &mut live)?;
            let mut staged = Vec::new();
            for (id, upload) in &c.uploads {
                staged.extend(l.parts(id, upload)?.into_values());
            }
            for part in c
                .objects
                .values()
                .chain(c.features.entries())
                .flat_map(|e| &e.parts)
                .chain(&staged)
            {
                let name = format!("part-{}", part.id);
                if !live.insert(name.clone()) {
                    continue;
                }
                if !parts.contains_key(&name) {
                    let mut found = BTreeSet::new();
                    for page in l.pages(part)? {
                        found.insert(format!("page/{}", page.id));
                    }
                    self.segments(&name, &mut found)?;
                    parts.insert(name.clone(), found.into_iter().collect());
                }
                live.extend(parts[&name].iter().cloned());
            }
        }
        Ok(live)
    }
    fn collect(self: &Arc<Self>, l: &Layout) -> io::Result<()> {
        // Scan while the service runs. Only confirmed garbage takes the lock.
        let mut parts = BTreeMap::new();
        let mut garbage = self.candidates()?;
        let live = self.mark(l, &mut parts)?;
        garbage.retain(|name| !live.contains(name));
        if garbage.is_empty() {
            return Ok(());
        }
        let guard = self.acquire(true)?;
        let begin = Instant::now();
        // New requests now wait. Give the ones in progress a moment to end.
        while self.busy()? {
            if begin.elapsed() > DRAIN {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let live = self.mark(l, &mut parts)?;
        if begin.elapsed() > SWEEP_LIMIT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let sweep = Instant::now();
        let mut count = 0;
        for name in garbage {
            if live.contains(&name) {
                continue;
            }
            let mut ops =
                vec![json!({"request_delete_range":{"key":self.gc_key(&format!("index/{name}"))}})];
            if let Some(id) = name.strip_prefix("page/") {
                l.nodes.as_ref().ok_or_else(invalid)?.reclaim(&l.id, id)?;
            } else {
                ops.push(json!({"request_delete_range":{"key":self.key(&name)}}));
            }
            let result=self.request("txn",json!({
                "compare":[{"key":guard.key,"target":"VALUE","result":"EQUAL","value":guard.owner},
                    {"key":self.key("id"),"target":"MOD","result":"EQUAL","mod_revision":self.fence.ok_or_else(invalid)?.to_string()}],
                "success":ops
            }))?;
            if result["succeeded"] != true {
                return Err(invalid());
            }
            count += 1;
            if count >= 128 || sweep.elapsed() > RECLAIM {
                break;
            }
        }
        if count > 0 {
            eprintln!("stripe GC reclaimed {count} records");
        }
        Ok(())
    }
}

impl Layout {
    pub(in crate::store::stripe) fn pin_gc(&self) -> io::Result<Option<Held>> {
        Ok(self.pin_stream()?.map(Held::new))
    }
    fn pin_stream(&self) -> io::Result<Option<Pin>> {
        let Some(raft) = self.raft.as_ref().filter(|r| r.gc) else {
            return Ok(None);
        };
        // A sweep is short. Wait for it instead of refusing the request.
        let begin = Instant::now();
        let mut renewed = false;
        loop {
            let used = raft.lease.lock().map_err(|_| invalid())?.clone();
            let error = match raft.acquire(false) {
                Ok(pin) => return Ok(Some(pin)),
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
    pub(in crate::store::stripe) async fn stream_pin(&self) -> S3Result<Option<Pin>> {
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
