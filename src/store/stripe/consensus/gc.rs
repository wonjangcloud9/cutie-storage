//! Only initialized, guarded clusters can opt into collection. Pins never
//! expire: losing a paused writer's pin would be worse than leaking space.
use super::*;

pub(in crate::store::stripe) struct Pin {
    raft: Arc<Cluster>,
    key: String,
    owner: String,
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
            eprintln!("stripe GC pin release uncertain, check idle cluster before maintenance");
        }
    }
}

impl Cluster {
    pub(super) fn gc_key(&self, suffix: &str) -> String {
        STANDARD.encode(format!("{}gc/{suffix}", self.prefix))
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
        let mut success = vec![json!({"request_put":{"key":pin.key,"value":pin.owner}})];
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
    fn collect(self: &Arc<Self>, l: &Layout) -> io::Result<()> {
        if self.busy()? {
            return Ok(());
        }
        let guard = self.acquire(true)?;
        if self.busy()? {
            return Ok(());
        }
        let mut live = BTreeSet::new();
        let buckets: BTreeSet<String> = l.load("buckets")?;
        self.segments("buckets", &mut live)?;
        for b in buckets {
            let name = format!("bucket-{b}");
            let c: Catalog = l.load(&name)?;
            self.segments(&name, &mut live)?;
            for part in c
                .objects
                .values()
                .chain(c.features.entries())
                .flat_map(|e| &e.parts)
                .chain(c.uploads.values().flat_map(|u| u.parts.values()))
            {
                let name = format!("part-{}", part.id);
                if live.insert(name.clone()) {
                    for page in l.pages(part)? {
                        live.insert(format!("page/{}", page.id));
                    }
                    self.segments(&name, &mut live)?;
                }
            }
        }
        let mut count = 0;
        for name in self.candidates()? {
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
            if count >= 128 {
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
    pub(in crate::store::stripe) fn pin_gc(&self) -> io::Result<Option<Pin>> {
        self.raft
            .as_ref()
            .filter(|r| r.gc)
            .map(|r| r.acquire(false))
            .transpose()
    }
}
impl Engine {
    pub(in crate::store::stripe) async fn stream_pin(&self) -> S3Result<Option<Pin>> {
        if !self.layout.raft.as_ref().is_some_and(|r| r.gc) {
            return Ok(None);
        }
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || l.pin_gc().map_err(|_| s3_error!(ServiceUnavailable)))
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
                if !matches!(
                    tokio::task::spawn_blocking(move || r.collect(&l)).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("stripe GC incomplete, retry scheduled");
                }
            }
        });
        Ok(())
    }
}
