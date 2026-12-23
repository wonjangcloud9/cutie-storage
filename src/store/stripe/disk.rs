use super::*;
use std::{
    collections::VecDeque,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

// Pages in flight per transfer. Each holds up to 4 MiB of plaintext and its
// three shards, so a large object is limited by bandwidth, not round trips.
static WINDOW: LazyLock<Result<usize, String>> =
    LazyLock::new(|| pace::setting("CUTIE_STRIPE_PIPELINE", 4, 1..=16));
pub(super) fn window() -> Result<usize, String> {
    WINDOW.clone()
}
pub(super) fn joined<T>(task: std::thread::ScopedJoinHandle<'_, io::Result<T>>) -> io::Result<T> {
    task.join().unwrap_or_else(|_| Err(invalid()))
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}
/// A stored body that nothing refers to yet.
pub(super) struct Staged {
    pub(super) part: PartRef,
    /// The page list, for the commit that makes the part known.
    pub(super) record: Option<(String, Vec<u8>)>,
    /// To settle after that commit.
    pub(super) run: Arc<consensus::Run>,
    /// Whether a page has only two shards.
    pub(super) thin: bool,
    // Its key must outlive the commit.
    _upload: Option<Arc<consensus::Pin>>,
}
impl Staged {
    /// A part whose pages and page list are published already.
    pub(super) fn known(part: PartRef) -> Self {
        Self {
            part,
            record: None,
            run: Arc::default(),
            thin: false,
            _upload: None,
        }
    }
}
/// Fewer than two shard roles could store or deliver a page.
pub(in crate::store) const NO_QUORUM: &str = "stripe quorum unavailable";
/// How long a body of several pages waits for nodes that restart or stall. A
/// client repeats a small request sooner than that, but may need hours for a
/// part, and many cannot continue a broken download.
#[derive(Clone)]
pub(super) struct Patience {
    time: Duration,
    over: Arc<AtomicBool>,
}
impl Patience {
    pub(super) fn none() -> Self {
        Self {
            time: Duration::ZERO,
            over: Arc::default(),
        }
    }
    pub(super) fn long() -> Self {
        Self {
            time: Duration::from_secs(30),
            ..Self::none()
        }
    }
    /// Repeat `work` while too few nodes answer.
    fn keep<T>(&self, mut work: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let until = Instant::now() + self.time;
        let mut pause = Duration::from_millis(200);
        loop {
            match work() {
                Err(e)
                    if e.to_string() == NO_QUORUM
                        && Instant::now() + pause < until
                        && !self.over.load(Ordering::Relaxed) => {}
                result => return result,
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(1));
        }
    }
}
/// Ends the patience of a transfer when it is dropped.
pub(super) struct Until(pub(super) Patience);
impl Drop for Until {
    fn drop(&mut self) {
        self.0.over.store(true, Ordering::Relaxed);
    }
}

impl Layout {
    /// Names for the pages of one body.
    pub(super) fn reserve(
        &self,
        count: usize,
        upload: Option<&consensus::Pin>,
    ) -> io::Result<(Vec<String>, consensus::Run)> {
        match &self.raft {
            Some(raft) => raft.reserve(count, upload),
            None => Ok((
                (0..count).map(|_| id()).collect::<io::Result<_>>()?,
                Default::default(),
            )),
        }
    }
    pub(super) fn write_with(
        &self,
        id: String,
        bytes: Vec<u8>,
        key: &LessSafeKey,
        patience: &Patience,
    ) -> io::Result<Page> {
        let len = bytes.len();
        let mut data = seal(key, &format!("{}/page/{id}", self.id), bytes)?;
        if !data.len().is_multiple_of(2) {
            data.push(0)
        }
        let (a, b) = data.split_at(data.len() / 2);
        let parity = xor(a, b);
        let shards = [a, b, &parity];
        let hashes = shards.map(digest);
        let mut thin = false;
        if let Some(nodes) = &self.nodes {
            let mut stored = [false; 3];
            let mut moved = [false; 3];
            // A page keeps its name and content, so it may be sent again.
            patience.keep(|| {
                std::thread::scope(|scope| {
                    let results = stored.iter_mut().zip(&mut moved);
                    for ((i, shard), (stored, moved)) in shards.into_iter().enumerate().zip(results)
                    {
                        let shard = (shard, hashes[i].as_str());
                        let id = &id;
                        if !*stored {
                            scope.spawn(move || {
                                let sent = nodes.exchange(i, &self.id, id, Some(shard), false);
                                *moved = matches!(sent, Ok((_, true)));
                                *stored = sent.is_ok();
                            });
                        }
                    }
                });
                if stored.iter().filter(|s| **s).count() < 2 {
                    return Err(io::Error::other(NO_QUORUM));
                }
                Ok(())
            })?;
            if stored.contains(&false) {
                eprintln!("stripe write has two durable shards, repair pending");
                crate::telemetry::degraded();
                thin = true;
            }
            // Another node of the same role took it. The first one gets a copy
            // when it is back, because roles are spread over hosts and zones
            // only among the first nodes.
            thin |= moved.contains(&true);
        } else {
            for (dir, shard) in self.volumes.iter().zip(shards) {
                atomic(&dir.join(format!("{id}.shard")), shard)?
            }
        }
        Ok(Page {
            id,
            hashes,
            len,
            thin,
        })
    }
    pub(super) fn read_page(
        &self,
        page: &Page,
        strict: bool,
        key: Option<&LessSafeKey>,
    ) -> io::Result<(Vec<u8>, bool)> {
        if page.len == 0 || page.len > PAGE {
            return Err(invalid());
        }
        let n = (page.len + 28).div_ceil(2);
        let name = format!("{}.shard", page.id);
        let mut shards: [Option<Vec<u8>>; 3] = Default::default();
        let mut rewrite = [false; 3];
        let results = if let Some(nodes) = self.nodes.as_ref().filter(|_| !strict) {
            // Parity and shards that only came late are left out here. The
            // periodic scan checks all three.
            nodes.fetch(&self.id, page, n)
        } else if let Some(nodes) = &self.nodes {
            std::thread::scope(|scope| {
                [0, 1, 2]
                    .map(|i| {
                        scope.spawn(move || nodes.exchange(i, &self.id, &page.id, None, false))
                    })
                    .map(|task| Some(task.join().unwrap_or_else(|_| Err(invalid()))))
            })
        } else {
            self.volumes
                .each_ref()
                .map(|v| Some(read(&v.join(&name), n).map(|b| (network::Hashed::new(b), false))))
        };
        // A node that is away may come back, unlike a damaged shard. A node
        // without the shard, or with another key, answers by hanging up.
        let away = results.iter().any(|r| match r {
            None => true,
            Some(Err(e)) => !matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ),
            Some(Ok(_)) => false,
        });
        let lost = || match &self.nodes {
            Some(_) if away => io::Error::other(NO_QUORUM),
            _ => invalid(),
        };
        for (i, result) in results.into_iter().enumerate() {
            match result {
                Some(Ok((shard, fallback))) if shard.is(n, &page.hashes[i]) => {
                    // A client does not wait until an intact shard has been
                    // copied to the node where it belongs. The scan does that.
                    rewrite[i] = fallback && strict;
                    shards[i] = Some(shard.bytes)
                }
                Some(_) => rewrite[i] = true,
                None => {}
            }
        }
        // Rebuild a missing data shard, and parity only to replace a bad copy.
        for i in 0..3 {
            if shards[i].is_some() || (i == 2 && !rewrite[2]) {
                continue;
            }
            let (Some(a), Some(b)) = (&shards[(i + 1) % 3], &shards[(i + 2) % 3]) else {
                return Err(lost());
            };
            let recovered = xor(a, b);
            if digest(&recovered) != page.hashes[i] {
                return Err(invalid());
            }
            shards[i] = Some(recovered);
        }
        let [Some(a), Some(b), _] = &shards else {
            return Err(invalid());
        };
        let mut data = [a.as_slice(), b.as_slice()].concat();
        data.truncate(page.len + 28);
        // Without a key only the shards are checked, against authenticated hashes.
        let plain = match key {
            Some(key) => unseal(key, &format!("{}/page/{}", self.id, page.id), data)?,
            None => Vec::new(),
        };
        if strict
            && !rewrite.contains(&true)
            && let Some(nodes) = &self.nodes
            && nodes.tidying.load(std::sync::atomic::Ordering::Relaxed)
        {
            nodes.tidy(&self.id, &page.id)?;
        }
        let store = |i: usize, shard: &[u8]| match &self.nodes {
            Some(nodes) => nodes
                .exchange(i, &self.id, &page.id, Some((shard, &page.hashes[i])), true)
                .map(drop),
            None => self
                .check_volumes()
                .and_then(|_| atomic(&self.volumes[i].join(&name), shard)),
        };
        // Data that moves to other nodes needs all three. Each waits for a disk.
        let results = std::thread::scope(|scope| {
            let tasks: Vec<_> = shards
                .iter()
                .enumerate()
                .filter(|(i, _)| rewrite[*i])
                .filter_map(|(i, shard)| Some((i, shard.as_deref()?)))
                .map(|(i, shard)| (i, scope.spawn(move || store(i, shard))))
                .collect();
            tasks
                .into_iter()
                .map(|(i, task)| (i, task.join().unwrap_or_else(|_| Err(invalid()))))
                .collect::<Vec<_>>()
        });
        let mut repaired = false;
        for (i, result) in results {
            match result {
                Ok(()) => repaired = true,
                Err(e) if strict => return Err(e),
                Err(_) => eprintln!("stripe read recovered, repair deferred for volume {i}"),
            }
        }
        Ok((plain, repaired))
    }
    /// Store a body and its page list.
    pub(super) fn stage(
        &self,
        body: ingest::Body,
        etag: String,
        crc: Option<String>,
        sha: Option<String>,
        customer: Option<&customer::BodyKey>,
    ) -> S3Result<PartRef> {
        let staged = self.prepare(body, etag, crc, sha, customer)?;
        if let (Some(raft), Some((name, data))) = (&self.raft, &staged.record) {
            raft.commit(&[(name, 0)], &[(name, Some(data))])
                .map_err(internal)?;
        }
        staged.run.settle();
        Ok(staged.part)
    }
    /// Store a body, and leave its page list to the commit that refers to it.
    pub(super) fn prepare(
        &self,
        mut body: ingest::Body,
        etag: String,
        crc: Option<String>,
        sha: Option<String>,
        customer: Option<&customer::BodyKey>,
    ) -> S3Result<Staged> {
        let cipher = customer.map_or(&*self.key, |k| &*k.cipher);
        self.check_volumes().map_err(internal)?;
        let size = body.len() as u64;
        let window = window().map_err(internal)?;
        let mut pages = Vec::with_capacity(body.len().div_ceil(PAGE));
        let mut pending = Vec::with_capacity(PAGE.min(body.len()));
        let mut upload = None;
        let mut run = Arc::default();
        let name = |names: &mut std::vec::IntoIter<String>| {
            names.next().ok_or_else(|| internal(invalid()))
        };
        if let Some(intake) = body.take_intake() {
            let (stored, key, guard) = intake.into_pages().map_err(internal)?;
            pages = stored;
            run = guard;
            upload = Some(key);
        } else if body.len() <= PAGE {
            let (names, _) = self
                .reserve(usize::from(body.len() > 0), None)
                .map_err(internal)?;
            let mut names = names.into_iter();
            body.replay(|_, bytes| {
                pending.extend_from_slice(bytes);
                Ok(())
            })?;
            if !pending.is_empty() {
                let id = name(&mut names)?;
                let page = self.write_with(id, pending, cipher, &Patience::none());
                pages.push(page.map_err(internal)?)
            }
        } else {
            let count = body.len().div_ceil(PAGE);
            let (names, guard) = self.reserve(count, None).map_err(internal)?;
            run = Arc::new(guard);
            let mut names = names.into_iter();
            // Leaving the scope waits for every started page, also on error.
            std::thread::scope(|scope| -> S3Result<()> {
                let mut tasks = VecDeque::with_capacity(window);
                body.replay(|_, bytes| {
                    pending.extend_from_slice(bytes);
                    if pending.len() >= PAGE {
                        let extra = pace::admit(
                            &mut tasks,
                            || window,
                            |task| joined(task).map(|page| pages.push(page)),
                        )
                        .map_err(internal)?;
                        let page = std::mem::replace(&mut pending, Vec::with_capacity(PAGE));
                        let id = name(&mut names)?;
                        tasks.push_back(scope.spawn(move || {
                            let _extra = extra;
                            self.write_with(id, page, cipher, &Patience::long())
                        }));
                    }
                    Ok(())
                })?;
                for task in tasks {
                    pages.push(joined(task).map_err(internal)?);
                }
                Ok(())
            })?;
            if !pending.is_empty() {
                let id = name(&mut names)?;
                let page = self.write_with(id, pending, cipher, &Patience::long());
                pages.push(page.map_err(internal)?)
            }
        }
        let id = id().map_err(internal)?;
        let material = customer
            .map(|k| k.material(&self.binding(&id)))
            .transpose()
            .map_err(internal)?;
        let record = self.list_pages(&id, &pages).map_err(internal)?;
        Ok(Staged {
            part: PartRef {
                material,
                id,
                size,
                etag,
                crc,
                sha,
            },
            record,
            run,
            thin: pages.iter().any(|page| page.thin),
            _upload: upload,
        })
    }
    pub(super) fn stream(
        self: Arc<Self>,
        entry: Entry,
        pin: Option<Arc<consensus::Pin>>,
        range: std::ops::Range<u64>,
        customer: Option<customer::Key>,
    ) -> download::PendingBody {
        if range.is_empty() {
            return download::PendingBody::Complete(Default::default());
        }
        let long = Patience::long();
        let (mut feed, download) = match window() {
            Ok(window) => pace::download(window, Until(long.clone())),
            Err(_) => pace::download(1, Until(long.clone())),
        };
        tokio::task::spawn_blocking(move || {
            let _pin = pin;
            let layout = &self;
            // Read ahead in order. A closed connection stops after the pages
            // already requested.
            let result = std::thread::scope(|scope| -> io::Result<()> {
                // After an error, the other pages are no longer needed.
                let _until = Until(long.clone());
                let mut tasks = VecDeque::new();
                let mut pos = 0;
                'parts: for part in entry.parts {
                    if pos + part.size <= range.start {
                        pos += part.size;
                        continue;
                    }
                    if pos >= range.end {
                        break;
                    }
                    let key = layout.unlock(&part, customer.as_ref())?.map(Arc::new);
                    let pages = layout.known_pages(&part)?;
                    for (n, page) in pages.iter().enumerate() {
                        if pos >= range.end {
                            break 'parts;
                        }
                        let end = pos + page.len as u64;
                        if end > range.start {
                            let start = range.start.saturating_sub(pos) as usize;
                            let stop = (range.end.min(end) - pos) as usize;
                            let (key, pages) = (key.clone(), pages.clone());
                            // Before the first page the client can still get an error.
                            let begun = pos > range.start;
                            let patience = if begun {
                                long.clone()
                            } else {
                                Patience::none()
                            };
                            let extra = feed.admit(&mut tasks)?;
                            let task = scope.spawn(move || {
                                let key = key.as_deref().unwrap_or(&layout.key);
                                let (bytes, _) = patience
                                    .keep(|| layout.read_page(&pages[n], false, Some(key)))?;
                                Ok(hyper::body::Bytes::from(bytes).slice(start..stop))
                            });
                            tasks.push_back((task, extra));
                        }
                        pos = end;
                    }
                }
                tasks.into_iter().try_for_each(|task| feed.deliver(task))
            });
            if let Err(e) = result {
                feed.fail(e);
            }
        });
        download::PendingBody::Paced(download)
    }
    pub(super) fn verify_part(
        &self,
        part: &PartRef,
        live: &mut BTreeSet<String>,
    ) -> io::Result<usize> {
        self.inspect_part(part, live, &|| true)
    }
    fn inspect_part(
        &self,
        part: &PartRef,
        live: &mut BTreeSet<String>,
        running: &impl Fn() -> bool,
    ) -> io::Result<usize> {
        let mut repaired = 0;
        live.insert(format!("part-{}", part.id));
        let mut hash = Md5::new();
        let opaque = part.needs_customer();
        let key = if opaque {
            None
        } else {
            self.part_cipher(part)?
        };
        let key = (!opaque).then(|| key.as_ref().unwrap_or(&self.key));
        for p in self.pages(part)? {
            if !running() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            live.insert(format!("{}.shard", p.id));
            let (plain, fixed) = self.read_page(&p, true, key)?;
            repaired += usize::from(fixed);
            hash.update(plain);
        }
        if !opaque && format!("{:x}", hash.finalize()) != part.etag {
            return Err(invalid());
        }
        Ok(repaired)
    }
    pub(super) fn scrub(&self, gc: bool) -> io::Result<()> {
        self.scan(gc, || true)
    }
    pub(super) fn scan(&self, gc: bool, running: impl Fn() -> bool) -> io::Result<()> {
        if self.nodes.is_some() {
            if gc {
                return Err(io::Error::other(
                    "network stripe GC requires distributed fencing",
                ));
            }
            return self.scan_nodes(running);
        }
        let mut live = BTreeSet::new();
        let mut repaired = 0;
        let buckets: BTreeSet<String> = self.load("buckets")?;
        for b in buckets {
            if !running() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let (_, cat) = self.catalog(&format!("bucket-{b}"))?;
            let objects = cat.objects.all().map_err(io::Error::other)?;
            let objects = objects.flat_map(|(_, e)| &e.parts);
            let mut staged = Vec::new();
            for (id, upload) in &cat.uploads {
                staged.extend(self.parts(id, upload)?.into_values());
            }
            let history = cat.features.entries().map_err(io::Error::other)?;
            let history = history.flat_map(|e| &e.parts);
            for part in objects.chain(&staged).chain(history) {
                repaired += self.inspect_part(part, &mut live, &running)?;
            }
        }
        // No deletion until the entire reachable graph has authenticated.
        let mut orphaned = 0;
        for dir in self.volumes.iter().chain([&self.root]) {
            for entry in dir.read_dir()? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let token = if dir == &self.root {
                    name.strip_prefix("part-")
                } else {
                    name.strip_suffix(".shard")
                };
                if token
                    .or_else(|| name.strip_prefix(".pending-"))
                    .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    && !live.contains(name)
                    && entry.file_type()?.is_file()
                {
                    orphaned += 1;
                    if gc {
                        fs::remove_file(entry.path())?;
                    }
                }
            }
            if gc {
                sync(dir)?
            }
        }
        println!(
            "verified_files={} repaired={repaired} orphaned={orphaned} gc={gc}",
            live.len(),
        );
        Ok(())
    }
}

impl Entry {
    pub(super) fn kms_arn(&self) -> io::Result<Option<String>> {
        let mut key = None;
        for (index, part) in self.parts.iter().enumerate() {
            let current = part
                .material
                .as_deref()
                .filter(|m| !sealed_parts::customer::is(m))
                .map(|m| {
                    sealed_parts::kms::fields(m)
                        .map(|v| v.0.to_owned())
                        .map_err(|_| invalid())
                })
                .transpose()?;
            if index != 0 && key != current {
                return Err(invalid());
            }
            key = current;
        }
        Ok(key)
    }
}

impl Layout {
    pub(super) fn binding(&self, id: &str) -> Vec<u8> {
        format!("cutie/stripe-v1/{}/part/{id}", self.id).into_bytes()
    }
    pub(super) fn part_cipher(&self, part: &PartRef) -> io::Result<Option<LessSafeKey>> {
        let Some(value) = part.material.as_deref() else {
            return Ok(None);
        };
        sealed_parts::kms::fields(value).map_err(|_| invalid())?;
        let bytes = sealed_parts::kms::decode(value, &self.binding(&part.id), "objects")
            .map_err(|_| invalid())?;
        Ok(Some(LessSafeKey::new(
            UnboundKey::new(&aead::AES_256_GCM, &bytes).map_err(|_| invalid())?,
        )))
    }
    pub(super) fn check_entry_key(&self, entry: &Entry) -> io::Result<()> {
        if entry.kms_arn()?.is_some() {
            for part in &entry.parts {
                self.part_cipher(part)?;
            }
        }
        Ok(())
    }
    pub(super) fn check_object_keys(&self) -> io::Result<()> {
        let buckets: BTreeSet<String> = self.load("buckets")?;
        for bucket in buckets {
            let (_, c) = self.catalog(&format!("bucket-{bucket}"))?;
            let objects = c.objects.all().map_err(io::Error::other)?;
            let history = c.features.entries().map_err(io::Error::other)?;
            for entry in objects.map(|(_, e)| e).chain(history) {
                self.check_entry_key(entry)?;
            }
        }
        Ok(())
    }
    pub(super) fn update_key(&self, entry: &mut Entry, arn: &str) -> io::Result<()> {
        use sealed_parts::kms;
        use zeroize::Zeroizing;
        self.check_entry_key(entry)?;
        if entry.parts.is_empty() {
            return Err(invalid());
        }
        for part in &mut entry.parts {
            if let Some(material) = part.material.as_ref() {
                // Rewrap only the data key. The immutable stripe and its ID stay fixed.
                let binding = self.binding(&part.id);
                let mut raw = kms::decode(material, &binding, "objects").map_err(|_| invalid())?;
                part.material = Some(kms::wrap(arn, &binding, &mut raw).map_err(|_| invalid())?);
            } else {
                // A copy can share direct-key ciphertext. Give this object new
                // immutable pages so conversion never affects another key.
                let mut raw = Zeroizing::new(random::<32>()?);
                let dek = LessSafeKey::new(
                    UnboundKey::new(&aead::AES_256_GCM, raw.as_ref()).map_err(|_| invalid())?,
                );
                let mut pages = vec![];
                let old = self.pages(part)?;
                let (names, run) = self.reserve(old.len(), None)?;
                for (p, id) in old.iter().zip(names) {
                    let (bytes, _) = self.read_page(p, true, Some(&self.key))?;
                    pages.push(self.write_with(id, bytes, &dek, &Patience::long())?);
                }
                part.id = id()?;
                part.material = Some(
                    kms::wrap(arn, &self.binding(&part.id), raw.as_mut()).map_err(|_| invalid())?,
                );
                self.save_pages(&part.id, &pages)?;
                run.settle();
            }
            self.verify_part(part, &mut BTreeSet::new())?;
        }
        Ok(())
    }
}
