use super::*;
fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}
impl Layout {
    pub(super) fn write_page(&self, bytes: Vec<u8>) -> io::Result<Page> {
        let id = id()?;
        let len = bytes.len();
        let mut data = seal(&self.key, &format!("{}/page/{id}", self.id), bytes)?;
        if !data.len().is_multiple_of(2) {
            data.push(0)
        }
        let (a, b) = data.split_at(data.len() / 2);
        let parity = xor(a, b);
        let shards = [a, b, &parity];
        let hashes = shards.map(digest);
        for (dir, shard) in self.volumes.iter().zip(shards) {
            atomic(&dir.join(format!("{id}.shard")), shard)?
        }
        Ok(Page { id, hashes, len })
    }
    fn read_page(&self, page: &Page, strict: bool) -> io::Result<(Vec<u8>, bool)> {
        if page.len == 0 || page.len > PAGE {
            return Err(invalid());
        }
        let n = (page.len + 28).div_ceil(2);
        let name = format!("{}.shard", page.id);
        let mut shards: [Vec<u8>; 3] = Default::default();
        let mut missing = None;
        for (i, v) in self.volumes.iter().enumerate() {
            match read(&v.join(&name), n) {
                Ok(bytes) if bytes.len() == n && digest(&bytes) == page.hashes[i] => {
                    shards[i] = bytes
                }
                _ if missing.is_some() => return Err(invalid()),
                _ => missing = Some(i),
            }
        }
        if let Some(i) = missing {
            let recovered = xor(&shards[(i + 1) % 3], &shards[(i + 2) % 3]);
            if digest(&recovered) != page.hashes[i] {
                return Err(invalid());
            }
            shards[i] = recovered;
        }
        let mut data = [shards[0].as_slice(), shards[1].as_slice()].concat();
        data.truncate(page.len + 28);
        let plain = unseal(&self.key, &format!("{}/page/{}", self.id, page.id), data)?;
        if let Some(i) = missing
            && let Err(e) = self
                .check_volumes()
                .and_then(|_| atomic(&self.volumes[i].join(name), &shards[i]))
        {
            if strict {
                return Err(e);
            }
            eprintln!("stripe read recovered from parity, repair deferred for volume {i}");
            return Ok((plain, false));
        }
        Ok((plain, missing.is_some()))
    }
    pub(super) fn stage(
        &self,
        body: ingest::Body,
        etag: String,
        crc: Option<String>,
        sha: Option<String>,
    ) -> S3Result<PartRef> {
        self.check_volumes().map_err(internal)?;
        let size = body.len() as u64;
        let mut pages = Vec::new();
        let mut pending = Vec::with_capacity(PAGE.min(body.len()));
        body.replay(|_, bytes| {
            pending.extend_from_slice(bytes);
            if pending.len() >= PAGE {
                pages.push(
                    self.write_page(std::mem::take(&mut pending))
                        .map_err(internal)?,
                );
            }
            Ok(())
        })?;
        if !pending.is_empty() {
            pages.push(self.write_page(pending).map_err(internal)?)
        }
        let id = id().map_err(internal)?;
        self.record(&format!("part-{id}"), &pages)
            .map_err(internal)?;
        Ok(PartRef {
            id,
            size,
            etag,
            crc,
            sha,
        })
    }
    fn pages(&self, part: &PartRef) -> io::Result<Vec<Page>> {
        let pages: Vec<Page> = self.load(&format!("part-{}", part.id))?;
        if pages.iter().map(|p| p.len as u64).sum::<u64>() != part.size {
            return Err(invalid());
        }
        Ok(pages)
    }
    pub(super) fn stream(
        self: Arc<Self>,
        entry: Entry,
        range: std::ops::Range<u64>,
    ) -> download::PendingBody {
        if range.is_empty() {
            return download::PendingBody::Complete(Default::default());
        }
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tokio::task::spawn_blocking(move || {
            let send = || -> io::Result<()> {
                let mut pos = 0;
                for part in entry.parts {
                    if pos + part.size <= range.start {
                        pos += part.size;
                        continue;
                    }
                    for page in self.pages(&part)? {
                        if tx.is_closed() || pos >= range.end {
                            return Ok(());
                        }
                        let end = pos + page.len as u64;
                        if end > range.start {
                            let (bytes, _) = self.read_page(&page, false)?;
                            let start = range.start.saturating_sub(pos) as usize;
                            let stop = (range.end.min(end) - pos) as usize;
                            if tx
                                .blocking_send(Ok(
                                    hyper::body::Bytes::from(bytes).slice(start..stop)
                                ))
                                .is_err()
                            {
                                return Ok(());
                            }
                        }
                        pos = end;
                    }
                }
                Ok(())
            };
            if let Err(e) = send() {
                let _ = tx.blocking_send(Err(e));
            }
        });
        download::PendingBody::Streaming(rx)
    }
    pub(super) fn verify_part(
        &self,
        part: &PartRef,
        live: &mut BTreeSet<String>,
    ) -> io::Result<usize> {
        let mut repaired = 0;
        live.insert(format!("part-{}", part.id));
        let mut hash = Md5::new();
        for p in self.pages(part)? {
            live.insert(format!("{}.shard", p.id));
            let (plain, fixed) = self.read_page(&p, true)?;
            repaired += usize::from(fixed);
            hash.update(plain);
        }
        if format!("{:x}", hash.finalize()) != part.etag {
            return Err(invalid());
        }
        Ok(repaired)
    }
    pub(super) fn scrub(&self, gc: bool) -> io::Result<()> {
        let mut live = BTreeSet::new();
        let mut repaired = 0;
        let buckets: BTreeSet<String> = self.load("buckets")?;
        for b in buckets {
            let cat: Catalog = self.load(&format!("bucket-{b}"))?;
            let objects = cat.objects.values().flat_map(|e| &e.parts);
            let uploads = cat.uploads.values().flat_map(|u| u.parts.values());
            for part in objects.chain(uploads) {
                repaired += self.verify_part(part, &mut live)?;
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
