//! Store a large body while it arrives, without a copy on the gateway's disk.
//!
//! A client may need hours for one part, so an upload must not hold a request
//! pin: sweeps wait for pins. It holds an upload key instead, and its pages
//! are registered under that key. A sweep skips the pages of uploads
//! that still have their key. Before the pages become a part, the request
//! takes a normal pin and proves that the key never went away.
use super::*;
use std::collections::VecDeque;
use tokio::task::JoinHandle;

type Stored = (Vec<Page>, Arc<consensus::Pin>, Arc<consensus::Run>);
pub(in crate::store) struct Intake {
    layout: Arc<Layout>,
    // Every running page write holds a reference, so an aborted request
    // releases its key only after the last shard has been written.
    key: Arc<consensus::Pin>,
    // The body key of an SSE-C part.
    cipher: Option<Arc<LessSafeKey>>,
    window: usize,
    names: std::vec::IntoIter<String>,
    // Shared with the writes, like the key.
    run: Arc<consensus::Run>,
    tasks: VecDeque<JoinHandle<io::Result<Page>>>,
    pages: Vec<Page>,
    pending: Vec<u8>,
    // Without a client nobody needs the pages that still wait for a node.
    until: disk::Until,
    size: usize,
    len: usize,
}
impl Intake {
    pub(super) async fn open(
        layout: &Arc<Layout>,
        size: usize,
        cipher: Option<Arc<LessSafeKey>>,
    ) -> S3Result<Option<Self>> {
        // Without a collector, the pages of a failed upload would stay forever.
        if size <= PAGE || !layout.raft.as_ref().is_some_and(|r| r.collects()) {
            return Ok(None);
        }
        let window = disk::window().map_err(internal)?;
        let l = layout.clone();
        let (key, (names, run)) = tokio::task::spawn_blocking(move || {
            let key = l.pin_upload()?;
            let names = l.reserve(size.div_ceil(PAGE), Some(&key))?;
            io::Result::Ok((key, names))
        })
        .await
        .map_err(internal)?
        .map_err(|_| s3_error!(ServiceUnavailable))?;
        Ok(Some(Self {
            layout: layout.clone(),
            key: Arc::new(key),
            cipher,
            window,
            names: names.into_iter(),
            run: Arc::new(run),
            tasks: VecDeque::with_capacity(window),
            pages: Vec::with_capacity(size.div_ceil(PAGE)),
            pending: Vec::new(),
            until: disk::Until(disk::Patience::long()),
            size,
            len: 0,
        }))
    }
    pub(in crate::store) fn len(&self) -> usize {
        self.len
    }
    pub(in crate::store) async fn push(
        &mut self,
        mut data: &[u8],
        hashes: &mut ingest::Hashes,
    ) -> S3Result<()> {
        if data.len() > self.size - self.len {
            return Err(s3_error!(IncompleteBody));
        }
        while !data.is_empty() {
            if self.pending.capacity() == 0 {
                let left = PAGE.min(self.size - self.len);
                self.pending
                    .try_reserve_exact(left)
                    .map_err(|_| s3_error!(SlowDown))?;
            }
            let (now, later) = data.split_at(data.len().min(PAGE - self.pending.len()));
            self.pending.extend_from_slice(now);
            self.len += now.len();
            data = later;
            if self.pending.len() == PAGE {
                self.send(hashes).await?;
            }
        }
        Ok(())
    }
    async fn send(&mut self, hashes: &mut ingest::Hashes) -> S3Result<()> {
        // A full window stops reading from the client.
        let mut extra = None;
        while !self.tasks.is_empty() {
            if self.tasks.len() < self.window {
                extra = pace::Extra::take();
            }
            if extra.is_some() {
                break;
            }
            self.next().await?;
        }
        let page = std::mem::take(&mut self.pending);
        let name = self.names.next().ok_or_else(|| internal(invalid()))?;
        tokio::task::block_in_place(|| hashes.update(&page));
        let (layout, hold) = (self.layout.clone(), (self.key.clone(), self.run.clone()));
        let patience = self.until.0.clone();
        let cipher = self.cipher.clone().unwrap_or_else(|| layout.key.clone());
        self.tasks.push_back(tokio::task::spawn_blocking(move || {
            // The task holds them until its last shard is written.
            let _hold = (hold, extra);
            layout.write_with(name, page, &cipher, &patience)
        }));
        Ok(())
    }
    async fn next(&mut self) -> S3Result<()> {
        if let Some(task) = self.tasks.pop_front() {
            let page = task.await.map_err(internal)?.map_err(internal)?;
            self.pages.push(page);
        }
        Ok(())
    }
    /// Wait until every page is durable.
    pub(in crate::store) async fn finish(&mut self, hashes: &mut ingest::Hashes) -> S3Result<()> {
        if !self.pending.is_empty() {
            self.send(hashes).await?;
        }
        while !self.tasks.is_empty() {
            self.next().await?;
        }
        Ok(())
    }
    /// The pages and the key that protects them. Call it with a request pin.
    pub(super) fn into_pages(self) -> io::Result<Stored> {
        let stored: usize = self.pages.iter().map(|p| p.len).sum();
        if !self.tasks.is_empty() || !self.pending.is_empty() || stored != self.len {
            return Err(invalid());
        }
        self.key.prove()?;
        Ok((self.pages, self.key, self.run))
    }
}
