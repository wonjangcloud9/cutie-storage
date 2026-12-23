//! Check every stored part on the shard nodes and rebuild what is missing.
//!
//! A scan of a large cluster takes hours, so it must not hold a request pin
//! for that long: sweeps wait for pins. It works in short batches. Each takes
//! a pin and looks again whether its parts are still in use. A part that is in
//! use while the pin exists cannot be collected before the pin ends, and one
//! that is not must be left alone: rebuilding a shard that a sweep removes at
//! the same moment would leave it behind forever.
use super::*;
use std::{
    collections::{HashSet, VecDeque},
    sync::atomic::{AtomicUsize, Ordering},
};

const BATCH_PARTS: usize = 256;
// Small parts at a time, for each page that a large one has in flight. Their
// memory is bounded by BATCH_BYTES.
const NEIGHBOURS: usize = 4;
const BATCH_BYTES: u64 = 64 * 1024 * 1024;
// Parts up to this size are checked next to each other, larger ones by page.
const SMALL: u64 = 16 * 1024 * 1024;
// So many failures in a row mean that the nodes are away, not the data.
const HOPELESS: usize = 32;
const NAMED: usize = 10;

struct Unit<'a> {
    // The upload of a staged part, or the key of an object.
    upload: Option<&'a str>,
    key: &'a str,
    part: &'a PartRef,
}
#[derive(Default)]
pub(super) struct Tally {
    files: usize,
    repaired: usize,
    failed: usize,
    streak: usize,
}
impl Tally {
    pub(super) fn checked(&self) -> bool {
        self.files > 0
    }
    pub(super) fn failed(&self) -> bool {
        self.failed > 0
    }
    fn add(&mut self, part: &PartRef, result: io::Result<(usize, usize)>) -> io::Result<()> {
        match result {
            Ok((files, repaired)) => {
                self.files += files;
                self.repaired += repaired;
                self.streak = 0;
            }
            Err(e) => {
                self.failed += 1;
                self.streak += 1;
                if self.failed <= NAMED {
                    eprintln!("stripe scan could not verify part-{}: {e}", part.id);
                }
                if self.streak >= HOPELESS {
                    return Err(io::Error::other("too many parts in a row failed"));
                }
            }
        }
        Ok(())
    }
}

impl Layout {
    pub(super) fn scan_nodes(&self, running: impl Fn() -> bool) -> io::Result<()> {
        let mut tally = Tally::default();
        let buckets: BTreeSet<String> = self.load("buckets")?;
        for bucket in buckets {
            self.scan_bucket(&bucket, &running, &mut tally)?;
        }
        println!(
            "verified_files={} repaired={} gc=false",
            tally.files, tally.repaired
        );
        if tally.failed > 0 {
            return Err(io::Error::other(format!(
                "{} parts could not be verified or repaired",
                tally.failed
            )));
        }
        Ok(())
    }
    // None if the bucket is gone.
    pub(super) fn current(&self, bucket: &str) -> io::Result<Option<Catalog>> {
        let buckets: BTreeSet<String> = self.load("buckets")?;
        if !buckets.contains(bucket) {
            return Ok(None);
        }
        Ok(Some(
            self.catalog(&bucket_file(bucket).map_err(io::Error::other)?)?
                .1,
        ))
    }
    fn scan_bucket(
        &self,
        bucket: &str,
        running: &impl Fn() -> bool,
        tally: &mut Tally,
    ) -> io::Result<()> {
        // Load the whole list while its leaves are protected.
        let pin = self.pin_gc()?;
        let Some(catalog) = self.current(bucket)? else {
            return Ok(());
        };
        let mut staged = Vec::new();
        for (id, upload) in &catalog.uploads {
            for part in self.parts(id, upload)?.into_values() {
                staged.push((id, part));
            }
        }
        let objects = catalog.objects.all().map_err(io::Error::other)?;
        let history = catalog.features.history.all().map_err(io::Error::other)?;
        drop(pin);
        let stored = objects
            .map(|(k, e)| (k, std::slice::from_ref(e)))
            .chain(history.map(|(k, list)| (k, list.as_slice())))
            .flat_map(|(key, list)| {
                list.iter()
                    .flat_map(move |e| e.parts.iter().map(move |p| (key, p)))
            })
            .map(|(key, part)| Unit {
                upload: None,
                key,
                part,
            });
        let staged = staged.iter().map(|(id, part)| Unit {
            upload: Some(id),
            key: "",
            part,
        });
        // Copies of an object may share a part.
        let mut seen = HashSet::new();
        let mut units = stored
            .chain(staged)
            .filter(|unit| seen.insert(unit.part.id.as_str()))
            .peekable();
        while let Some(first) = units.next() {
            if !running() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if first.part.size > SMALL {
                self.scan_large(bucket, &first, running, tally)?;
                continue;
            }
            let mut bytes = first.part.size;
            let mut batch = vec![first];
            while batch.len() < BATCH_PARTS
                && let Some(unit) =
                    units.next_if(|u| u.part.size <= SMALL && bytes + u.part.size <= BATCH_BYTES)
            {
                bytes += unit.part.size;
                batch.push(unit);
            }
            self.scan_small(bucket, batch, tally)?;
        }
        Ok(())
    }
    /// Check and repair one part, if it is still in use.
    pub(super) fn scan_part(
        &self,
        bucket: &str,
        upload: Option<&str>,
        key: &str,
        part: &PartRef,
        running: &impl Fn() -> bool,
        tally: &mut Tally,
    ) -> io::Result<()> {
        let unit = Unit { upload, key, part };
        if part.size > SMALL {
            return self.scan_large(bucket, &unit, running, tally);
        }
        self.scan_small(bucket, vec![unit], tally)
    }
    /// Which of these parts are still in use. Call it with a pin.
    fn in_use(&self, bucket: &str, units: &[Unit]) -> io::Result<Vec<bool>> {
        let Some(catalog) = self.current(bucket)? else {
            return Ok(vec![false; units.len()]);
        };
        let mut uploads: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
        units
            .iter()
            .map(|unit| {
                let id = &unit.part.id;
                if let Some(name) = unit.upload {
                    if !uploads.contains_key(name) {
                        let parts = match catalog.uploads.get(name) {
                            Some(upload) => self.parts(name, upload)?,
                            None => Default::default(),
                        };
                        uploads.insert(name, parts.into_values().map(|p| p.id).collect());
                    }
                    return Ok(uploads[name].contains(id));
                }
                let object = catalog.objects.get(unit.key).map_err(io::Error::other)?;
                let history = &catalog.features.history;
                let history = history.get(unit.key).map_err(io::Error::other)?;
                let mut entries = object.into_iter().chain(history.into_iter().flatten());
                Ok(entries.any(|e| e.parts.iter().any(|p| p.id == *id)))
            })
            .collect()
    }
    fn scan_small(&self, bucket: &str, mut batch: Vec<Unit>, tally: &mut Tally) -> io::Result<()> {
        let _pin = self.pin_gc()?;
        let mut used = self.in_use(bucket, &batch)?.into_iter();
        batch.retain(|_| used.next() == Some(true));
        let window = NEIGHBOURS * disk::window().map_err(io::Error::other)?;
        let next = AtomicUsize::new(0);
        let work = || {
            let mut done = Vec::new();
            while let Some(unit) = batch.get(next.fetch_add(1, Ordering::Relaxed)) {
                let mut files = BTreeSet::new();
                let result = self.verify_part(unit.part, &mut files);
                done.push((unit.part, result.map(|repaired| (files.len(), repaired))));
            }
            done
        };
        let results = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..window.min(batch.len()))
                .map(|_| scope.spawn(work))
                .collect();
            tasks
                .into_iter()
                .map(|task| task.join().map_err(|_| invalid()))
                .collect::<io::Result<Vec<_>>>()
        })?;
        for (part, result) in results.into_iter().flatten() {
            tally.add(part, result)?;
        }
        Ok(())
    }
    // One large part, read ahead in order for its MD5.
    fn scan_large(
        &self,
        bucket: &str,
        unit: &Unit,
        running: &impl Fn() -> bool,
        tally: &mut Tally,
    ) -> io::Result<()> {
        let window = disk::window().map_err(io::Error::other)?;
        let mut pages: Option<Vec<Page>> = None;
        let mut hash = Md5::new();
        let (mut at, mut repaired) = (0, 0);
        let opaque = unit.part.needs_customer();
        loop {
            if !running() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let _pin = self.pin_gc()?;
            if !self.in_use(bucket, std::slice::from_ref(unit))?[0] {
                return Ok(());
            }
            let slice = || -> io::Result<bool> {
                if pages.is_none() {
                    pages = Some(self.pages(unit.part)?);
                }
                let pages = pages.as_deref().unwrap_or_default();
                let key = if opaque {
                    None
                } else {
                    self.part_cipher(unit.part)?
                };
                let key = (!opaque).then(|| key.as_ref().unwrap_or(&self.key));
                let end = pages.len().min(at + BATCH_BYTES as usize / PAGE);
                std::thread::scope(|scope| {
                    let mut tasks = VecDeque::with_capacity(window);
                    let mut take = |task| -> io::Result<()> {
                        let (plain, fixed): (Vec<u8>, bool) = disk::joined(task)?;
                        repaired += usize::from(fixed);
                        hash.update(plain);
                        Ok(())
                    };
                    for page in &pages[at..end] {
                        if tasks.len() == window
                            && let Some(task) = tasks.pop_front()
                        {
                            take(task)?;
                        }
                        tasks.push_back(scope.spawn(move || self.read_page(page, true, key)));
                    }
                    tasks.into_iter().try_for_each(take)
                })?;
                at = end;
                Ok(at == pages.len())
            };
            let result = match { slice }() {
                Ok(false) => continue,
                Ok(true) if !opaque && format!("{:x}", hash.finalize()) != unit.part.etag => {
                    Err(invalid())
                }
                Ok(true) => Ok((at + 1, repaired)),
                Err(e) => Err(e),
            };
            return tally.add(unit.part, result);
        }
    }
}
