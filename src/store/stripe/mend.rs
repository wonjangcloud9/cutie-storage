//! Complete parts that were written while a shard node was away.
//!
//! Two of three shards are enough to accept a write, but such a part has no
//! redundancy left. The periodic scan would find it after up to a full round.
//! So a gateway leaves a note in etcd, and the process that repairs looks for
//! notes every few seconds and completes these parts as soon as the node is back.
//!
//! A note says where the part belongs, because only a part that is in use while
//! a pin exists may be repaired (see `scan`). Notes are hints: losing one only
//! leaves the part to the scan.
use super::{scan::Tally, *};
use base64::Engine as _;
use serde_json::json;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const EVERY: Duration = Duration::from_secs(5);
const LONGEST: Duration = Duration::from_secs(60);
const BATCH: usize = 256;
// So many failures in a row mean that the node is still away.
const HOPELESS: usize = 3;
// A commit cannot take longer, so the part of an older note is gone.
const COMMIT: u64 = 600;
// Notes that one gateway leaves in an hour. More is a case for the scan.
const HOURLY: u64 = 20_000;

static NOTES: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Note {
    bucket: String,
    key: String,
    upload: Option<String>,
    at: u64,
}

fn allowed() -> bool {
    // The hour in the upper half, the count in the lower.
    let hour = (now() / 3600) << 32;
    let next = |n: u64| {
        let n = if n >> 32 == hour >> 32 { n } else { hour };
        ((n & u64::from(u32::MAX)) < HOURLY).then_some(n + 1)
    };
    NOTES
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, next)
        .is_ok()
}

impl Layout {
    /// Leave a note for a part that has a page with only two shards. Call it before
    /// the commit, so that a crash in between cannot lose it.
    pub(super) fn note_thin(&self, id: &str, bucket: &str, key: &str, upload: Option<&str>) {
        let Some(raft) = self.raft.as_ref().filter(|_| allowed()) else {
            return;
        };
        let write = || -> io::Result<()> {
            let note = serde_json::to_vec(&Note {
                bucket: bucket.into(),
                key: key.into(),
                upload: upload.map(Into::into),
                at: now(),
            })?;
            let value = STANDARD.encode(seal(&self.key, &self.note_name(id), note)?);
            raft.request(
                "put",
                json!({"key":raft.gc_key(&format!("mend/{id}")),"value":value}),
            )?;
            Ok(())
        };
        if let Err(e) = write() {
            eprintln!("stripe repair note failed, the scan will find the part: {e}");
        }
    }
    /// How many parts wait for their third shard.
    fn thin_parts(&self) -> io::Result<i64> {
        let Some(raft) = &self.raft else {
            return Ok(0);
        };
        let found = raft.request(
            "range",
            json!({"key":raft.gc_key("mend/"),"range_end":raft.gc_key("mend0"),"count_only":true}),
        )?;
        // etcd leaves out a count of zero.
        match found["count"].as_str() {
            Some(count) => count.parse().map_err(|_| invalid()),
            None => Ok(0),
        }
    }
    fn answering(&self) -> BTreeMap<String, String> {
        let nodes = self.nodes.as_ref();
        nodes.map(|n| n.disks(&self.id)).unwrap_or_default()
    }
    fn note_name(&self, id: &str) -> String {
        format!("{}/mend/{id}", self.id)
    }
    /// Where the part of a note is in use now. Call it with a pin.
    fn locate(&self, note: &Note, id: &str) -> io::Result<Option<(bool, PartRef)>> {
        let Some(catalog) = self.current(&note.bucket)? else {
            return Ok(None);
        };
        if let Some(name) = &note.upload
            && let Some(upload) = catalog.uploads.get(name)
            && let Some(part) = self
                .parts(name, upload)?
                .into_values()
                .find(|part| part.id == id)
        {
            return Ok(Some((true, part)));
        }
        let object = catalog.objects.get(&note.key).map_err(io::Error::other)?;
        let history = &catalog.features.history;
        let history = history.get(&note.key).map_err(io::Error::other)?;
        Ok(object
            .into_iter()
            .chain(history.into_iter().flatten())
            .flat_map(|entry| &entry.parts)
            .find(|part| part.id == id)
            .map(|part| (false, part.clone())))
    }
    /// Go through the notes after `cursor`. Returns how many parts are complete
    /// again and whether notes are left that cannot be settled yet.
    fn mend(&self, cursor: &mut String, running: &impl Fn() -> bool) -> io::Result<(usize, bool)> {
        let Some(raft) = &self.raft else {
            return Ok((0, false));
        };
        let prefix = raft.gc_key("mend/");
        let prefix = String::from_utf8(STANDARD.decode(prefix).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let page = raft.request(
            "range",
            json!({"key":STANDARD.encode(format!("{prefix}{cursor}")),
                "range_end":raft.gc_key("mend0"),"limit":BATCH.to_string(),
                "sort_order":"ASCEND","sort_target":"KEY"}),
        )?;
        let rows = page["kvs"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let (mut done, mut left, mut streak) = (0, page["more"] == true, 0);
        // Start over after the last note.
        let mut next = String::new();
        for row in rows {
            if !running() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let decode = |v: &serde_json::Value| {
                let text = v.as_str().ok_or_else(invalid)?;
                STANDARD.decode(text).map_err(|_| invalid())
            };
            let name = String::from_utf8(decode(&row["key"])?).map_err(|_| invalid())?;
            let id = name.strip_prefix(&prefix).ok_or_else(invalid)?;
            // The next pass goes on behind a note that fails.
            next = format!("{id}\0");
            let data = unseal(&self.key, &self.note_name(id), decode(&row["value"])?);
            let Ok(note) = data.and_then(|data| Ok(serde_json::from_slice::<Note>(&data)?)) else {
                left = true;
                continue;
            };
            let found = {
                let _pin = self.pin_gc()?;
                self.locate(&note, id)?
            };
            let settled = match &found {
                None => now().saturating_sub(note.at) > COMMIT,
                Some((staged, part)) => {
                    let mut tally = Tally::default();
                    let upload = note.upload.as_deref().filter(|_| *staged);
                    self.scan_part(&note.bucket, upload, &note.key, part, running, &mut tally)?;
                    if tally.failed() {
                        streak += 1;
                    } else if tally.checked() {
                        streak = 0;
                        done += 1;
                    }
                    // It may have moved from its upload to its object meanwhile.
                    tally.checked() && !tally.failed()
                }
            };
            if settled {
                raft.request("deleterange", json!({"key":row["key"]}))?;
            } else {
                left = true;
            }
            if streak == HOPELESS {
                *cursor = next;
                return Ok((done, true));
            }
        }
        *cursor = if page["more"] == true {
            next
        } else {
            String::new()
        };
        Ok((done, left))
    }
}

impl Engine {
    pub(super) fn start_mending(&self) {
        let weak = Arc::downgrade(&self.layout);
        tokio::spawn(async move {
            let mut wait = EVERY;
            let mut cursor = String::new();
            // The nodes that answered after a pass in vain.
            let mut before = None;
            loop {
                // A rolling update stops the next node soon after one is back.
                // So look for its return often, and only then try all parts again.
                let until = Instant::now() + wait;
                loop {
                    let left = until.saturating_duration_since(Instant::now());
                    tokio::time::sleep(left.min(EVERY)).await;
                    if left <= EVERY {
                        break;
                    }
                    let Some(known) = before.clone() else {
                        continue;
                    };
                    let Some(layout) = weak.upgrade() else { return };
                    let now = tokio::task::spawn_blocking(move || layout.answering()).await;
                    if now.is_ok_and(|now| now != known) {
                        break;
                    }
                }
                let Some(layout) = weak.upgrade() else { break };
                let marker = Arc::new(());
                let running = Arc::downgrade(&marker);
                let mut at = std::mem::take(&mut cursor);
                let task = tokio::task::spawn_blocking(move || {
                    let begin = Instant::now();
                    let result = layout.mend(&mut at, &|| running.strong_count() > 0);
                    if let Ok(parts) = layout.thin_parts() {
                        crate::telemetry::thin(parts);
                    }
                    let vain = matches!(&result, Ok((0, true)));
                    let answering = vain.then(|| layout.answering());
                    (at, result, begin.elapsed(), answering)
                });
                let result = task.await;
                drop(marker);
                // Reading the same parts in vain costs more than a short delay.
                wait = match result {
                    Ok((at, Ok((done, left)), spent, answering)) => {
                        cursor = at;
                        before = answering;
                        if done > 0 {
                            crate::telemetry::mended(done as u64);
                            println!("stripe repair completed {done} parts of degraded writes");
                        }
                        if left && done == 0 {
                            LONGEST.min((wait * 2).max(spent))
                        } else {
                            EVERY
                        }
                    }
                    Ok((_, Err(e), ..)) => {
                        eprintln!("stripe repair of degraded writes incomplete: {e}");
                        LONGEST
                    }
                    Err(_) => LONGEST,
                };
            }
        });
    }
}
