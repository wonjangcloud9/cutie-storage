//! One commit for changes that reach a bucket at the same time.
//!
//! Every change replaces the catalog root of its bucket, so changes are taken in
//! turn and each costs a round of etcd consensus. While one commit is on its way
//! others arrive. They form a group: its leader loads the catalog once, every
//! member makes its change on top of those before it, and one transaction
//! publishes them all.
//!
//! What a member may rely on does not change. Its conditions, policies and locks
//! are judged on the catalog that its change replaces. The transaction proves the
//! request pins of all members. A failed change leaves no trace in the group. And
//! nobody is answered, not even with an error, before the outcome is known,
//! because the answer may rest on what another member did.
use super::*;
use std::{
    cell::RefCell,
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Condvar, MutexGuard, OnceLock},
    time::Instant,
};

// Keeps the operations of a group well below the 128 that etcd accepts.
const MEMBERS: usize = 32;
// Members that were seen waiting are awake soon. Never wait long for one.
const GATHER: Duration = Duration::from_millis(100);

type Pin = (String, String);
thread_local! {
    static OTHERS: RefCell<Vec<Pin>> = const { RefCell::new(Vec::new()) };
}
/// The pins of the other members, while this thread commits for them.
pub(super) fn others() -> Vec<Pin> {
    OTHERS.with(|o| o.borrow().clone())
}

#[derive(Default)]
pub(super) struct Lanes(Mutex<HashMap<String, Arc<Lane>>>);
#[derive(Default)]
struct Lane {
    state: Mutex<State>,
    changed: Condvar,
}
#[derive(Default)]
struct State {
    // Someone loads, gathers or commits.
    busy: bool,
    // Who waits, in order of arrival, and whether it may join a group. The
    // first one leads next, so nobody is overtaken again and again.
    waiting: BTreeMap<u64, bool>,
    next: u64,
    open: Option<Group>,
}
struct Group {
    revision: i64,
    catalog: Catalog,
    // Uploads with records of their own, before any change.
    uploads: BTreeSet<String>,
    pins: BTreeSet<Pin>,
    members: usize,
    room: usize,
    // The last ticket that this group waits for.
    last: u64,
    // Whether any member succeeded.
    dirty: bool,
    outcome: Arc<OnceLock<Outcome>>,
}
#[derive(Clone)]
enum Outcome {
    Published,
    // Another gateway definitely published first.
    Beaten,
    // A pin of some member expired. Nothing was published.
    Unproven,
    Failed(io::ErrorKind, String),
}
/// What became of one change.
pub(super) enum Step<T> {
    Done(T),
    Again,
    // The same, but the change must not depend on others.
    Alone,
}

impl Group {
    fn apply<T>(&mut self, f: impl FnOnce(&mut Catalog) -> S3Result<T>) -> S3Result<T> {
        self.members += 1;
        self.pins.extend(consensus::Cluster::held_pin());
        // Maps are shared with the copy until one of them changes.
        let before = self.dirty.then(|| self.catalog.clone());
        let change = || {
            let snapshot = self.catalog.capture(true)?;
            let result = f(&mut self.catalog)?;
            if let Some(snapshot) = snapshot {
                self.catalog.track(snapshot)?;
            }
            Ok(result)
        };
        let result = catch_unwind(AssertUnwindSafe(change))
            .unwrap_or_else(|_| Err(s3_error!(InternalError, "a catalog change panicked")));
        match (&result, before) {
            (Ok(_), _) => self.dirty = true,
            (Err(_), Some(before)) => self.catalog = before,
            // The first change failed. The next one needs a clean catalog.
            (Err(_), None) => self.room = 0,
        }
        result
    }
}

impl Lane {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Changes that panic are caught, so the state is whole at any time.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn settled(&self, mut state: MutexGuard<'_, State>, outcome: &OnceLock<Outcome>) -> Outcome {
        loop {
            if let Some(found) = outcome.get() {
                return found.clone();
            }
            state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}
/// Hands the lane over however its leader ends.
struct Leader<'a> {
    lane: &'a Lane,
    outcome: Arc<OnceLock<Outcome>>,
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        let mut state = self.lane.lock();
        state.busy = false;
        state.open = None;
        let _ = self.outcome.set(Outcome::Failed(
            io::ErrorKind::Other,
            "the commit of a group ended early".into(),
        ));
        drop(state);
        self.lane.changed.notify_all();
    }
}
fn step<T>(outcome: Outcome, result: S3Result<T>) -> S3Result<Step<T>> {
    match outcome {
        Outcome::Published => result.map(Step::Done),
        Outcome::Beaten => Ok(Step::Again),
        Outcome::Unproven => Ok(Step::Alone),
        Outcome::Failed(kind, text) => Err(consensus::conflict(io::Error::new(kind, text))),
    }
}

impl Layout {
    /// Make one change to a bucket, with others that arrive at the same time
    /// unless it has to be `alone`.
    pub(super) fn change<T>(
        &self,
        raft: &consensus::Cluster,
        b: &str,
        alone: bool,
        f: impl FnOnce(&mut Catalog) -> S3Result<T>,
    ) -> S3Result<Step<T>> {
        // Without a pin of its own, a change is only safe if no sweep began
        // since it did, which a transaction for several cannot tell.
        let alone = alone || raft.collects() && consensus::Cluster::held_pin().is_none();
        let name = bucket_file(b)?;
        let lane = {
            let mut lanes = self.lanes.0.lock().map_err(internal)?;
            lanes.entry(name.clone()).or_default().clone()
        };
        let result = self.travel(raft, b, &name, &lane, alone, f);
        let mut lanes = self.lanes.0.lock().map_err(internal)?;
        // The map and this thread hold it. Nobody else can come by now.
        if Arc::strong_count(&lane) == 2 {
            lanes.remove(&name);
        }
        result
    }
    fn travel<T>(
        &self,
        raft: &consensus::Cluster,
        b: &str,
        name: &str,
        lane: &Lane,
        alone: bool,
        f: impl FnOnce(&mut Catalog) -> S3Result<T>,
    ) -> S3Result<Step<T>> {
        let mut state = lane.lock();
        let ticket = state.next;
        state.next += 1;
        state.waiting.insert(ticket, !alone);
        loop {
            if !alone
                && let Some(group) = state
                    .open
                    .as_mut()
                    .filter(|g| g.room > 0 && ticket <= g.last)
            {
                group.room -= 1;
                let result = group.apply(f);
                let outcome = group.outcome.clone();
                state.waiting.remove(&ticket);
                lane.changed.notify_all();
                return step(lane.settled(state, &outcome), result);
            }
            let first = state.waiting.first_key_value();
            if !state.busy && first.is_some_and(|(first, _)| *first == ticket) {
                break;
            }
            state = lane.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        state.busy = true;
        state.waiting.remove(&ticket);
        drop(state);
        let leader = Leader {
            lane,
            outcome: Arc::default(),
        };
        let (revision, mut catalog) = self.open_bucket(raft, b, name)?;
        self.note(b, revision, &catalog)?;
        let uploads = catalog.staged();
        catalog.expire();
        let mut group = Group {
            revision,
            catalog,
            uploads,
            pins: BTreeSet::new(),
            members: 0,
            room: MEMBERS - 1,
            last: 0,
            dirty: false,
            outcome: leader.outcome.clone(),
        };
        let result = group.apply(f);
        let mut state = lane.lock();
        let ready = state.waiting.iter().filter(|(_, joins)| **joins);
        let ready: Vec<u64> = ready.map(|(n, _)| *n).take(group.room).collect();
        if !alone && let Some(last) = ready.last() {
            (group.room, group.last) = (ready.len(), *last);
            state.open = Some(group);
            lane.changed.notify_all();
            let deadline = Instant::now() + GATHER;
            while state.open.as_ref().is_some_and(|g| g.room > 0)
                && let Some(left) = deadline.checked_duration_since(Instant::now())
            {
                let woken = lane.changed.wait_timeout(state, left);
                state = woken.unwrap_or_else(|e| e.into_inner()).0;
            }
            group = state.open.take().ok_or_else(|| internal(invalid()))?;
        }
        drop(state);
        let outcome = self.commit_group(raft, b, name, group);
        let _ = leader.outcome.set(outcome.clone());
        drop(leader);
        step(outcome, result)
    }
    fn commit_group(
        &self,
        raft: &consensus::Cluster,
        b: &str,
        name: &str,
        mut group: Group,
    ) -> Outcome {
        if !group.dirty {
            return Outcome::Published;
        }
        let mine = consensus::Cluster::held_pin();
        let pins = group.pins.into_iter().filter(|p| Some(p) != mine.as_ref());
        OTHERS.with(|o| o.replace(pins.collect()));
        let (now, later) = self.markers(raft, &group.uploads, &group.catalog.staged());
        let result = self.commit_catalogs(
            raft,
            &[(name, group.revision)],
            &mut [(name, &mut group.catalog)],
            Vec::new(),
            now,
        );
        let outcome = match result {
            Ok(()) => {
                for batch in later.chunks(100) {
                    // The uploads are gone. A failure here leaves unused keys only.
                    let _ = raft.transact(Vec::new(), batch.to_vec());
                }
                // etcd gave the new catalog a higher revision than the old one.
                let _ = self.note(b, group.revision + 1, &group.catalog);
                Outcome::Published
            }
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => Outcome::Beaten,
            Err(e) if group.members > 1 && e.to_string() == LOST_PIN => Outcome::Unproven,
            Err(e) => Outcome::Failed(e.kind(), e.to_string()),
        };
        OTHERS.with(|o| o.take());
        outcome
    }
    /// The catalog of a bucket, read together with the list that names it.
    pub(super) fn open_bucket(
        &self,
        raft: &consensus::Cluster,
        b: &str,
        name: &str,
    ) -> S3Result<(i64, Catalog)> {
        let (index, found) = raft.read_two("buckets", name).map_err(internal)?;
        let buckets: BTreeSet<String> = self.decode("buckets", index.1).map_err(internal)?;
        if !buckets.contains(b) {
            return Err(s3_error!(NoSuchBucket));
        }
        // A listed bucket without a catalog is damage, never an empty bucket.
        let (revision, data) = found.ok_or_else(|| internal(invalid()))?;
        let catalog = self.decode(name, data).map_err(internal)?;
        Ok((revision, self.attached(catalog)))
    }
}
