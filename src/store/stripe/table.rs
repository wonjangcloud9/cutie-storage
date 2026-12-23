//! The key maps of a bucket catalog. A small map stays inside the catalog
//! record. A large one is split by key order into immutable leaves: a change
//! writes the leaves it touches and one catalog root that names them. Leaves
//! never change, so a gateway may keep them and only has to read the root.
//!
//! Every access can fail, because a leaf may have to be fetched. A failure must
//! never look like a missing key.
use super::*;
use serde::{Deserializer, Serializer, de};
use std::{
    any::Any,
    collections::HashMap,
    ops::Bound,
    sync::{LazyLock, OnceLock},
};

pub(super) const INLINE: usize = 128 * 1024;
const LEAF: usize = 64 * 1024;
// Leaves fetched at once when a caller needs the whole map.
const FETCH: usize = 8;

type Map<V> = BTreeMap<String, V>;
pub(super) trait Value:
    Clone + Serialize + DeserializeOwned + Send + Sync + 'static
{
}
impl<T: Clone + Serialize + DeserializeOwned + Send + Sync + 'static> Value for T {}

static CACHE_MIB: LazyLock<Result<usize, String>> =
    LazyLock::new(|| match std::env::var("CUTIE_STRIPE_CACHE_MIB") {
        Err(std::env::VarError::NotPresent) => Ok(32),
        value => value
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n <= 4096)
            .ok_or_else(|| "CUTIE_STRIPE_CACHE_MIB must be an integer from 0 to 4096".into()),
    });
pub(super) fn cache_limit() -> Result<usize, String> {
    CACHE_MIB.clone().map(|n| n * 1024 * 1024)
}

/// Reads leaves and remembers recent ones, and page lists of parts. Sizes count the encoded bytes.
pub(super) struct Leaves {
    raft: Arc<consensus::Cluster>,
    key: Arc<LessSafeKey>,
    id: String,
    limit: usize,
    cache: Mutex<Cache>,
}
#[derive(Default)]
struct Cache {
    clock: u64,
    bytes: usize,
    items: HashMap<String, (u64, usize, Arc<dyn Any + Send + Sync>)>,
}
impl Leaves {
    pub(super) fn new(
        raft: Arc<consensus::Cluster>,
        key: Arc<LessSafeKey>,
        id: String,
    ) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            raft,
            key,
            id,
            limit: cache_limit()?,
            cache: Mutex::default(),
        }))
    }
    /// An immutable record in the cache, by its unique token.
    pub(super) fn recall<T: Send + Sync + 'static>(&self, token: &str) -> Option<Arc<T>> {
        let mut cache = self.cache.lock().ok()?;
        cache.clock += 1;
        let clock = cache.clock;
        let (used, _, found) = cache.items.get_mut(token)?;
        *used = clock;
        found.clone().downcast().ok()
    }
    pub(super) fn remember<T: Send + Sync + 'static>(
        &self,
        token: &str,
        len: usize,
        value: Arc<T>,
    ) {
        if len > self.limit {
            return;
        }
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        cache.clock += 1;
        let clock = cache.clock;
        let item = (clock, len, value as Arc<dyn Any + Send + Sync>);
        cache.bytes += len;
        if let Some((_, len, _)) = cache.items.insert(token.to_owned(), item) {
            cache.bytes -= len;
        }
        while cache.bytes > self.limit {
            let oldest = cache.items.iter().min_by_key(|(_, (used, ..))| *used);
            let Some(token) = oldest.map(|(token, _)| token.clone()) else {
                break;
            };
            if let Some((_, len, _)) = cache.items.remove(&token) {
                cache.bytes -= len;
            }
        }
    }
    fn fetch<V: Value>(&self, saved: &Saved) -> io::Result<Arc<Map<V>>> {
        if let Some(map) = self.recall::<Map<V>>(&saved.token) {
            return Ok(map);
        }
        let name = saved.name();
        let (_, data) = self.raft.read(&name)?;
        let data = unseal(&self.key, &format!("{}/{name}", self.id), data)?;
        let map: Arc<Map<V>> = Arc::new(serde_json::from_slice(&data)?);
        if data.len() != saved.len || map.is_empty() {
            return Err(invalid());
        }
        self.remember(&saved.token, saved.len, map.clone());
        Ok(map)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Saved {
    token: String,
    len: usize,
}
impl Saved {
    /// Collected like any other immutable catalog segment.
    pub(super) fn name(&self) -> String {
        format!("segment/{}/0", self.token)
    }
}
#[derive(Clone)]
pub(super) struct Leaf<V> {
    // Keys from here up to the next leaf. The first leaf also takes lower ones.
    first: String,
    // None after a change, and for a map inside the catalog record.
    saved: Option<Saved>,
    data: OnceLock<Arc<Map<V>>>,
}
impl<V: Value> Leaf<V> {
    fn new(map: Map<V>) -> Self {
        Self {
            first: map.keys().next().cloned().unwrap_or_default(),
            saved: None,
            data: OnceLock::from(Arc::new(map)),
        }
    }
    pub(super) fn saved(&self) -> Option<&Saved> {
        self.saved.as_ref()
    }
}

#[derive(Clone)]
pub(super) struct Table<V> {
    leaves: Vec<Leaf<V>>,
    source: Option<Arc<Leaves>>,
}
impl<V> Default for Table<V> {
    fn default() -> Self {
        Self {
            leaves: Vec::new(),
            source: None,
        }
    }
}

/// A position between keys.
pub(super) struct Cursor {
    key: String,
    after: bool,
}
impl Cursor {
    pub(super) fn at(key: &str) -> Self {
        Self {
            key: key.to_owned(),
            after: false,
        }
    }
    pub(super) fn after(key: &str) -> Self {
        Self {
            key: key.to_owned(),
            after: true,
        }
    }
    /// Beyond the keys that start with this prefix, except those that continue
    /// with the last code point. A caller still has to skip the latter.
    pub(super) fn beyond(prefix: &str) -> Self {
        Self::at(&format!("{prefix}{}", char::MAX))
    }
}

impl<V: Value> Table<V> {
    pub(super) fn attach(&mut self, source: &Arc<Leaves>) {
        self.source = Some(source.clone());
    }
    pub(super) fn leaves(&self) -> &[Leaf<V>] {
        &self.leaves
    }
    fn index(&self, key: &str) -> usize {
        self.leaves
            .partition_point(|leaf| leaf.first.as_str() <= key)
            .saturating_sub(1)
    }
    pub(super) fn load<'a>(&self, leaf: &'a Leaf<V>) -> io::Result<&'a Arc<Map<V>>> {
        if let Some(map) = leaf.data.get() {
            return Ok(map);
        }
        let saved = leaf.saved.as_ref().ok_or_else(invalid)?;
        let map = self.source.as_ref().ok_or_else(invalid)?.fetch(saved)?;
        Ok(leaf.data.get_or_init(|| map))
    }
    fn map(&self, key: &str) -> S3Result<Option<&Map<V>>> {
        let Some(leaf) = self.leaves.get(self.index(key)) else {
            return Ok(None);
        };
        self.load(leaf).map(|map| Some(&**map)).map_err(internal)
    }
    fn map_mut(&mut self, key: &str) -> S3Result<&mut Map<V>> {
        if self.leaves.is_empty() {
            self.leaves.push(Leaf::new(Map::new()));
        }
        let index = self.index(key);
        self.load(&self.leaves[index]).map_err(internal)?;
        let leaf = &mut self.leaves[index];
        leaf.saved = None;
        let map = leaf.data.get_mut().ok_or_else(|| internal(invalid()))?;
        Ok(Arc::make_mut(map))
    }
    pub(super) fn get(&self, key: &str) -> S3Result<Option<&V>> {
        Ok(self.map(key)?.and_then(|map| map.get(key)))
    }
    pub(super) fn contains_key(&self, key: &str) -> S3Result<bool> {
        Ok(self.get(key)?.is_some())
    }
    pub(super) fn get_mut(&mut self, key: &str) -> S3Result<Option<&mut V>> {
        if !self.contains_key(key)? {
            return Ok(None);
        }
        Ok(self.map_mut(key)?.get_mut(key))
    }
    pub(super) fn insert(&mut self, key: String, value: V) -> S3Result<()> {
        self.map_mut(&key)?.insert(key, value);
        Ok(())
    }
    pub(super) fn remove(&mut self, key: &str) -> S3Result<Option<V>> {
        if !self.contains_key(key)? {
            return Ok(None);
        }
        Ok(self.map_mut(key)?.remove(key))
    }
    pub(super) fn or_default(&mut self, key: &str) -> S3Result<&mut V>
    where
        V: Default,
    {
        Ok(self.map_mut(key)?.entry(key.to_owned()).or_default())
    }
    pub(super) fn is_empty(&self) -> bool {
        // A leaf that is not loaded holds keys, or it would not be named.
        self.leaves
            .iter()
            .all(|leaf| leaf.data.get().is_some_and(|map| map.is_empty()))
    }
    /// The first key at or after a position. Fetches only the leaves it passes.
    pub(super) fn next(&self, from: &Cursor) -> S3Result<Option<(&String, &V)>> {
        let start = if from.after {
            Bound::Excluded(from.key.as_str())
        } else {
            Bound::Included(from.key.as_str())
        };
        for leaf in self.leaves.iter().skip(self.index(&from.key)) {
            let map = self.load(leaf).map_err(internal)?;
            if let Some(found) = map.range::<str, _>((start, Bound::Unbounded)).next() {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    /// Every entry in key order.
    pub(super) fn all(&self) -> S3Result<impl Iterator<Item = (&String, &V)>> {
        let missing: Vec<_> = self
            .leaves
            .iter()
            .filter(|leaf| leaf.data.get().is_none())
            .collect();
        if missing.len() > 1 {
            std::thread::scope(|scope| {
                let tasks: Vec<_> = missing
                    .chunks(missing.len().div_ceil(FETCH))
                    .map(|part| {
                        scope.spawn(|| part.iter().try_for_each(|leaf| self.load(leaf).map(drop)))
                    })
                    .collect();
                tasks
                    .into_iter()
                    .try_for_each(|task| task.join().unwrap_or_else(|_| Err(invalid())))
            })
            .map_err(internal)?;
        }
        let maps = self
            .leaves
            .iter()
            .map(|leaf| self.load(leaf))
            .collect::<io::Result<Vec<_>>>()
            .map_err(internal)?;
        Ok(maps.into_iter().flat_map(|map| map.iter()))
    }

    fn weight(&self, index: usize) -> io::Result<usize> {
        let leaf = &self.leaves[index];
        match &leaf.saved {
            Some(saved) => Ok(saved.len),
            None => size(self.load(leaf)?),
        }
    }
    /// Turn changed leaves into records to be written with, or before, the
    /// catalog root. A map that fits stays in the root.
    pub(super) fn flush(
        &mut self,
        inline: usize,
        encode: impl Fn(&str, Vec<u8>) -> io::Result<Vec<u8>>,
    ) -> io::Result<Vec<(String, Vec<u8>)>> {
        self.leaves
            .retain(|leaf| leaf.saved.is_some() || !leaf.data.get().is_some_and(|m| m.is_empty()));
        // A shrunken leaf joins a small neighbour, so deletions leave no long
        // tail and a neighbour with one huge entry is not copied for it.
        let mut index = 0;
        while index < self.leaves.len() {
            if self.leaves[index].saved.is_none() && self.weight(index)? < LEAF / 4 {
                let small = |i: &usize| self.weight(*i).is_ok_and(|n| n <= LEAF / 2);
                let left = index.checked_sub(1).filter(small);
                let right = (index + 1 < self.leaves.len()).then_some(index);
                let right = right.filter(|i| small(&(i + 1)));
                if let Some(at) = left.or(right) {
                    let mut map = Map::clone(self.load(&self.leaves[at])?);
                    map.append(&mut Map::clone(self.load(&self.leaves[at + 1])?));
                    self.leaves.splice(at..at + 2, [Leaf::new(map)]);
                    index = at;
                    continue;
                }
            }
            index += 1;
        }
        if let [leaf] = self.leaves.as_slice()
            && leaf.saved.as_ref().is_none_or(|saved| saved.len <= LEAF)
            && self.weight(0)? <= inline
        {
            self.leaves[0].saved = None;
            return Ok(Vec::new());
        }
        let mut writes = Vec::new();
        let mut leaves = Vec::with_capacity(self.leaves.len() + 1);
        for leaf in std::mem::take(&mut self.leaves) {
            if leaf.saved.is_some() {
                leaves.push(leaf);
                continue;
            }
            let map = leaf.data.into_inner().ok_or_else(invalid)?;
            for (map, data) in split(map)? {
                let saved = Saved {
                    token: id()?,
                    len: data.len(),
                };
                let name = saved.name();
                writes.push((name.clone(), encode(&name, data)?));
                if let Some(source) = &self.source {
                    source.remember(&saved.token, saved.len, map.clone());
                }
                leaves.push(Leaf {
                    first: map.keys().next().cloned().ok_or_else(invalid)?,
                    saved: Some(saved),
                    data: OnceLock::from(map),
                });
            }
        }
        self.leaves = leaves;
        Ok(writes)
    }
}
type Piece<V> = (Arc<Map<V>>, Vec<u8>);
fn size<V: Value>(map: &Map<V>) -> io::Result<usize> {
    Ok(serde_json::to_vec(map)?.len())
}
// Halves, so that a growing leaf is not divided again on the next insertion.
fn split<V: Value>(map: Arc<Map<V>>) -> io::Result<Vec<Piece<V>>> {
    let data = serde_json::to_vec(&*map)?;
    if data.len() <= LEAF || map.len() < 2 {
        return Ok(vec![(map, data)]);
    }
    let mut pieces = Vec::new();
    let mut piece = Map::new();
    let mut bytes = 0;
    for (key, value) in map.iter() {
        let len = key.len() + serde_json::to_vec(value)?.len();
        if bytes > 0 && bytes + len > LEAF / 2 {
            pieces.push(std::mem::take(&mut piece));
            bytes = 0;
        }
        bytes += len;
        piece.insert(key.clone(), value.clone());
    }
    pieces.push(piece);
    pieces
        .into_iter()
        .map(|piece| {
            let data = serde_json::to_vec(&piece)?;
            Ok((Arc::new(piece), data))
        })
        .collect()
}

impl<V: Value> Serialize for Table<V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        match self.leaves.as_slice() {
            [] => s.collect_map(std::iter::empty::<(&str, &V)>()),
            [leaf] if leaf.saved.is_none() => {
                s.collect_map(leaf.data.get().into_iter().flat_map(|map| map.iter()))
            }
            leaves => s.collect_seq(
                leaves
                    .iter()
                    .map(|leaf| {
                        let saved = leaf.saved.as_ref();
                        let saved = saved.ok_or_else(|| Error::custom("unsaved catalog leaf"))?;
                        Ok((&leaf.first, &saved.token, saved.len))
                    })
                    .collect::<Result<Vec<_>, S::Error>>()?,
            ),
        }
    }
}
impl<'de, V: Value> Deserialize<'de> for Table<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: Value> de::Visitor<'de> for Visitor<V> {
            type Value = Table<V>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a key map or a list of leaves")
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Table<V>, A::Error> {
                let mut map = Map::new();
                while let Some((key, value)) = a.next_entry()? {
                    map.insert(key, value);
                }
                Ok(Table {
                    leaves: if map.is_empty() {
                        Vec::new()
                    } else {
                        vec![Leaf::new(map)]
                    },
                    source: None,
                })
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Table<V>, A::Error> {
                let mut leaves: Vec<Leaf<V>> = Vec::new();
                while let Some((first, token, len)) = a.next_element::<(String, String, usize)>()? {
                    if token.len() != 32
                        || !token.bytes().all(|c| c.is_ascii_hexdigit())
                        || leaves.last().is_some_and(|last| last.first >= first)
                    {
                        return Err(de::Error::custom("invalid catalog leaf"));
                    }
                    leaves.push(Leaf {
                        first,
                        saved: Some(Saved { token, len }),
                        data: OnceLock::new(),
                    });
                }
                Ok(Table {
                    leaves,
                    source: None,
                })
            }
        }
        d.deserialize_any(Visitor(std::marker::PhantomData))
    }
}

impl Catalog {
    fn leaf_writes(&mut self, l: &Layout, inline: usize) -> io::Result<Vec<(String, Vec<u8>)>> {
        let encode = |name: &str, data| seal(&l.key, &format!("{}/{name}", l.id), data);
        let mut writes = self.objects.flush(inline, encode)?;
        writes.append(&mut self.features.history.flush(inline, encode)?);
        Ok(writes)
    }
}
impl Layout {
    /// Read a catalog. Its large maps are fetched when they are used.
    pub(super) fn catalog(&self, name: &str) -> io::Result<(i64, Catalog)> {
        let (revision, catalog): (i64, Catalog) = self.revision(name)?;
        Ok((revision, self.attached(catalog)))
    }
    pub(super) fn attached(&self, mut catalog: Catalog) -> Catalog {
        if let Some(leaves) = &self.leaves {
            catalog.objects.attach(leaves);
            catalog.features.history.attach(leaves);
        }
        catalog
    }
    /// Publish catalogs in one transaction. New leaves and page lists join it when they fit.
    /// Otherwise they go first, where nothing refers to them yet.
    pub(super) fn commit_catalogs(
        &self,
        raft: &consensus::Cluster,
        checks: &[(&str, i64)],
        catalogs: &mut [(&str, &mut Catalog)],
        mut writes: Vec<(String, Vec<u8>)>,
        extra: Vec<serde_json::Value>,
    ) -> io::Result<()> {
        let mut leaves = Vec::new();
        for (name, catalog) in catalogs {
            leaves.append(&mut catalog.leaf_writes(self, raft.inline_limit())?);
            leaves.append(&mut catalog.records);
            writes.push(((*name).to_owned(), self.encode(name, catalog)?));
        }
        // Oversized values become segments and leave a short descriptor here.
        let cost = |data: &[u8]| match data.len() {
            n if n > consensus::BATCH / 2 => 1024,
            n => n,
        };
        let total: usize = writes.iter().chain(&leaves).map(|w| cost(&w.1)).sum();
        // A leaf also registers itself for collection. etcd takes 128 operations.
        let operations = extra.len() + writes.len() + 2 * leaves.len();
        if total <= consensus::BATCH && operations <= 120 {
            writes.append(&mut leaves);
        }
        let mut leaves = leaves.as_slice();
        while !leaves.is_empty() {
            let mut size = 0;
            let count = leaves
                .iter()
                .take(50)
                .take_while(|w| {
                    size += cost(&w.1);
                    size <= consensus::BATCH
                })
                .count()
                .max(1);
            let (batch, rest) = leaves.split_at(count);
            raft.commit(&[], &borrowed(batch))?;
            leaves = rest;
        }
        raft.commit_with(checks, &borrowed(&writes), extra)
    }
}
fn borrowed(writes: &[(String, Vec<u8>)]) -> Vec<(&str, Option<&[u8]>)> {
    writes
        .iter()
        .map(|(name, data)| (name.as_str(), Some(data.as_slice())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(_: &str, data: Vec<u8>) -> io::Result<Vec<u8>> {
        Ok(data)
    }
    fn number(limit: usize) -> usize {
        usize::from_be_bytes(random().unwrap()) % limit
    }

    #[test]
    fn matches_an_ordinary_map_through_splits_and_merges() {
        let mut table = Table::<String>::default();
        let mut model = BTreeMap::new();
        let mut widest = 0;
        for round in 0..400 {
            for _ in 0..number(12) {
                let key = format!("{}/{:03}", number(9), number(300));
                // Grow for a while, then shrink to nothing.
                if number(400) >= round {
                    let value = "v".repeat(number(6000));
                    table.insert(key.clone(), value.clone()).unwrap();
                    model.insert(key, value);
                } else if number(2) == 0 {
                    assert_eq!(table.remove(&key).unwrap(), model.remove(&key));
                } else if let Some(value) = table.get_mut(&key).unwrap() {
                    value.push('!');
                    model.get_mut(&key).unwrap().push('!');
                }
            }
            let changed = table.leaves.iter().filter(|l| l.saved.is_none()).count();
            let writes = table.flush(INLINE, plain).unwrap();
            // One change never rewrites the leaves it did not touch.
            assert!(writes.len() <= changed * 4 + 4 || changed == 1);
            assert!(table.leaves.is_sorted_by(|a, b| a.first < b.first));
            assert!(table.leaves.len() < 2 || table.leaves.iter().all(|l| l.saved.is_some()));
            widest = widest.max(table.leaves.len());
            assert!(table.all().unwrap().eq(&model));
            assert_eq!(table.is_empty(), model.is_empty());
            let probe = format!("{}/{:03}", number(10), number(300));
            assert_eq!(table.get(&probe).unwrap(), model.get(&probe));
            let next = table.next(&Cursor::after(&probe)).unwrap();
            let expected = model.range::<str, _>((Bound::Excluded(&probe[..]), Bound::Unbounded));
            assert_eq!(next, { expected }.next());
            let raw = serde_json::to_string(&table).unwrap();
            let read: Table<String> = serde_json::from_str(&raw).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), raw);
        }
        assert!(widest > 5, "the map never split");
        for key in std::mem::take(&mut model).into_keys() {
            table.remove(&key).unwrap();
        }
        assert!(table.flush(INLINE, plain).unwrap().is_empty() && table.is_empty());
        assert_eq!(serde_json::to_string(&table).unwrap(), "{}");
    }

    #[test]
    fn a_missing_leaf_is_an_error_and_never_an_absent_key() {
        let raw = format!(r#"[["a","{}",9]]"#, "0".repeat(32));
        let mut table: Table<String> = serde_json::from_str(&raw).unwrap();
        assert!(!table.is_empty());
        assert!(table.get("a").is_err() && table.contains_key("b").is_err());
        assert!(table.remove("a").is_err() && table.insert("a".into(), "".into()).is_err());
        assert!(table.all().is_err() && table.next(&Cursor::at("")).is_err());
        assert_eq!(serde_json::to_string(&table).unwrap(), raw);
        for bad in [
            r#"[["a","short",9]]"#,
            r#"[["b","00000000000000000000000000000000",9],["a","00000000000000000000000000000000",9]]"#,
        ] {
            assert!(serde_json::from_str::<Table<String>>(bad).is_err());
        }
    }
}
