//! File catalog + immutable encrypted stripes. No SQL connection, journal or
//! shadow database. The directory lock is the single-writer fence.
use super::*;
use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac, rand,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
mod api;
mod consensus;
mod intake;
mod manifest;
pub(super) use consensus::LOST_PIN;
pub(super) use disk::NO_QUORUM;
pub(super) use intake::Intake;
mod customer;
mod disk;
mod endpoint;
mod flush;
mod group;
mod iam;
mod import;
mod mend;
pub(crate) mod network;
mod pace;
pub(super) use pace::Download;
mod rounds;
pub(crate) mod router;
mod scan;
mod sessions;
mod staged;
mod table;

type Failure = Box<dyn std::error::Error>;
const PAGE: usize = 4 * 1024 * 1024;
const MAX_RECORD: usize = 64 * 1024 * 1024;
#[derive(Clone)]
pub(crate) struct Engine {
    pub(crate) inventory_target: Option<Arc<str>>,
    layout: Arc<Layout>,
    put_limit: usize,
    part_limit: usize,
}
struct Layout {
    raft: Option<Arc<consensus::Cluster>>,
    nodes: Option<Arc<network::Nodes>>,
    root: PathBuf,
    volumes: [PathBuf; 3],
    id: String,
    key: Arc<LessSafeKey>,
    leaves: Option<Arc<table::Leaves>>,
    metrics: metrics::Index,
    // When this process last did each periodic job, without etcd.
    turns: Mutex<BTreeMap<String, std::time::Instant>>,
    // Orders changes to local files. With etcd, changes to buckets use lanes.
    gate: Mutex<()>,
    lanes: group::Lanes,
    watch: api::events::Watch,
    #[cfg(unix)]
    _locks: Vec<File>,
}
impl IngestTarget for Engine {
    fn scratch_dir(&self) -> S3Result<&Path> {
        Ok(&self.layout.root)
    }
    fn encrypted(&self) -> bool {
        true
    }
    async fn intake(&self, size: usize) -> S3Result<Option<Intake>> {
        Intake::open(&self.layout, size, None).await
    }
}
#[derive(Clone, Serialize, Deserialize, Default)]
struct Catalog {
    #[serde(default)]
    metric_rules: BTreeMap<String, Option<String>>,
    #[serde(default)]
    reports: api::reports::Reports,
    #[serde(default)]
    cors_rules: Option<CORSRules>,
    #[serde(default)]
    features: api::Features,
    generation: String,
    // Zero for buckets from before this field.
    #[serde(default)]
    created: u64,
    objects: table::Table<Entry>,
    uploads: BTreeMap<String, Upload>,
    // Page lists of new parts. They are published with the catalog.
    #[serde(skip)]
    records: Vec<(String, Vec<u8>)>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
struct Headers {
    mime: Option<String>,
    meta: Option<Metadata>,
    cache: Option<String>,
    disposition: Option<String>,
    encoding: Option<String>,
    language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires: Option<String>,
    // A label that the client chose. It changes nothing about the storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    class: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    #[serde(default)]
    info: api::Info,
    headers: Headers,
    etag: String,
    updated: u64,
    parts: Vec<PartRef>,
}
impl Entry {
    fn len(&self) -> u64 {
        self.parts.iter().map(|p| p.size).sum()
    }
    fn class(&self) -> &str {
        match &self.headers.class {
            Some(class) if self.info.class() == "STANDARD" => class,
            _ => self.info.class(),
        }
    }
    /// The part that a copied range covers exactly, if an upload with this
    /// checksum algorithm can take it over as it is.
    fn whole_part(&self, start: u64, size: u64, algorithm: Option<&str>) -> Option<PartRef> {
        let mut at = 0;
        let mut part = self
            .parts
            .iter()
            .find(|p| {
                let begin = at;
                at += p.size;
                begin == start && p.size == size && size > 0
            })?
            .clone();
        // A part with a key of its own is bound to its object.
        if part.material.is_some() {
            return None;
        }
        part.crc = part.crc.filter(|_| algorithm == Some("CRC32"));
        part.sha = part.sha.filter(|_| algorithm == Some("SHA256"));
        let known = algorithm.is_none() || part.crc.is_some() || part.sha.is_some();
        known.then_some(part)
    }
    fn modified(&self) -> Timestamp {
        (UNIX_EPOCH + Duration::from_secs(self.updated)).into()
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Upload {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    created: u64,
    #[serde(default)]
    info: api::Info,
    algorithm: Option<String>,
    key: String,
    headers: Headers,
    parts: BTreeMap<i32, PartRef>,
    /// Parts are separate records. `parts` then holds only older ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    external: bool,
    /// Opens with the key that every part of an SSE-C upload must use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    customer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kms: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct PartRef {
    #[serde(default)]
    material: Option<String>,
    id: String,
    size: u64,
    etag: String,
    crc: Option<String>,
    sha: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Page {
    id: String,
    hashes: [String; 3],
    len: usize,
    /// Written just now, with one of its shards missing.
    #[serde(skip)]
    thin: bool,
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid stripe record or key")
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    rand::fill(&mut b).map_err(|_| invalid())?;
    Ok(b)
}
fn id() -> io::Result<String> {
    Ok(format!("{:032x}", u128::from_be_bytes(random()?)))
}
fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut opt = OpenOptions::new();
    opt.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opt.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut v = Vec::new();
    file.take((max + 1) as u64).read_to_end(&mut v)?;
    if v.len() > max {
        return Err(invalid());
    }
    Ok(v)
}
fn sync(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}
fn atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_with(path, data, sync)
}
fn atomic_with(path: &Path, data: &[u8], sync: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    let dir = path.parent().ok_or_else(invalid)?;
    let temp = dir.join(format!(".pending-{}", id()?));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&temp)?;
    let result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temp, path)?;
        sync(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn cipher(master: &crate::security::DbKey) -> io::Result<LessSafeKey> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, master.as_bytes());
    let raw = hmac::sign(&k, b"cutie/stripe-v1/aead");
    Ok(LessSafeKey::new(
        UnboundKey::new(&aead::AES_256_GCM, raw.as_ref()).map_err(|_| invalid())?,
    ))
}
fn seal(key: &LessSafeKey, aad: &str, mut data: Vec<u8>) -> io::Result<Vec<u8>> {
    let nonce = random::<12>()?;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.as_bytes()),
        &mut data,
    )
    .map_err(|_| invalid())?;
    data.extend_from_slice(&nonce);
    Ok(data)
}
fn unseal(key: &LessSafeKey, aad: &str, mut data: Vec<u8>) -> io::Result<Vec<u8>> {
    let n = data.len().checked_sub(12).ok_or_else(invalid)?;
    let nonce = data[n..].try_into().map_err(|_| invalid())?;
    data.truncate(n);
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_bytes()),
            &mut data,
        )
        .map_err(|_| invalid())?
        .len();
    data.truncate(len);
    Ok(data)
}
impl Engine {
    pub(crate) fn probe(&self) -> access_log::Probe {
        access_log::Probe::stripe(self.layout.metrics.clone())
    }
    pub(crate) fn request_metrics(&self) -> String {
        let mut result = String::from("# TYPE cutie_s3_requests_total counter\n");
        self.layout.metrics.render(&mut result);
        result
    }
    pub(crate) fn report(
        dir: &str,
        key: &crate::security::DbKey,
        bucket: &str,
    ) -> Result<(), Failure> {
        let engine = Self::open(dir, key, 0, 0)?;
        let report = engine.layout.bucket(bucket, false, |c| c.report())?;
        println!("{}", serde_json::to_string(&report)?);
        Ok(())
    }
    pub(crate) fn maintenance(
        dir: &str,
        key: &crate::security::DbKey,
        cmd: &std::ffi::OsStr,
    ) -> Result<(), Failure> {
        let root = Path::new(dir).canonicalize()?;
        #[cfg(unix)]
        let _guard = crate::lock_directory(&root)?;
        match cmd.to_str() {
            Some("--upgrade-stripes") => {
                if network::Nodes::configured()?.is_some()
                    || consensus::Cluster::configured()?.is_some()
                {
                    return Err("upgrade only supports local v1 catalogs".into());
                }
                let key = cipher(key)?;
                let generation = unseal(
                    &key,
                    "cutie/stripe-v1/id",
                    read(&root.join("stripe-v1"), 128)?,
                )?;
                let id = String::from_utf8(generation.clone())?;
                let volumes = Layout::paths(&root)?;
                #[cfg(unix)]
                let locks = volumes
                    .iter()
                    .map(crate::lock_directory)
                    .collect::<Result<Vec<_>, _>>()?;
                let l = Layout {
                    key: Arc::new(key),
                    leaves: None,
                    id,
                    volumes,
                    root: root.clone(),
                    metrics: Default::default(),
                    turns: Default::default(),
                    gate: Mutex::new(()),
                    lanes: Default::default(),
                    watch: Default::default(),
                    nodes: None,
                    raft: None,
                    #[cfg(unix)]
                    _locks: locks,
                };
                l.check_volumes()?;
                l.scrub(false)?;
                atomic(
                    &root.join("stripe-v1"),
                    &seal(&l.key, marker(false), generation)?,
                )?;
                println!("Verified and upgraded local stripe catalog");
            }
            Some("--init-stripes" | "--join-stripes" | "--attach-stripes") => {
                // An orchestrator may restart this step. A finished attachment
                // is checked again when the server opens it.
                if cmd == "--attach-stripes" && root.join("stripe-v1").try_exists()? {
                    println!("Gateway directory is already attached");
                    return Ok(());
                }
                if root.read_dir()?.next().is_some() {
                    return Err("catalog directory must be empty".into());
                }
                let remote = network::Nodes::configured()?.is_some();
                if remote && std::env::var_os("CUTIE_VOLUMES").is_some() {
                    return Err("choose either local or network volumes".into());
                }
                if let Some(raft) = consensus::Cluster::configured()? {
                    if !remote {
                        return Err("etcd requires network volumes".into());
                    }
                    let key = cipher(key)?;
                    let nodes = network::Nodes::configured()?.ok_or("network volumes required")?;
                    let aad = raft.binding(&nodes, false);
                    let marker = if cmd != "--join-stripes" {
                        let generation = id()?;
                        let marker = seal(&key, &aad, generation.as_bytes().to_vec())?;
                        let index = seal(&key, &format!("{generation}/buckets"), b"[]".to_vec())?;
                        match raft.commit(
                            &[("id", 0), ("buckets", 0)],
                            &[("id", Some(&marker)), ("buckets", Some(&index))],
                        ) {
                            Ok(()) => marker,
                            // Another gateway initialized this namespace. Accept
                            // it only if our key and topology open its marker.
                            Err(e)
                                if cmd == "--attach-stripes"
                                    && matches!(
                                        e.kind(),
                                        io::ErrorKind::ResourceBusy | io::ErrorKind::AlreadyExists
                                    ) =>
                            {
                                let (_, marker) = raft.read("id")?;
                                raft.identify(&key, &nodes, &marker)?;
                                marker
                            }
                            Err(e) => return Err(e.into()),
                        }
                    } else {
                        let (_, marker) = raft.read("id")?;
                        raft.identify(&key, &nodes, &marker)?;
                        marker
                    };
                    atomic(&root.join("stripe-v1"), &marker)?;
                    println!("Connected to stripe-v1 Raft metadata");
                    return Ok(());
                }
                if cmd != "--init-stripes" {
                    return Err("joining requires etcd".into());
                }
                let volumes = if remote {
                    Vec::new()
                } else {
                    Layout::paths(&root)?.to_vec()
                };
                for v in &volumes {
                    if v.read_dir()?.next().is_some() {
                        return Err("each volume must be empty".into());
                    }
                }
                let generation = id()?;
                for (index, v) in volumes.iter().enumerate() {
                    let marker = v.join("stripe-volume");
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(marker)?;
                    f.write_all(format!("{generation}/{index}").as_bytes())?;
                    f.sync_all()?;
                    sync(v)?;
                }
                atomic(
                    &root.join("buckets"),
                    &seal(
                        &cipher(key)?,
                        &format!("{generation}/buckets"),
                        b"[]".to_vec(),
                    )?,
                )?;
                atomic(
                    &root.join("stripe-v1"),
                    &seal(&cipher(key)?, marker(remote), generation.into_bytes())?,
                )?;
                println!("Initialized stripe-v1 catalog and three volumes");
            }
            Some("--expand-stripes") => {
                let raft = consensus::Cluster::configured()?.ok_or("expansion requires etcd")?;
                println!(
                    "{}",
                    if raft.expand(&cipher(key)?, &root)? {
                        "Committed new topology. Gateways that do not know the new nodes are kept out."
                    } else {
                        "The cluster already uses these shard nodes"
                    }
                );
            }
            Some("--scrub-stripes" | "--gc-stripes" | "--rebuild-stripe") => {
                let engine = Self::open(dir, key, 0, 0)?;
                let l = &engine.layout;
                if l.nodes.is_some() && cmd != "--scrub-stripes" {
                    return Err("network mode only supports scrub".into());
                }
                if cmd == "--rebuild-stripe" {
                    let i = l
                        .missing_volume()?
                        .ok_or("expected one empty replacement volume")?;
                    let v = &l.volumes[i];
                    let mut marker = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(v.join("stripe-volume"))?;
                    marker.write_all(format!("{}/{i}", l.id).as_bytes())?;
                    marker.sync_all()?;
                    sync(v)?;
                }
                l.check_volumes()?;
                l.scrub(cmd == "--gc-stripes")?;
            }
            _ => return Err("unsupported stripe-v1 command".into()),
        }
        Ok(())
    }
    pub(crate) fn open(
        dir: &str,
        key: &crate::security::DbKey,
        put_limit: usize,
        part_limit: usize,
    ) -> Result<Self, Failure> {
        let root = Path::new(dir).canonicalize()?;
        disk::window()?;
        pace::Extra::check()?;
        let nodes = network::Nodes::configured()?.map(Arc::new);
        let key = Arc::new(cipher(key)?);
        let mut raft = consensus::Cluster::configured()?;
        let local = read(&root.join("stripe-v1"), 128)?;
        if nodes.is_some() && std::env::var_os("CUTIE_VOLUMES").is_some() {
            return Err("choose either local or network volumes".into());
        }
        let id = if let Some(cluster) = &mut raft {
            let nodes = nodes.as_ref().ok_or("etcd requires network volumes")?;
            cluster
                .attach(&key, nodes, &root.join("stripe-v1"))
                .map_err(|_| "etcd and local generation differ")?
        } else {
            String::from_utf8(unseal(&key,marker(nodes.is_some()),local).map_err(|_|"invalid stripe key or engine mode, original local catalogs require --upgrade-stripes")?)?
        };
        let volumes = if nodes.is_some() {
            std::array::from_fn(|_| PathBuf::new())
        } else {
            Layout::paths(&root)?
        };
        #[cfg(unix)]
        let locks = volumes
            .iter()
            .filter(|_| nodes.is_none())
            .map(crate::lock_directory)
            .collect::<Result<Vec<_>, _>>()?;
        table::cache_limit()?;
        let raft = raft.map(Arc::new);
        let leaves = raft
            .as_ref()
            .map(|raft| table::Leaves::new(raft.clone(), key.clone(), id.clone()))
            .transpose()?;
        let layout = Layout {
            raft,
            leaves,
            nodes,
            #[cfg(unix)]
            _locks: locks,
            root,
            volumes,
            id,
            key,
            metrics: Default::default(),
            turns: Default::default(),
            gate: Mutex::new(()),
            lanes: Default::default(),
            watch: Default::default(),
        };
        if let Some(i) = layout.missing_volume()? {
            eprintln!("stripe volume {i} unavailable, reads only");
        }
        let buckets: BTreeSet<String> = layout.load("buckets")?;
        layout.check_object_keys()?;
        for b in buckets {
            let (_, c) = layout.catalog(&bucket_file(&b)?)?;
            layout.metrics.refresh(&b, &c.metric_rules)?;
        }
        Ok(Self {
            layout: Arc::new(layout),
            inventory_target: None,
            put_limit,
            part_limit,
        })
    }
    /// Whether this gateway can read shared metadata. Unauthenticated probes
    /// share one answer per second, so they cannot load the quorum.
    pub(crate) async fn ready(&self) -> bool {
        static LAST: tokio::sync::Mutex<Option<(std::time::Instant, bool)>> =
            tokio::sync::Mutex::const_new(None);
        let mut last = LAST.lock().await;
        if let Some((at, answer)) = *last
            && at.elapsed() < Duration::from_secs(1)
        {
            return answer;
        }
        let layout = self.layout.clone();
        let read =
            tokio::task::spawn_blocking(move || layout.load::<BTreeSet<String>>("buckets").is_ok());
        let answer = matches!(
            tokio::time::timeout(Duration::from_secs(2), read).await,
            Ok(Ok(true))
        );
        *last = Some((std::time::Instant::now(), answer));
        answer
    }
    async fn task<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Layout) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let layout = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            let _pin = layout.pin_gc().map_err(|_| s3_error!(ServiceUnavailable))?;
            f(&layout)
        })
        .await
        .map_err(internal)?
    }
}
impl Layout {
    fn paths(root: &Path) -> Result<[PathBuf; 3], Failure> {
        let mut paths: [PathBuf; 3] = serde_json::from_str(&std::env::var("CUTIE_VOLUMES")?)?;
        for p in &mut paths {
            if !p.is_absolute() || p.symlink_metadata()?.file_type().is_symlink() {
                return Err("absolute non-symlink volume directories required".into());
            }
            *p = p.canonicalize()?;
        }
        for (i, p) in paths.iter().enumerate() {
            if !p.is_dir()
                || p.starts_with(root)
                || root.starts_with(p)
                || paths[..i]
                    .iter()
                    .any(|v| v.starts_with(p) || p.starts_with(v))
            {
                return Err("catalog and volumes must be separate directories".into());
            }
        }
        Ok(paths)
    }
    fn missing_volume(&self) -> io::Result<Option<usize>> {
        if self.nodes.is_some() {
            return Ok(None);
        }
        let mut missing = None;
        for (i, p) in self.volumes.iter().enumerate() {
            match read(&p.join("stripe-volume"), 64) {
                Ok(b) if b == format!("{}/{i}", self.id).as_bytes() => {}
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && missing.is_none()
                        && p.read_dir()?.next().is_none() =>
                {
                    missing = Some(i)
                }
                _ => return Err(invalid()),
            }
        }
        Ok(missing)
    }
    fn check_volumes(&self) -> io::Result<()> {
        if self.nodes.is_some() {
            return Ok(());
        }
        for (i, p) in self.volumes.iter().enumerate() {
            if read(&p.join("stripe-volume"), 64)? != format!("{}/{i}", self.id).as_bytes() {
                return Err(invalid());
            }
        }
        Ok(())
    }
    fn create_catalog(&self) -> io::Result<Catalog> {
        Ok(Catalog {
            generation: id()?,
            created: now(),
            ..Default::default()
        })
    }
    fn encode<T: Serialize>(&self, name: &str, v: &T) -> io::Result<Vec<u8>> {
        let data = serde_json::to_vec(v)?;
        if data.len() > MAX_RECORD {
            return Err(invalid());
        }
        seal(&self.key, &format!("{}/{name}", self.id), data)
    }
    fn record<T: Serialize>(&self, name: &str, v: &T) -> io::Result<()> {
        self.check_volumes()?;
        let data = self.encode(name, v)?;
        if let Some(raft) = &self.raft {
            if !name.starts_with("part-") {
                return Err(invalid());
            }
            return raft.commit(&[(name, 0)], &[(name, Some(&data))]);
        }
        atomic(&self.root.join(name), &data)
    }
    fn revision<T: DeserializeOwned>(&self, name: &str) -> io::Result<(i64, T)> {
        let (rev, data) = if let Some(raft) = &self.raft {
            raft.read(name)?
        } else {
            (0, read(&self.root.join(name), MAX_RECORD + 28)?)
        };
        Ok((rev, self.decode(name, data)?))
    }
    fn decode<T: DeserializeOwned>(&self, name: &str, data: Vec<u8>) -> io::Result<T> {
        let data = unseal(&self.key, &format!("{}/{name}", self.id), data)?;
        Ok(serde_json::from_slice(&data)?)
    }
    fn load<T: DeserializeOwned>(&self, name: &str) -> io::Result<T> {
        Ok(self.revision(name)?.1)
    }
    fn publish(
        &self,
        name: &str,
        catalog: &mut Catalog,
        index: &BTreeSet<String>,
        rev: i64,
    ) -> io::Result<()> {
        if let Some(raft) = &self.raft {
            let buckets = self.encode("buckets", index)?;
            return self.commit_catalogs(
                raft,
                &[("buckets", rev), (name, 0)],
                &mut [(name, catalog)],
                vec![("buckets".into(), buckets)],
                Vec::new(),
            );
        }
        self.record(name, catalog)?;
        let _: Catalog = self.load(name)?;
        self.record("buckets", index)
    }
    fn remove_bucket(&self, b: &str) -> S3Result<()> {
        // As in MinIO, removing a bucket aborts its uploads, but only if nothing
        // else keeps the bucket. The update also deletes their part records.
        if minio_compat() && !self.bucket(b, false, |c| Ok(c.uploads.is_empty()))? {
            self.update(b, |c| {
                if c.holds_objects()? {
                    return Err(s3_error!(BucketNotEmpty));
                }
                c.uploads.clear();
                Ok(())
            })?;
        }
        let name = bucket_file(b)?;
        let _lock = self.gate.lock().map_err(internal)?;
        let (rev, mut index): (i64, BTreeSet<String>) =
            self.revision("buckets").map_err(internal)?;
        if !index.remove(b) {
            return Err(s3_error!(NoSuchBucket));
        }
        let (version, c) = self.catalog(&name).map_err(internal)?;
        if !c.uploads.is_empty() || c.holds_objects()? {
            return Err(s3_error!(BucketNotEmpty));
        }
        if let Some(raft) = &self.raft {
            let bytes = self.encode("buckets", &index).map_err(internal)?;
            raft.commit(
                &[("buckets", rev), (&name, version)],
                &[("buckets", Some(&bytes)), (&name, None)],
            )
            .map_err(consensus::conflict)?;
        } else {
            self.record("buckets", &index).map_err(internal)?;
        }
        self.metrics.remove(b);
        self.watch.forget(b);
        Ok(())
    }
    /// Remember what a catalog says about metrics and deliveries, in the order
    /// of its revisions, because reads run at the same time.
    fn note(&self, b: &str, revision: i64, catalog: &Catalog) -> S3Result<()> {
        let busy = catalog.features.needs_delivery();
        self.watch
            .note(b, revision, busy, || {
                self.metrics.refresh(b, &catalog.metric_rules)
            })
            .map_err(internal)
    }
    fn bucket<T>(
        &self,
        b: &str,
        write: bool,
        f: impl FnOnce(&mut Catalog) -> S3Result<T>,
    ) -> S3Result<T> {
        let Some(raft) = &self.raft else {
            return self.local(b, write, f);
        };
        if write {
            return match self.change(raft, b, true, f)? {
                group::Step::Done(value) => Ok(value),
                _ => Err(s3_error!(OperationAborted)),
            };
        }
        // The root of a catalog is one record and its leaves never change, so a
        // read needs no lock and no turn.
        let (revision, mut catalog) = self.open_bucket(raft, b, &bucket_file(b)?)?;
        self.note(b, revision, &catalog)?;
        catalog.expire();
        f(&mut catalog)
    }
    /// Publish through contention with other gateways. The closure runs again
    /// on the newest catalog, so conditions, policies and locks are judged
    /// against the state that is actually replaced. A result that might
    /// already be published is reported as a conflict and never repeated.
    fn update<T>(&self, b: &str, f: impl Fn(&mut Catalog) -> S3Result<T>) -> S3Result<T> {
        const ATTEMPTS: u32 = 40;
        let Some(raft) = &self.raft else {
            return self.local(b, true, f);
        };
        let mut alone = false;
        for attempt in 0..ATTEMPTS {
            match self.change(raft, b, alone, &f)? {
                group::Step::Done(value) => return Ok(value),
                group::Step::Again => {}
                group::Step::Alone => alone = true,
            }
            // Full jitter, up to 5 ms at first and 320 ms under sustained load.
            let cap = 5_000u64 << attempt.min(6);
            let wait = u64::from_be_bytes(random().map_err(internal)?) % cap;
            std::thread::sleep(Duration::from_micros(wait));
        }
        Err(s3_error!(OperationAborted))
    }
    // The same for a catalog in local files, which one process owns.
    fn local<T>(
        &self,
        b: &str,
        write: bool,
        f: impl FnOnce(&mut Catalog) -> S3Result<T>,
    ) -> S3Result<T> {
        let name = bucket_file(b)?;
        let _lock = self.gate.lock().map_err(internal)?;
        let buckets: BTreeSet<String> = self.load("buckets").map_err(internal)?;
        if !buckets.contains(b) {
            return Err(s3_error!(NoSuchBucket));
        }
        let (_, mut catalog) = self.catalog(&name).map_err(internal)?;
        self.note(b, 0, &catalog)?;
        catalog.expire();
        let before = catalog.capture(write)?;
        let result = f(&mut catalog)?;
        if let Some(before) = before {
            catalog.track(before)?
        }
        if write {
            self.record(&name, &catalog).map_err(internal)?;
            self.note(b, 0, &catalog)?;
        }
        Ok(result)
    }
}
fn bucket_file(b: &str) -> S3Result<String> {
    if !s3s::path::check_bucket_name(b) {
        return Err(s3_error!(InvalidBucketName));
    }
    Ok(format!("bucket-{b}"))
}

fn marker(remote: bool) -> &'static str {
    if remote {
        "cutie/stripe-v1/network"
    } else {
        "cutie/stripe-v1/catalog-v2"
    }
}
