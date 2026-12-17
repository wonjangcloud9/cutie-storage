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
mod disk;
mod import;

type Failure = Box<dyn std::error::Error>;
const PAGE: usize = 4 * 1024 * 1024;
const MAX_RECORD: usize = 64 * 1024 * 1024;
#[derive(Clone)]
pub(crate) struct Engine {
    layout: Arc<Layout>,
    put_limit: usize,
    part_limit: usize,
}
struct Layout {
    root: PathBuf,
    volumes: [PathBuf; 3],
    id: String,
    key: LessSafeKey,
    gate: Mutex<()>,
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
}
#[derive(Serialize, Deserialize, Default)]
struct Catalog {
    generation: String,
    objects: BTreeMap<String, Entry>,
    uploads: BTreeMap<String, Upload>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
struct Headers {
    mime: Option<String>,
    meta: Option<Metadata>,
    cache: Option<String>,
    disposition: Option<String>,
    encoding: Option<String>,
    language: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    headers: Headers,
    etag: String,
    updated: u64,
    parts: Vec<PartRef>,
}
impl Entry {
    fn len(&self) -> u64 {
        self.parts.iter().map(|p| p.size).sum()
    }
    fn modified(&self) -> Timestamp {
        (UNIX_EPOCH + Duration::from_secs(self.updated)).into()
    }
}
#[derive(Serialize, Deserialize)]
struct Upload {
    algorithm: Option<String>,
    key: String,
    headers: Headers,
    parts: BTreeMap<i32, PartRef>,
}
#[derive(Serialize, Deserialize, Clone)]
struct PartRef {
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
    pub(crate) fn maintenance(
        dir: &str,
        key: &crate::security::DbKey,
        cmd: &std::ffi::OsStr,
    ) -> Result<(), Failure> {
        let root = Path::new(dir).canonicalize()?;
        #[cfg(unix)]
        let _guard = crate::lock_directory(&root)?;
        match cmd.to_str() {
            Some("--init-stripes") => {
                if root.read_dir()?.next().is_some() {
                    return Err("catalog directory must be empty".into());
                }
                let volumes = Layout::paths(&root)?;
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
                    &seal(&cipher(key)?, "cutie/stripe-v1/id", generation.into_bytes())?,
                )?;
                println!("Initialized stripe-v1 catalog and three volumes");
            }
            Some("--scrub-stripes" | "--gc-stripes" | "--rebuild-stripe") => {
                let engine = Self::open(dir, key, 0, 0)?;
                let l = &engine.layout;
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
        let key = cipher(key)?;
        let id = String::from_utf8(unseal(
            &key,
            "cutie/stripe-v1/id",
            read(&root.join("stripe-v1"), 128)?,
        )?)?;
        let volumes = Layout::paths(&root)?;
        #[cfg(unix)]
        let locks = volumes
            .iter()
            .map(crate::lock_directory)
            .collect::<Result<Vec<_>, _>>()?;
        let layout = Layout {
            #[cfg(unix)]
            _locks: locks,
            root,
            volumes,
            id,
            key,
            gate: Mutex::new(()),
        };
        if let Some(i) = layout.missing_volume()? {
            eprintln!("stripe volume {i} unavailable, reads only");
        }
        let _: BTreeSet<String> = layout.load("buckets")?;
        Ok(Self {
            layout: Arc::new(layout),
            put_limit,
            part_limit,
        })
    }
    async fn task<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Layout) -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let layout = self.layout.clone();
        tokio::task::spawn_blocking(move || f(&layout))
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
            ..Default::default()
        })
    }
    fn record<T: Serialize>(&self, name: &str, v: &T) -> io::Result<()> {
        self.check_volumes()?;
        let data = serde_json::to_vec(v)?;
        if data.len() > MAX_RECORD {
            return Err(invalid());
        }
        atomic(
            &self.root.join(name),
            &seal(&self.key, &format!("{}/{name}", self.id), data)?,
        )
    }
    fn load<T: DeserializeOwned>(&self, name: &str) -> io::Result<T> {
        let data = read(&self.root.join(name), MAX_RECORD + 28)?;
        Ok(serde_json::from_slice(&unseal(
            &self.key,
            &format!("{}/{name}", self.id),
            data,
        )?)?)
    }
    fn bucket<T>(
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
        let mut catalog: Catalog = self.load(&name).map_err(internal)?;
        let result = f(&mut catalog)?;
        if write {
            self.record(&name, &catalog).map_err(internal)?;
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
