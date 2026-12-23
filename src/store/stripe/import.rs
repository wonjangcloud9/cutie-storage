//! Publish one verified, unversioned bucket into an empty namespace.
//! No object names are ever used as filesystem paths.
use super::*;
use std::collections::VecDeque;
impl Engine {
    pub(crate) async fn import(
        dir: &str,
        source: PathBuf,
        profile: PathBuf,
        bucket: String,
    ) -> Result<(), Failure> {
        let name = bucket_file(&bucket)?;
        let root = Path::new(dir).canonicalize()?;
        let source = source.canonicalize()?;
        #[cfg(unix)]
        let _destination = crate::lock_directory(&root)?;
        #[cfg(unix)]
        let _source = crate::lock_directory(&source)?;
        let key = crate::recovery_key()
            .await?
            .ok_or("destination security profile required")?;
        let engine = Self::open(dir, &key, 0, 0)?;
        let l = &engine.layout;
        let window = disk::window()?;
        let _pin = l.pin_gc()?;
        l.check_volumes()?;
        let (rev, mut index): (i64, BTreeSet<String>) = l.revision("buckets")?;
        if !index.insert(bucket.clone()) {
            return Err("destination bucket already exists".into());
        }
        let profile = crate::security::Profile::load(profile)?;
        if !profile.stripe_admin_only() {
            return Err("source must use an administrator-only security profile".into());
        }
        let key = profile.key().await?;
        let path = source.join("cutie.db");
        if !path.symlink_metadata()?.is_file() || source.join("cutie.snapshot").try_exists()? {
            return Err("expected a stopped database directory".into());
        }
        let db = bodies::import_snapshot(&path, &key, &bucket)?;
        let mut catalog = l.create_catalog()?;
        let mut stmt =
            db.prepare("SELECT rowid,key,updated,etag,mime,metadata FROM objects WHERE bucket=?")?;
        let mut rows = stmt.query([bucket])?;
        let mut bytes = 0u64;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let stored = representation::decode(&row.get::<_, String>(5)?)?;
            let headers = Headers {
                mime: row.get(4)?,
                meta: stored.0,
                cache: stored.1,
                disposition: stored.2,
                encoding: stored.3.encoding,
                language: stored.3.language,
                class: None,
                expires: stored.3.expires,
            };
            let reader = sealed_parts::Reader::open(&db, "objects", row.get(0)?)?;
            let mut pages = Vec::new();
            let mut hash = Md5::new();
            let (names, run) = l.reserve(reader.len().div_ceil(PAGE), None)?;
            let mut names = names.into_iter();
            std::thread::scope(|scope| -> Result<(), Failure> {
                let mut tasks = VecDeque::with_capacity(window);
                for start in (0..reader.len()).step_by(PAGE) {
                    let mut data = vec![0; PAGE.min(reader.len() - start)];
                    reader.read_at_exact(&mut data, start)?;
                    hash.update(&data);
                    let name = names.next().ok_or_else(invalid)?;
                    if tasks.len() == window
                        && let Some(task) = tasks.pop_front()
                    {
                        pages.push(disk::joined(task)?);
                    }
                    tasks.push_back(
                        scope.spawn(move || {
                            l.write_with(name, data, &l.key, &disk::Patience::long())
                        }),
                    );
                }
                for task in tasks {
                    pages.push(disk::joined(task)?);
                }
                Ok(())
            })?;
            let id = id()?;
            l.save_pages(&id, &pages)?;
            run.settle();
            let part = PartRef {
                material: None,
                id,
                size: reader.len() as u64,
                etag: format!("{:x}", hash.finalize()),
                crc: None,
                sha: None,
            };
            bytes += part.size;
            l.verify_part(&part, &mut BTreeSet::new())?;
            catalog.objects.insert(
                row.get(1)?,
                Entry {
                    info: Default::default(),
                    headers,
                    etag: row.get(3)?,
                    updated: row.get::<_, i64>(2)?.try_into()?,
                    parts: vec![part],
                },
            )?;
            count += 1;
        }
        l.publish(&name, &mut catalog, &index, rev)?;
        println!("Imported {count} objects and {bytes} bytes");
        Ok(())
    }
}
