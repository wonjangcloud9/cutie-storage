//! Cold, test-only recovery into a different SQLCipher key. The destination
//! profile lives outside the generation. Never modify or remove source files.
use super::*;

fn rewrap(src: &Path, old: &DbKey, stage: &Path, new: &DbKey, body: &Sealed) -> Result<(), Error> {
    let Sealed { id, len, hash } = body;
    let len = *len;
    if !inventory::valid(id) || len < 0 || hash.len() != 32 {
        return Err("invalid body reference".into());
    }
    let destination_id = versioned_id(id);
    let old = body_key(old, id)?;
    let new = body_key(new, &destination_id)?;
    let target = stage.join(format!("{destination_id}.body"));
    fs::File::create_new(&target)?;
    {
        let mut out = open(&target, &new, true)?;
        let tx = out.transaction()?;
        tx.execute_batch("CREATE TABLE chunks(n INTEGER PRIMARY KEY,data BLOB NOT NULL)")?;
        let mut insert = tx.prepare("INSERT INTO chunks VALUES(?,?)")?;
        visit(
            &src.join(format!("{id}.body")),
            &old,
            len,
            hash,
            |n, data| {
                insert.execute(params![n, data])?;
                crate::recovery::interrupt("rotate-chunk");
                Ok(())
            },
        )?;
        drop(insert);
        tx.commit()?;
    }
    verify(&target, &new, len, hash)?;
    crate::recovery::interrupt("rotate-body");
    Ok(())
}

fn sync(dir: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn copy(root: &Path, old: &DbKey, mirrors: bool) -> Result<(), Error> {
    let dest = std::path::PathBuf::from(
        env::var_os("CUTIE_EXPERIMENT_DEST").ok_or("missing destination")?,
    )
    .canonicalize()?;
    let new = profile_key(&dest)?;
    if new == *old {
        return Err("rotation requires a distinct key".into());
    }
    let src = if mirrors {
        root.join("db")
    } else {
        root.to_owned()
    };
    #[cfg(unix)]
    let _source = crate::lock_directory(src.to_str().ok_or("invalid source")?)?;
    #[cfg(unix)]
    let _destination = crate::lock_directory(dest.to_str().ok_or("invalid destination")?)?;
    let stage = dest.join("staging");
    let published = dest.join("db");
    if published.try_exists()? || published.is_symlink() {
        return Err("generation exists".into());
    }
    fs::create_dir(&stage)?;
    let catalog = if mirrors { "cutie.db" } else { "catalog" };
    let source = src.join(catalog);
    if !fs::symlink_metadata(&source)?.is_file() {
        return Err("invalid catalog".into());
    }
    let target = stage.join(catalog);
    let db = open(&source, old, false)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    let sql = if mirrors {
        crate::security::encrypt_copy(&source, Some(old.clone()), &target, new.clone())?;
        "SELECT seq,id,len,hash FROM mirrors ORDER BY seq"
    } else {
        fs::File::create_new(&target)?;
        open(&target, &new, true)?.execute_batch(SCHEMA)?;
        "SELECT seq,id,len,hash FROM versions ORDER BY seq"
    };
    let mut rows = db.prepare(sql)?;
    let mut stream = rows.query([])?;
    let mut out = open(&target, &new, true)?;
    let tx = out.transaction()?;
    tx.execute_batch("DROP TABLE IF EXISTS external_ranges")?;
    let mut total = 0u64;
    while let Some(row) = stream.next()? {
        let seq: i64 = row.get(0)?;
        let mut body = Sealed {
            id: row.get(1)?,
            len: row.get(2)?,
            hash: row.get(3)?,
        };
        total += u64::try_from(body.len)?;
        let next = versioned_id(&body.id);
        if !mirrors {
            tx.execute(
                "INSERT INTO versions VALUES(?,?,?,?)",
                params![seq, next, body.len, body.hash],
            )?;
        } else if next != body.id
            && tx.execute(
                "UPDATE mirrors SET id=? WHERE seq=? AND id=?",
                params![next, seq, body.id],
            )? != 1
        {
            return Err("mirror generation changed".into());
        }
        rewrap(&src, old, &stage, &new, &body)?;
        body.id = next;
        ranges::index(&tx, &stage, &new, seq, &body)?;
    }
    tx.commit()?;
    if mirrors {
        crate::store::bodies::validate_all(&target, Some(&new), false)?;
        inventory::report(&out, &stage, &new)?;
    }
    drop(out);
    sync(&stage)?;
    crate::recovery::interrupt("rotate-verified");
    fs::rename(stage, published)?;
    sync(&dest)?;
    crate::recovery::interrupt("rotate-published");
    println!("rotated bytes {total}");
    Ok(())
}
