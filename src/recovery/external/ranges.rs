//! Test-only range reader. Keep the chunk digests in the encrypted catalog,
//! separate from the files they authenticate. No plaintext is published.
use super::*;

struct Reference<'a> {
    id: &'a str,
    seq: i64,
    len: i64,
    hash: &'a [u8],
}

impl Reference<'_> {
    fn digest(&self, n: i64, offset: i64, bytes: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"cutie-storage/external-range/v1")
            .chain_update(self.id)
            .chain_update(self.seq.to_be_bytes())
            .chain_update(self.len.to_be_bytes())
            .chain_update(self.hash)
            .chain_update(n.to_be_bytes())
            .chain_update(offset.to_be_bytes())
            .chain_update(bytes)
            .finalize()
            .into()
    }
}

// Build only from a reopened copy. A failed final whole-body comparison
// rolls back both the spans and the reference in the caller's transaction.
pub(super) fn index(
    tx: &rusqlite::Transaction<'_>,
    root: &Path,
    master: &DbKey,
    seq: i64,
    body: &Sealed,
) -> Result<(), Error> {
    let Sealed { id, len, hash } = body;
    let reference = Reference {
        id,
        seq,
        len: *len,
        hash,
    };
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS external_ranges(
        id TEXT NOT NULL,start INTEGER NOT NULL,n INTEGER NOT NULL,digest BLOB NOT NULL,
        PRIMARY KEY(id,start))",
    )?;
    let mut insert = tx.prepare("INSERT INTO external_ranges VALUES(?,?,?,?)")?;
    let mut offset = 0;
    visit(
        &root.join(format!("{id}.body")),
        &body_key(master, id)?,
        *len,
        hash,
        |n, data| {
            let digest = reference.digest(n, offset, data);
            insert.execute(params![id, offset, n, digest])?;
            offset += data.len() as i64;
            crate::recovery::interrupt("range-index");
            Ok(())
        },
    )
}

pub(super) fn read(
    catalog: &Connection,
    root: &Path,
    master: &DbKey,
    mirror: bool,
    seq: i64,
    span: std::ops::Range<i64>,
) -> Result<([u8; 32], i64), Error> {
    let sql = if mirror {
        "SELECT m.id,m.len,m.hash FROM mirrors m JOIN history h USING(seq)
         WHERE m.seq=? AND h.etag IS NOT NULL AND length(h.data)=m.len"
    } else {
        "SELECT id,len,hash FROM versions WHERE seq=?"
    };
    let (id, len, hash): (String, i64, Vec<u8>) =
        catalog.query_row(sql, [seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    if span.start < 0 || span.is_empty() || span.end > len || hash.len() != 32 {
        return Err("invalid external range".into());
    }
    let key = body_key(master, &id)?;
    let path = root.join(format!("{id}.body"));
    let mut sha = Sha256::new();
    let indexed = catalog.table_exists(None, "external_ranges")?
        && catalog.query_row(
            "SELECT EXISTS(SELECT 1 FROM external_ranges WHERE id=?)",
            [&id],
            |r| r.get::<_, bool>(0),
        )?;
    if !indexed {
        // Legacy catalogs have only a whole-object digest.
        let mut offset = 0;
        visit(&path, &key, len, &hash, |_, data| {
            let end = offset + data.len() as i64;
            if end > span.start && offset < span.end {
                sha.update(
                    &data[(span.start - offset).max(0) as usize
                        ..(span.end.min(end) - offset) as usize],
                );
            }
            offset = end;
            Ok(())
        })?;
        return Ok((sha.finalize().into(), len));
    }
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err("invalid range body".into());
    }
    let db = open(&path, &key, false)?;
    db.execute_batch("BEGIN DEFERRED")?;
    let reference = Reference {
        id: &id,
        seq,
        len,
        hash: &hash,
    };
    // Reads from pipes may have produced short chunks. Locate the exact
    // predecessor by offset, then insist on uninterrupted coverage.
    let mut stmt = catalog.prepare(
        "SELECT start,n,digest FROM external_ranges WHERE id=?1
         AND start >= (SELECT max(start) FROM external_ranges WHERE id=?1 AND start<=?2)
         AND start < ?3 ORDER BY start",
    )?;
    let mut rows = stmt.query(params![id, span.start, span.end])?;
    let mut chunk = db.prepare("SELECT data FROM chunks WHERE n=?")?;
    let mut cursor = span.start;
    let mut fetched = 0;
    while let Some(row) = rows.next()? {
        let start: i64 = row.get(0)?;
        let n: i64 = row.get(1)?;
        let bytes: Vec<u8> = chunk.query_row([n], |r| r.get(0))?;
        let end = start
            .checked_add(bytes.len() as i64)
            .ok_or("range overflow")?;
        if start < 0
            || start > cursor
            || (fetched > 0 && start != cursor)
            || end <= cursor
            || end > len
            || bytes.len() > CHUNK
            || row.get_ref(2)?.as_blob()? != reference.digest(n, start, &bytes)
        {
            return Err("external chunk mismatch".into());
        }
        fetched += bytes.len() as i64;
        let stop = end.min(span.end);
        sha.update(&bytes[(cursor - start) as usize..(stop - start) as usize]);
        cursor = stop;
    }
    if cursor != span.end {
        return Err("missing external chunk".into());
    }
    Ok((sha.finalize().into(), fetched))
}

pub(super) fn report(db: &Connection, root: &Path, key: &DbKey, mirror: bool) -> Result<(), Error> {
    let number = |name| -> Result<i64, Error> { Ok(env::var(name)?.parse()?) };
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    let (digest, fetched) = read(
        db,
        root,
        key,
        mirror,
        number("CUTIE_EXPERIMENT_SEQ")?,
        number("CUTIE_EXPERIMENT_START")?..number("CUTIE_EXPERIMENT_END")?,
    )?;
    let hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    println!("range {fetched} {hex}");
    Ok(())
}

#[test]
fn selected_chunks_must_match_even_after_a_valid_sql_write() -> Result<(), Error> {
    let dir = env::temp_dir().canonicalize()?.join(keys::fresh_id()?);
    fs::create_dir(&dir)?;
    let key = crate::security::sqlcipher_key(&[19; 32])?;
    let mut catalog = Connection::open_in_memory()?;
    catalog.execute_batch(SCHEMA)?;
    let data = vec![9; CHUNK * 3];
    publish(&dir, &key, &mut catalog, data.as_slice())?;
    let id: String = catalog.query_row("SELECT id FROM versions", [], |r| r.get(0))?;
    let path = dir.join(format!("{id}.body"));
    let selected = CHUNK as i64..(CHUNK + 7) as i64;
    let check = || read(&catalog, &dir, &key, false, 1, selected.clone());
    assert_eq!(check()?.1, CHUNK as i64);
    // Even an authenticated DB page must match the expected offset and digest.
    catalog.execute("UPDATE external_ranges SET n=0 WHERE n=1", [])?;
    assert!(check().is_err());
    catalog.execute(
        "UPDATE external_ranges SET n=1 WHERE start=?",
        [CHUNK as i64],
    )?;
    let body_key = body_key(&key, &id)?;
    {
        let db = open(&path, &body_key, true)?;
        db.execute(
            "UPDATE chunks SET data=zeroblob(length(data)) WHERE n=2",
            [],
        )?;
        // An unrelated damaged chunk still fails whole-file verification.
        assert_eq!(check()?.1, CHUNK as i64);
        assert!(verify(&path, &body_key, data.len() as i64, &Sha256::digest(&data)).is_err());
        db.execute(
            "UPDATE chunks SET data=zeroblob(length(data)) WHERE n=1",
            [],
        )?;
        assert!(check().is_err());
    }
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;
    Ok(())
}
