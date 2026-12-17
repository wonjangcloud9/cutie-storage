//! Test-only external body experiment. No production DB or S3 format changes.
use crate::security::{DbKey, publish_copy, unlock};
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::{env, fs, io::Read, path::Path};

type Error = Box<dyn std::error::Error>;
const CHUNK: usize = 256 * 1024;

mod keys;
use keys::{body_key, versioned_id};

fn open(path: &Path, key: &DbKey, write: bool) -> Result<Connection, Error> {
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    unlock(&db, Some(key))?;
    db.execute_batch("PRAGMA trusted_schema=OFF")?;
    if write {
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE;")?;
    }
    Ok(db)
}

// Reopen the sealed file before committing a reference. Bind the sequence,
// byte count and whole-body hash to the encrypted catalog.
fn verify(path: &Path, key: &DbKey, len: i64, hash: &[u8]) -> Result<(), Error> {
    visit(path, key, len, hash, |_, _| Ok(()))
}

fn visit(
    path: &Path,
    key: &DbKey,
    len: i64,
    hash: &[u8],
    mut consume: impl FnMut(i64, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("not a regular body".into());
    }
    let db = open(path, key, false)?;
    let mut stmt = db.prepare("SELECT n,data FROM chunks ORDER BY n")?;
    let mut rows = stmt.query([])?;
    let mut sha = Sha256::new();
    let mut total = 0;
    let mut index = 0;
    while let Some(row) = rows.next()? {
        let data = row.get_ref(1)?.as_blob()?;
        if row.get::<_, i64>(0)? != index || data.is_empty() || data.len() > CHUNK {
            return Err("invalid chunk".into());
        }
        consume(index, data)?;
        sha.update(data);
        total += data.len() as i64;
        index += 1;
    }
    if total != len || &sha.finalize()[..] != hash {
        return Err("body mismatch".into());
    }
    Ok(())
}

struct Sealed {
    id: String,
    len: i64,
    hash: Vec<u8>,
}

fn seal(root: &Path, master: &DbKey, mut input: impl Read) -> Result<Sealed, Error> {
    let id = keys::fresh_id()?;
    let key = body_key(master, &id)?;
    let temp = root.join(format!("{id}.partial"));
    let dest = root.join(format!("{id}.body"));
    fs::File::create_new(&temp)?;
    let mut sha = Sha256::new();
    let mut len = 0i64;
    {
        let mut body = open(&temp, &key, true)?;
        let tx = body.transaction()?;
        tx.execute_batch("CREATE TABLE chunks(n INTEGER PRIMARY KEY,data BLOB NOT NULL)")?;
        let mut buf = vec![0; CHUNK];
        let mut index = 0i64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let bytes = &buf[..n];
            tx.execute("INSERT INTO chunks VALUES(?,?)", params![index, bytes])?;
            len += n as i64;
            index += 1;
            sha.update(bytes);
            super::interrupt("writing");
        }
        tx.commit()?;
    }
    let hash = sha.finalize();
    verify(&temp, &key, len, &hash)?;
    publish_copy(&temp, &dest)?;
    super::interrupt("before-reference");
    Ok(Sealed {
        id,
        len,
        hash: hash.to_vec(),
    })
}

// Shadow the real completion inside its transaction, leaving S3 reads on
// the original BLOB. Only the encrypted recovery harness opts into this.
pub(crate) fn mirror(
    tx: &rusqlite::Transaction<'_>,
    key: Option<&DbKey>,
    version: Option<&str>,
    bucket: &str,
    object: &str,
) -> Result<(), Error> {
    if !matches!(
        env::var("CUTIE_TEST_FAULT").as_deref(),
        Ok("mirror" | "mirror-rollback" | "mirror-pause")
    ) {
        return Ok(());
    }
    let key = key.ok_or("encrypted profile required")?;
    let version = version.ok_or("version required")?;
    let root = std::path::PathBuf::from(env::var_os("CUTIE_DATA").ok_or("missing data")?)
        .canonicalize()?;
    let seq: i64 = tx.query_row(
        "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
        params![bucket, object, version],
        |r| r.get(0),
    )?;
    let input = crate::store::sealed_parts::Reader::open(tx, "history", seq)?;
    let sealed = seal(&root, key, input)?;
    let Sealed { id, len, hash } = &sealed;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS mirrors(
      seq INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,
      id TEXT NOT NULL UNIQUE,len INTEGER NOT NULL,hash BLOB NOT NULL)",
    )?;
    tx.execute(
        "INSERT INTO mirrors VALUES(?,?,?,?)",
        params![seq, id, len, hash],
    )?;
    ranges::index(tx, &root, key, seq, &sealed)?;
    // Hold the uncommitted reference while an independent reader scans.
    if env::var("CUTIE_TEST_FAULT").as_deref() == Ok("mirror-pause") {
        let marker = root.join("awaiting-commit");
        fs::File::create_new(&marker)?;
        for _ in 0..1000 {
            if !marker.try_exists()? {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        return Err("inventory did not release commit".into());
    }
    super::interrupt("mirror-rollback");
    Ok(())
}

fn publish(root: &Path, key: &DbKey, db: &mut Connection, input: impl Read) -> Result<(), Error> {
    let sealed = seal(root, key, input)?;
    let Sealed { id, len, hash } = &sealed;
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO versions(id,len,hash) VALUES(?,?,?)",
        params![id, len, &hash[..]],
    )?;
    ranges::index(&tx, root, key, tx.last_insert_rowid(), &sealed)?;
    super::interrupt("before-reference-commit");
    tx.commit()?;
    super::interrupt("after-reference-commit");
    Ok(())
}

mod inventory;
mod ranges;
mod rotate;

const SCHEMA: &str = "CREATE TABLE versions(
    seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,len INTEGER NOT NULL,hash BLOB NOT NULL)";

fn profile_key(root: &Path) -> Result<DbKey, Error> {
    let profile = crate::security::Profile::load(root.join("profile.json"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(profile.key())
}

fn run() -> Result<(), Error> {
    let root = std::path::PathBuf::from(env::var_os("CUTIE_EXPERIMENT_DIR").ok_or("missing dir")?);
    let key = profile_key(&root)?;
    let mode = env::var("CUTIE_EXPERIMENT_MODE")?;
    if matches!(mode.as_str(), "rotate" | "rotate-mirrors") {
        return rotate::copy(&root, &key, mode == "rotate-mirrors");
    }
    let mirror = matches!(mode.as_str(), "mirror" | "inventory" | "mirror-range");
    let catalog = root.join(if mirror { "db/cutie.db" } else { "catalog" });
    if mode == "init" {
        fs::File::create_new(&catalog)?;
    }
    let mut db = open(&catalog, &key, mode == "init" || mode == "write")?;

    match mode.as_str() {
        "range" => ranges::report(&db, &root, &key, false)?,
        "mirror-range" => ranges::report(&db, &root.join("db"), &key, true)?,
        "inventory" => inventory::report(&db, &root.join("db"), &key)?,
        "init" => db.execute_batch(SCHEMA)?,
        "write" => publish(&root, &key, &mut db, std::io::stdin().lock())?,
        "verify" | "mirror" => {
            let sql = if mirror {
                "SELECT m.id,m.len,m.hash,h.id FROM mirrors m JOIN history h USING(seq) ORDER BY seq"
            } else {
                "SELECT id,len,hash,NULL FROM versions ORDER BY seq"
            };
            let mut stmt = db.prepare(sql)?;
            let root = if mirror { root.join("db") } else { root };
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                if !inventory::valid(&id) {
                    return Err("bad id".into());
                }
                let len: i64 = row.get(1)?;
                let hash: Vec<u8> = row.get(2)?;
                verify(
                    &root.join(format!("{id}.body")),
                    &body_key(&key, &id)?,
                    len,
                    &hash,
                )?;
                let hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                if mirror {
                    let version: String = row.get(3)?;
                    println!("mirror {version} {len} {hex}");
                } else {
                    println!("verified {len} {hex}");
                }
            }
        }
        _ => return Err("unknown mode".into()),
    }
    Ok(())
}

#[test]
#[ignore = "isolated process launched by tests/external_bodies.py"]
fn experiment() {
    if let Err(e) = run() {
        eprintln!("external body: {e}");
        std::process::exit(87)
    }
}
