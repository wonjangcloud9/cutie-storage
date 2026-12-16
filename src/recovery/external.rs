//! Test-only external body experiment. No production DB or S3 format changes.
use crate::security::{DbKey, publish_copy, unlock};
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::{env, fs, io::Read, path::Path};

type Error = Box<dyn std::error::Error>;
const CHUNK: usize = 256 * 1024;

fn open(path: &Path, key: &DbKey, write: bool) -> Result<Connection, Error> {
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    unlock(&db, Some(key))?;
    if write {
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE;")?;
    }
    Ok(db)
}

// Reopen the sealed file before committing a reference. Bind the sequence,
// byte count and whole-body hash to the encrypted catalog.
fn verify(path: &Path, key: &DbKey, len: i64, hash: &[u8]) -> Result<(), Error> {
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
        sha.update(data);
        total += data.len() as i64;
        index += 1;
    }
    if total != len || &sha.finalize()[..] != hash {
        return Err("body mismatch".into());
    }
    Ok(())
}

fn publish(
    root: &Path,
    key: &DbKey,
    db: &mut Connection,
    mut input: impl Read,
) -> Result<(), Error> {
    let id: String = db.query_row("SELECT lower(hex(randomblob(24)))", [], |r| r.get(0))?;
    let temp = root.join(format!("{id}.partial"));
    let dest = root.join(format!("{id}.body"));
    fs::File::create_new(&temp)?;
    let mut sha = Sha256::new();
    let mut len = 0i64;
    {
        let mut body = open(&temp, key, true)?;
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
    verify(&temp, key, len, &hash)?;
    publish_copy(&temp, &dest)?;
    super::interrupt("before-reference");
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO versions(id,len,hash) VALUES(?,?,?)",
        params![id, len, &hash[..]],
    )?;
    super::interrupt("before-reference-commit");
    tx.commit()?;
    super::interrupt("after-reference-commit");
    Ok(())
}

fn run() -> Result<(), Error> {
    let root = std::path::PathBuf::from(env::var_os("CUTIE_EXPERIMENT_DIR").ok_or("missing dir")?);
    let profile = crate::security::Profile::load(root.join("profile.json"))?;
    let key = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(profile.key())?;
    let catalog = root.join("catalog");
    let mode = env::var("CUTIE_EXPERIMENT_MODE")?;
    if mode == "init" {
        fs::File::create_new(&catalog)?;
    }
    let mut db = open(&catalog, &key, mode != "verify")?;
    const SCHEMA: &str = "CREATE TABLE versions(
        seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,len INTEGER NOT NULL,hash BLOB NOT NULL)";
    match mode.as_str() {
        "init" => db.execute_batch(SCHEMA)?,
        "write" => publish(&root, &key, &mut db, std::io::stdin().lock())?,
        "verify" => {
            let mut stmt = db.prepare("SELECT id,len,hash FROM versions ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                if id.len() != 48 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("bad id".into());
                }
                let len: i64 = row.get(1)?;
                let hash: Vec<u8> = row.get(2)?;
                verify(&root.join(format!("{id}.body")), &key, len, &hash)?;
                let hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                println!("verified {len} {hex}");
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
