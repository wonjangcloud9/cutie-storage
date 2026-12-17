//! Only rebuild history in a private encrypted export of a stopped store.
use super::{Error, incremental};
use rusqlite::Connection;

const LEGACY: &str = "CREATE TABLE history(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL REFERENCES versioning(bucket),
 key TEXT NOT NULL, id TEXT NOT NULL, updated INTEGER NOT NULL,
 etag TEXT, mime TEXT, metadata TEXT, data BLOB, crc32 TEXT, sha256 TEXT,
 hold INTEGER NOT NULL DEFAULT 0, mode TEXT, until_ms INTEGER,
 UNIQUE(bucket,key,id), CHECK((etag IS NULL)=(data IS NULL)))";
const CURRENT: &str = include_str!("../store/history.sql");

pub(super) fn equivalent(old: &str, new: &str) -> bool {
    old == LEGACY
        && new
            == CURRENT
                .split_once(';')
                .unwrap()
                .0
                .replacen(" IF NOT EXISTS", "", 1)
}

pub(super) fn rebuild(db: &Connection) -> Result<(), Error> {
    incremental::prepare(db)?;
    db.execute_batch("PRAGMA main.synchronous=FULL")?;
    let tx = db.unchecked_transaction()?;
    let schema: String = tx.query_row(
        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name='history'",
        [],
        |r| r.get(0),
    )?;
    if schema != LEGACY {
        return Err("expected the previous history layout".into());
    }
    tx.execute_batch("DROP TABLE main.history")?;
    tx.execute_batch(CURRENT)?;
    incremental::refresh(
        &tx,
        "history",
        &mut vec![0; 256 * 1024],
        &mut vec![0; 256 * 1024],
    )?;
    tx.execute_batch(
        "DELETE FROM main.sqlite_sequence WHERE name='history';
       INSERT INTO main.sqlite_sequence(name,seq)
       SELECT name,seq FROM original.sqlite_sequence WHERE name='history';",
    )?;
    tx.commit()?;
    Ok(())
}
