//! Installed on an empty SQLCipher store or by offline export. Every physical copy has its
//! own key, including the live projection of a versioned object.
use super::*;

const DEFINITIONS: &[&str] = &[
    "CREATE TABLE sealed_live_v1(bucket TEXT NOT NULL,key TEXT NOT NULL,material TEXT NOT NULL,tags TEXT NOT NULL,
        PRIMARY KEY(bucket,key),FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE)",
    "CREATE TABLE sealed_history_v1(seq INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,
        material TEXT NOT NULL,tags TEXT NOT NULL)",
    "CREATE TRIGGER body_startup BEFORE INSERT ON owner_identity BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_insert BEFORE INSERT ON objects BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_update BEFORE UPDATE ON objects BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_delete BEFORE DELETE ON objects BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_version_insert BEFORE INSERT ON history BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_version_update BEFORE UPDATE ON history BEGIN SELECT cutie_body_writer(); END",
    "CREATE TRIGGER body_version_delete BEFORE DELETE ON history BEGIN SELECT cutie_body_writer(); END",
];

pub(crate) fn is_definition(sql: &str) -> bool {
    DEFINITIONS.contains(&sql)
}

pub(crate) fn enabled(db: &Connection) -> Result<bool> {
    db.table_exists(Some("main"), "sealed_live_v1")
}

pub(crate) fn check(db: &Connection, encrypted: bool) -> Result<()> {
    let mut stmt = db.prepare("SELECT sql FROM sqlite_schema WHERE name IN
        ('sealed_live_v1','sealed_history_v1','body_startup','body_insert','body_update','body_delete',
        'body_version_insert','body_version_update','body_version_delete')")?;
    let defs = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>>>()?;
    if defs.is_empty() {
        return Ok(());
    }
    if !encrypted || !super::enabled(db)? || defs.len()!=DEFINITIONS.len()
        || !defs.iter().all(|s| is_definition(s))
        || db.prepare("SELECT 1 FROM objects LEFT JOIN sealed_live_v1 USING(bucket,key) WHERE material IS NULL
            UNION ALL SELECT 1 FROM history LEFT JOIN sealed_history_v1 USING(seq)
            WHERE (etag IS NULL) != (material IS NULL) LIMIT 1")?.exists([])? {
        return Err(Error::InvalidQuery);
    }
    kms::validate(db)
}

// A lock change reauthenticates the previous record and generates a new key.
pub(super) fn binding(db: &Connection, table: &str, row: i64) -> Result<Vec<u8>> {
    let sql = match table {
        "objects" => {
            "SELECT bucket,key,NULL,updated,etag,mime,metadata,length(data),NULL,NULL,NULL FROM objects WHERE rowid=?"
        }
        "history" => {
            "SELECT bucket,key,id,updated,etag,mime,metadata,length(data),hold,mode,until_ms FROM history WHERE seq=? AND etag IS NOT NULL"
        }
        _ => return Err(Error::InvalidQuery),
    };
    db.query_row(sql, [row], |r| {
        serde_json::to_vec(&(
            "cutie/body/v1",
            table,
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, Option<i64>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, Option<i64>>(10)?,
        ))
        .map_err(|_| Error::InvalidQuery)
    })
}

pub(super) fn save(
    db: &Connection,
    table: &str,
    row: i64,
    material: &str,
    tags: String,
    rotate: bool,
) -> Result<()> {
    let (remove, insert) = match table {
        "objects" => (
            "DELETE FROM sealed_live_v1 WHERE (bucket,key)=(SELECT bucket,key FROM objects WHERE rowid=?)",
            "INSERT INTO sealed_live_v1 SELECT bucket,key,?,? FROM objects WHERE rowid=?",
        ),
        "history" => (
            "DELETE FROM sealed_history_v1 WHERE seq=?",
            "INSERT INTO sealed_history_v1(material,tags,seq) VALUES(?,?,?)",
        ),
        _ => return Err(Error::InvalidQuery),
    };
    if rotate && db.execute(remove, [row])? != 1 {
        return Err(Error::InvalidQuery);
    }
    if db.execute(insert, params![material, tags, row])? != 1 {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

pub(crate) fn update_lock(
    db: &Connection,
    seq: i64,
    update: impl FnOnce() -> S3Result<()>,
) -> S3Result<()> {
    if !enabled(db).map_err(internal)? {
        return update();
    }
    let previous = Reader::open(db, "history", seq)
        .map_err(internal)?
        .frames
        .ok_or_else(|| s3_error!(InternalError))?;
    update()?;
    // The update copied ciphertext unchanged. Authenticate it against the
    // old lock before committing ciphertext under the new lock.
    encrypt(db, "history", seq, Some(previous)).map_err(write_error)
}

pub(crate) fn seal(db: &Connection, table: &str, row: i64) -> Result<()> {
    encrypt(db, table, row, None)
}

pub(crate) fn requested() -> Result<bool> {
    match std::env::var_os("CUTIE_SEAL_BODIES") {
        None => Ok(false),
        Some(v) if v == "1" => Ok(true),
        _ => {
            eprintln!("CUTIE_SEAL_BODIES must be 1 or unset");
            Err(Error::InvalidQuery)
        }
    }
}

pub(super) fn install(db: &Connection) -> Result<()> {
    for sql in DEFINITIONS {
        db.execute_batch(sql)?;
    }
    Ok(())
}

pub(crate) fn rotate(db: &Connection) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let existing = enabled(&tx)?;
    if existing && (kms::present(&tx, None, None)? || customer::present(&tx, None, None)?) {
        return Err(Error::InvalidQuery);
    }
    if !existing {
        install(&tx)?;
    }
    for table in ["objects", "history"] {
        let mut stmt = tx.prepare(&format!(
            "SELECT rowid FROM {table} WHERE etag IS NOT NULL ORDER BY rowid"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id = r.get(0)?;
            let old = if existing {
                Reader::open(&tx, table, id)?.frames
            } else {
                None
            };
            encrypt(&tx, table, id, old)?;
            #[cfg(test)]
            crate::recovery::interrupt("body-keys");
        }
    }
    check(&tx, true)?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        register(&db).unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE owner_identity(id TEXT);
            CREATE TABLE objects(bucket TEXT,key TEXT,updated INTEGER,etag TEXT,mime TEXT,metadata TEXT,data BLOB,PRIMARY KEY(bucket,key));
            CREATE TABLE versioning(bucket TEXT PRIMARY KEY);
            INSERT INTO versioning VALUES('a');
            CREATE TABLE uploads(id TEXT PRIMARY KEY);
            CREATE TABLE upload_parts(upload TEXT,number INTEGER,PRIMARY KEY(upload,number));
            INSERT INTO objects VALUES('a','x',1,'tag',NULL,'{}',x'616263'),('a','y',1,'tag',NULL,'{}',x'616263'),('a','zero',1,'empty',NULL,'{}',x'');").unwrap();
        db.execute_batch(include_str!("../history.sql")).unwrap();
        db.execute_batch(
            "INSERT INTO history(bucket,key,id,updated,etag,metadata,data,hold)
            VALUES('a','x','v1',1,'tag','{}',x'616263',1),('a','x','v2',1,'tag','{}',x'616263',1);",
        )
        .unwrap();
        super::super::install(&db).unwrap();
        rotate(&db).unwrap();
        db
    }

    #[test]
    fn bucket_readback_aborts_publication_on_tag_damage() {
        let mut db = fixture();
        db.execute_batch("CREATE TABLE bucket_settings(bucket TEXT, kind TEXT, value TEXT);
            DELETE FROM history;
            DELETE FROM versioning;
            CREATE TRIGGER damage AFTER INSERT ON sealed_live_v1
            BEGIN UPDATE sealed_live_v1 SET tags='AAAAAAAAAAAAAAAAAAAAAA==' WHERE key=NEW.key; END;").unwrap();
        controls::save(&db, "a", "encryption", &"AES256").unwrap();
        assert!(controls::explicit_aes(&db, "a").unwrap());
        {
            let tx = db.transaction().unwrap();
            tx.execute(
                "INSERT OR REPLACE INTO objects VALUES('a','x',2,'new',NULL,'{}',x'646566')",
                [],
            )
            .unwrap();
            let error = versions::record(&tx, "a", "x", None).unwrap_err();
            assert_eq!(error.code().as_str(), "InternalError");
        }
        let mut out = [0; 3];
        Reader::open(&db, "objects", 1)
            .unwrap()
            .read_at_exact(&mut out, 0)
            .unwrap();
        assert_eq!(&out, b"abc");
        db.execute("UPDATE bucket_settings SET value='false'", [])
            .unwrap();
        assert!(controls::explicit_aes(&db, "a").is_err());
    }

    #[test]
    fn independent_material_for_duplicates_projections_and_rotation() {
        let db = fixture();
        let keys = || {
            db.prepare(
                "SELECT material FROM sealed_live_v1 UNION SELECT material FROM sealed_history_v1",
            )
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<std::collections::HashSet<_>>>()
            .unwrap()
        };
        let before = keys();
        assert_eq!(before.len(), 5);
        rotate(&db).unwrap();
        assert!(before.is_disjoint(&keys()));
        for table in ["objects", "history"] {
            let mut data = [0; 3];
            Reader::open(&db, table, 1)
                .unwrap()
                .read_at_exact(&mut data, 0)
                .unwrap();
            assert_eq!(data, *b"abc");
        }
        db.execute_batch("DELETE FROM objects; DELETE FROM history")
            .unwrap();
        assert!(keys().is_empty());
    }

    #[test]
    fn altered_context_ciphertext_and_empty_tag_fail_closed() {
        for (table,row,sql) in [
            ("objects",1,"UPDATE objects SET data=zeroblob(3) WHERE key='x'"),
            ("objects",1,"UPDATE objects SET metadata='changed' WHERE key='x'"),
            ("objects",3,"UPDATE sealed_live_v1 SET tags='AAAAAAAAAAAAAAAAAAAAAA==' WHERE key='zero'"),
            ("history",1,"UPDATE history SET hold=0 WHERE seq=1"),
            ("history",1,"DELETE FROM sealed_history_v1 WHERE seq=1"),
            ("history",1,"UPDATE history SET data=(SELECT data FROM history WHERE seq=2) WHERE seq=1;
                UPDATE sealed_history_v1 SET (material,tags)=(SELECT material,tags FROM sealed_history_v1 WHERE seq=2) WHERE seq=1")
        ]{
            let db=fixture();
            db.execute_batch(sql).unwrap();
            if row==3 {
                assert!(Reader::open(&db,table,row).is_err());
                continue;
            }
            assert!(Reader::open(&db,table,row).and_then(|reader|reader.read_at_exact(&mut [0;3],0)).is_err());
            assert!(rotate(&db).is_err());
        }
    }
}
