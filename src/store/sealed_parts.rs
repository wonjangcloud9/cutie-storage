//! Optional second encryption layer for S3 bodies in a SQLCipher database.
//! Keep ciphertext lengths stable. Keys and detached tags live inside the same
//! encrypted transaction and are removed by cascading foreign keys.
pub(crate) mod bodies;
pub(crate) mod customer;
pub(crate) mod kms;
pub(crate) mod upload;
use super::*;
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand,
};
use rusqlite::{Error, Result, blob::Blob, functions::FunctionFlags};
use zeroize::Zeroizing;

// Persistent format constants, independent of transfer buffer tuning.
const FRAME: usize = 256 * 1024;
const TAG: usize = 16;
const TABLE: &str = "sealed_parts_v1";

pub(crate) fn register(db: &Connection) -> Result<()> {
    db.create_scalar_function(
        "cutie_body_writer",
        0,
        FunctionFlags::SQLITE_INNOCUOUS,
        |_| Ok(1),
    )?;
    db.create_scalar_function(
        "cutie_part_writer",
        0,
        FunctionFlags::SQLITE_INNOCUOUS,
        |_| Ok(1),
    )
}

pub(crate) fn enabled(db: &Connection) -> Result<bool> {
    db.table_exists(Some("main"), TABLE)
}

pub(crate) fn check(db: &Connection, encrypted: bool) -> Result<()> {
    bodies::check(db, encrypted)?;
    let installed = enabled(db)?;
    let mut stmt = db.prepare(
        "SELECT sql FROM sqlite_schema WHERE name IN
        ('sealed_parts_v1','sealed_startup','sealed_insert','sealed_update','sealed_delete')",
    )?;
    let definitions = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>>>()?;
    if !installed && definitions.is_empty() {
        return Ok(());
    }
    if !installed
        || definitions.len() != DEFINITIONS.len()
        || !definitions.iter().all(|sql| is_definition(sql))
        || !encrypted
        || db
            .prepare(
                "SELECT 1 FROM upload_parts p LEFT JOIN sealed_parts_v1 s USING(upload,number)
         WHERE s.upload IS NULL LIMIT 1",
            )?
            .exists([])?
    {
        eprintln!("invalid sealed part database or missing SQLCipher key");
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

pub(super) fn configure(db: &Connection, encrypted: bool) -> Result<()> {
    let activate = match std::env::var_os("CUTIE_SEAL_PARTS") {
        None => false,
        Some(v) if v == "1" => true,
        _ => {
            eprintln!("CUTIE_SEAL_PARTS must be 1 or unset");
            return Err(Error::InvalidQuery);
        }
    };
    let tx = db.unchecked_transaction()?;
    check(&tx, encrypted)?;
    let full = bodies::requested()?;
    if (activate || full) && !enabled(&tx)? {
        if !encrypted
            || tx
                .prepare("SELECT 1 FROM upload_parts LIMIT 1")?
                .exists([])?
        {
            eprintln!("part encryption requires SQLCipher and no existing staged parts");
            return Err(Error::InvalidQuery);
        }
        install(&tx)?;
    }
    if full && !bodies::enabled(&tx)? {
        if tx.prepare("SELECT 1 FROM objects UNION ALL SELECT 1 FROM history UNION ALL SELECT 1 FROM uploads LIMIT 1")?.exists([])? {
            eprintln!("migrate an existing database with --rotate-body-keys");
            return Err(Error::InvalidQuery);
        }
        bodies::install(&tx)?;
    }
    if enabled(&tx)? {
        tx.execute_batch("PRAGMA secure_delete=ON")?;
    }
    tx.commit()
}

// Older writers execute controls::SCHEMA's INSERT OR IGNORE on every
// startup. Require support there as well as at the point of part mutation.
const DEFINITIONS: [&str;5] = [
    "CREATE TABLE sealed_parts_v1(
               upload TEXT NOT NULL, number INTEGER NOT NULL, material TEXT NOT NULL,
               tags TEXT NOT NULL, PRIMARY KEY(upload,number),
               FOREIGN KEY(upload,number) REFERENCES upload_parts(upload,number) ON DELETE CASCADE)",
    "CREATE TRIGGER sealed_startup BEFORE INSERT ON owner_identity
               BEGIN SELECT cutie_part_writer(); END",
    "CREATE TRIGGER sealed_insert BEFORE INSERT ON upload_parts
               BEGIN SELECT cutie_part_writer(); END",
    "CREATE TRIGGER sealed_update BEFORE UPDATE ON upload_parts
               BEGIN SELECT cutie_part_writer(); END",
    "CREATE TRIGGER sealed_delete BEFORE DELETE ON upload_parts
               BEGIN SELECT cutie_part_writer(); END",
];

pub(crate) fn is_definition(sql: &str) -> bool {
    DEFINITIONS.contains(&sql)
}

fn install(db: &Connection) -> Result<()> {
    for definition in DEFINITIONS {
        db.execute_batch(definition)?;
    }
    Ok(())
}

fn key(secret: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, secret)
        .map(LessSafeKey::new)
        .map_err(|_| Error::InvalidQuery)
}

fn nonce(frame: usize) -> Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&(frame as u64).to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

// rowid may change during export or compaction. Bind the logical identity.
fn binding(db: &Connection, table: &str, row: i64) -> Result<Vec<u8>> {
    if table != "upload_parts" {
        return bodies::binding(db, table, row);
    }
    db.query_row(
        "SELECT u.bucket,u.key,p.upload,p.number,p.etag,length(p.data),typeof(p.crc32)||hex(p.crc32),p.sha256,
                u.algorithm,u.mime,u.metadata,o.principal,t.tags,l.hold,l.mode,l.until_ms
         FROM upload_parts p JOIN uploads u ON u.id=p.upload
         LEFT JOIN upload_owners o ON o.upload=u.id
         LEFT JOIN upload_tags t ON t.upload=u.id
         LEFT JOIN upload_locks l ON l.upload=u.id WHERE p.rowid=?",
        [row],
        |r| {
            let text = |i: usize| r.get::<_, String>(i);
            serde_json::to_vec(&(
                "cutie/pending/v1",
                text(0)?,
                text(1)?,
                text(2)?,
                r.get::<_, i64>(3)?,
                text(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                (
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    text(10)?,
                ),
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
                (
                    r.get::<_, Option<i64>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                    r.get::<_, Option<i64>>(15)?,
                ),
            ))
            .map_err(|_| Error::InvalidQuery)
        },
    )
}

// Called once, after the write or copy, before committing the writer transaction.
// A retry, including a replacement with identical bytes, always gets a fresh key.
pub(super) fn seal(db: &Connection, row: i64) -> Result<()> {
    if !enabled(db)? {
        return Ok(());
    }
    encrypt(db, "upload_parts", row, None)
}

// Reopen through the same authenticated reader used by downloads. This
// checks the persisted frame/tag association inside the writer transaction.
pub(super) fn readback(db: &Connection, table: &str, row: i64) -> S3Result<()> {
    let reader = Reader::open(db, table, row).map_err(internal)?;
    if reader.frames.is_none() {
        return Err(s3_error!(InternalError));
    }
    let mut buf = Zeroizing::new(vec![0; FRAME.min(reader.len())]);
    for start in (0..reader.len()).step_by(FRAME) {
        let n = FRAME.min(reader.len() - start);
        reader
            .read_at_exact(&mut buf[..n], start)
            .map_err(internal)?;
    }
    Ok(())
}

fn encrypt(db: &Connection, table: &str, row: i64, previous: Option<Frames>) -> Result<()> {
    if db.is_autocommit() {
        return Err(Error::InvalidQuery);
    }
    let mut raw = Zeroizing::new([0; 32]);
    rand::fill(raw.as_mut()).map_err(|_| Error::InvalidQuery)?;
    let cipher = key(raw.as_ref())?;
    let aad = binding(db, table, row)?;
    let mut body = db.blob_open("main", table, "data", row, false)?;
    let mut tags = Vec::new();
    let mut buf = Zeroizing::new(vec![0; FRAME.min(body.len())]);
    for frame in 0..body.len().div_ceil(FRAME).max(1) {
        let start = frame * FRAME;
        let chunk = &mut buf[..FRAME.min(body.len() - start)];
        if !chunk.is_empty() {
            body.read_at_exact(chunk, start)?;
        }
        if let Some(old) = &previous {
            old.decrypt(frame, chunk)?;
        }
        let tag = cipher
            .seal_in_place_separate_tag(nonce(frame), Aad::from(&aad), chunk)
            .map_err(|_| Error::InvalidQuery)?;
        tags.extend_from_slice(tag.as_ref());
        if !chunk.is_empty() {
            body.write_at(chunk, start)?;
        }
    }
    body.close()?;
    let encoded = Zeroizing::new(STANDARD.encode(raw.as_ref()));
    if table != "upload_parts" {
        #[cfg(test)]
        crate::recovery::interrupt("body-before-key");
        return bodies::save(
            db,
            table,
            row,
            encoded.as_str(),
            STANDARD.encode(tags),
            previous.is_some(),
        );
    }
    #[cfg(test)]
    crate::recovery::interrupt("part-before-key");
    if previous.is_some() {
        db.execute(
            "DELETE FROM sealed_parts_v1 WHERE (upload,number)=
             (SELECT upload,number FROM upload_parts WHERE rowid=?)",
            [row],
        )?;
    }

    if db.execute(
        "INSERT INTO sealed_parts_v1 SELECT upload,number,?,? FROM upload_parts WHERE rowid=?",
        params![encoded.as_str(), STANDARD.encode(tags), row],
    )? != 1
    {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

struct Frames {
    identity: [u8; 32],
    cipher: LessSafeKey,
    aad: Vec<u8>,
    tags: Vec<u8>,
}

impl Frames {
    fn decrypt(&self, frame: usize, buf: &mut [u8]) -> Result<()> {
        let tag = &self.tags[frame * TAG..(frame + 1) * TAG];
        self.cipher
            .open_in_place_separate_tag(nonce(frame), Aad::from(&self.aad), tag, buf)
            .map_err(|_| Error::InvalidQuery)?;
        Ok(())
    }
}

pub(crate) struct Reader<'a> {
    body: Blob<'a>,
    frames: Option<Frames>,
    cursor: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn raw(db: &'a Connection, schema: &str, table: &str, row: i64) -> Result<Self> {
        Ok(Self {
            body: db.blob_open(schema, table, "data", row, true)?,
            frames: None,
            cursor: 0,
        })
    }

    pub(crate) fn open(db: &'a Connection, table: &str, row: i64) -> Result<Self> {
        let mut reader = Self::raw(db, "main", table, row)?;
        let sql = match table {
            "upload_parts" if enabled(db)? => {
                "SELECT material,tags FROM sealed_parts_v1 s JOIN upload_parts p USING(upload,number) WHERE p.rowid=?"
            }
            "objects" if bodies::enabled(db)? => {
                "SELECT material,tags FROM sealed_live_v1 JOIN objects o USING(bucket,key) WHERE o.rowid=?"
            }
            "history" if bodies::enabled(db)? => {
                "SELECT material,tags FROM sealed_history_v1 WHERE seq=?"
            }
            _ => return Ok(reader),
        };
        {
            let (material, encoded) = db.query_row(sql, [row], |r| {
                Ok((
                    Zeroizing::new(r.get::<_, String>(0)?),
                    r.get::<_, String>(1)?,
                ))
            })?;
            let aad = binding(db, table, row)?;
            let raw = kms::decode(&material, &aad, table)?;
            let tags = STANDARD.decode(encoded).map_err(|_| Error::InvalidQuery)?;
            if tags.len() != TAG * reader.len().div_ceil(FRAME).max(1) {
                return Err(Error::InvalidQuery);
            }
            let frames = Frames {
                identity: sha2::Sha256::digest(raw.as_slice()).into(),
                cipher: key(&raw)?,
                aad,
                tags,
            };
            if reader.len() == 0 {
                frames.decrypt(0, &mut [])?;
            }
            reader.frames = Some(frames);
        }
        Ok(reader)
    }

    pub(crate) fn key_changed(&self, old: &Self) -> bool {
        self.frames.as_ref().is_some_and(|new| {
            old.frames
                .as_ref()
                .is_none_or(|before| before.identity != new.identity)
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.body.len()
    }

    pub(crate) fn read_at_exact(&self, mut out: &mut [u8], mut pos: usize) -> Result<()> {
        let Some(frames) = &self.frames else {
            return self.body.read_at_exact(out, pos);
        };
        if pos > self.len() || out.len() > self.len() - pos {
            return Err(Error::InvalidQuery);
        }
        let mut buf = Zeroizing::new(Vec::new());
        while !out.is_empty() {
            let index = pos / FRAME;
            let start = index * FRAME;
            let size = FRAME.min(self.len() - start);
            if start == pos && out.len() >= size {
                let (block, rest) = out.split_at_mut(size);
                self.body.read_at_exact(block, start)?;
                frames.decrypt(index, block)?;
                pos += size;
                out = rest;
                continue;
            }
            if buf.is_empty() {
                buf.resize(FRAME.min(self.len()), 0);
            }
            let block = &mut buf[..size];
            self.body.read_at_exact(block, start)?;
            frames.decrypt(index, block)?;
            let available = &block[pos - start..];
            let n = available.len().min(out.len());
            out[..n].copy_from_slice(&available[..n]);
            out = &mut out[n..];
            pos += n;
        }
        Ok(())
    }
}

impl std::io::Read for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = out.len().min(self.len() - self.cursor);
        self.read_at_exact(&mut out[..n], self.cursor)
            .map_err(std::io::Error::other)?;
        self.cursor += n;
        Ok(n)
    }
}

// Only called on an independently verified, private SQLCipher export.
// Never commit a plaintext intermediate or mutate the original database.
pub(crate) fn rotate(db: &Connection) -> Result<()> {
    register(db)?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON")?;
    let tx = db.unchecked_transaction()?;
    if tx
        .prepare("SELECT 1 FROM uploads WHERE id LIKE '%-enc1'")?
        .exists([])?
    {
        return Err(Error::InvalidQuery);
    }
    let existing = enabled(&tx)?;
    if !existing {
        install(&tx)?;
    }
    {
        let mut stmt = tx.prepare("SELECT rowid FROM upload_parts ORDER BY rowid")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            let old = if existing {
                Reader::open(&tx, "upload_parts", id)?.frames
            } else {
                None
            };
            encrypt(&tx, "upload_parts", id, old)?;
            #[cfg(test)]
            crate::recovery::interrupt("part-keys");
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
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
            CREATE TABLE buckets(name TEXT PRIMARY KEY);
            INSERT INTO buckets VALUES('records');",
        )
        .unwrap();
        db.execute_batch(controls::SCHEMA).unwrap();
        db.execute_batch(multipart::SCHEMA).unwrap();
        db.execute_batch(versions::SCHEMA).unwrap();
        db.execute_batch(tags::SCHEMA).unwrap();
        db.execute_batch(
            "INSERT INTO uploads VALUES('u','records','file',123,NULL,'{}',NULL);
            INSERT INTO upload_locks VALUES('u',1,NULL,NULL);
            INSERT INTO upload_owners VALUES('u','writer');
            INSERT INTO upload_tags VALUES('u','[]');",
        )
        .unwrap();
        install(&db).unwrap();
        db
    }

    fn put(db: &Connection, number: i32, bytes: &[u8]) -> i64 {
        let tx = db.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO upload_parts VALUES('u',?,0,'tag',x'00FF000000000000',NULL,?)",
            params![number, bytes],
        )
        .unwrap();
        let id = tx.last_insert_rowid();
        seal(&tx, id).unwrap();
        tx.commit().unwrap();
        id
    }

    fn stored(db: &Connection) -> (Vec<u8>, String) {
        db.query_row("SELECT data,material FROM upload_parts JOIN sealed_parts_v1 USING(upload,number) WHERE number=1",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap()
    }

    #[test]
    fn fresh_keys_on_retry_rotation_and_cleanup() {
        let db = fixture();
        let data = vec![42; FRAME * 2 + 21];
        put(&db, 1, &data);
        let (first, old) = stored(&db);
        assert_ne!(first, data);
        let row = put(&db, 1, &data);
        let (second, next) = stored(&db);
        assert_ne!(first, second);
        assert!(old != next);
        put(&db, 2, &[]);
        rotate(&db).unwrap();
        let (third, new) = stored(&db);
        assert_ne!(second, third);
        assert!(new != next);
        let mut bytes = vec![0; FRAME + 9];
        Reader::open(&db, "upload_parts", row)
            .unwrap()
            .read_at_exact(&mut bytes, FRAME - 3)
            .unwrap();
        assert_eq!(bytes, data[FRAME - 3..2 * FRAME + 6]);
        db.execute("DELETE FROM uploads", []).unwrap();
        assert!(
            !db.prepare("SELECT 1 FROM sealed_parts_v1")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }

    #[test]
    fn reject_changed_context_swaps_missing_keys_and_bad_empty_tags() {
        for sql in [
            "UPDATE uploads SET key='other'",
            "UPDATE upload_owners SET principal='other'",
            "UPDATE upload_locks SET hold=0",
            "UPDATE upload_tags SET tags='other'",
            "UPDATE upload_parts SET crc32=NULL",
            "UPDATE upload_parts SET data=zeroblob(length(data))",
            "UPDATE sealed_parts_v1 SET tags='' WHERE number=1",
            "DELETE FROM sealed_parts_v1 WHERE number=1",
            "UPDATE upload_parts SET data=(SELECT data FROM upload_parts WHERE number=2) WHERE number=1;
             UPDATE sealed_parts_v1 SET (material,tags)=(SELECT material,tags FROM sealed_parts_v1 WHERE number=2) WHERE number=1",
        ] {
            let db=fixture();
            let row=put(&db,1,b"maya");
            put(&db,2,b"maya");
            db.execute_batch(sql).unwrap();
            assert!(Reader::open(&db,"upload_parts",row).and_then(|r|r.read_at_exact(&mut [0;4],0)).is_err(),"{sql}");
            assert!(rotate(&db).is_err());
        }
        let db = fixture();
        let row = put(&db, 1, &[]);
        db.execute(
            "UPDATE sealed_parts_v1 SET tags='AAAAAAAAAAAAAAAAAAAAAA=='",
            [],
        )
        .unwrap();
        assert!(Reader::open(&db, "upload_parts", row).is_err());
    }
}
