//! Only enabled buckets maintain history. The objects table remains the live view.
use super::*;
use ::time::OffsetDateTime;

// Keep data last so SQLite can encode the zero-filled tail without
// materializing the entire body. Existing tables keep their physical order.
pub(super) const SCHEMA: &str = concat!(
    "
CREATE TABLE IF NOT EXISTS versioning(
 bucket TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
 locked INTEGER NOT NULL DEFAULT 0, mode TEXT, days INTEGER, years INTEGER,
 CHECK((mode IS NULL AND days IS NULL AND years IS NULL) OR
       (mode IS NOT NULL AND ((days IS NULL) != (years IS NULL)))));
",
    include_str!("history.sql"),
    "CREATE TABLE IF NOT EXISTS object_parts(
 bucket TEXT NOT NULL, key TEXT NOT NULL, number INTEGER NOT NULL,
 start INTEGER NOT NULL, size INTEGER NOT NULL, crc32 TEXT, sha256 TEXT,
 PRIMARY KEY(bucket,key,number),
 FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS history_parts(
 seq INTEGER NOT NULL REFERENCES history(seq) ON DELETE CASCADE, number INTEGER NOT NULL,
 start INTEGER NOT NULL, size INTEGER NOT NULL, crc32 TEXT, sha256 TEXT,
 PRIMARY KEY(seq,number));
CREATE TABLE IF NOT EXISTS upload_locks(
 upload TEXT PRIMARY KEY REFERENCES uploads(id) ON DELETE CASCADE,
 hold INTEGER NOT NULL, mode TEXT, until_ms INTEGER);"
);

pub(super) fn now() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
fn instant(ms: i64) -> Timestamp {
    (UNIX_EPOCH + Duration::from_millis(ms as u64)).into()
}
pub(super) fn deadline(date: Timestamp) -> S3Result<i64> {
    let nanos = OffsetDateTime::from(date).unix_timestamp_nanos();
    let ms = i64::try_from((nanos + 999_999) / 1_000_000).map_err(internal)?;
    if ms <= now() || ms > 253_402_300_799_999 {
        return Err(s3_error!(InvalidRequest));
    }
    Ok(ms)
}
// On leap day round forward to March 1 when the target year has no February 29.
pub(super) fn years_later(start: OffsetDateTime, years: i32) -> S3Result<i64> {
    let year = start
        .year()
        .checked_add(years)
        .ok_or_else(|| s3_error!(InvalidArgument))?;
    let end = start
        .replace_year(year)
        .or_else(|_| start.replace_ordinal(61)?.replace_year(year))
        .map_err(internal)?;
    deadline(end.into())
}
fn mode(value: &str) -> S3Result<String> {
    match value {
        "GOVERNANCE" | "COMPLIANCE" => Ok(value.to_owned()),
        _ => Err(s3_error!(InvalidArgument)),
    }
}
fn status(value: &str) -> S3Result<bool> {
    match value {
        "ON" => Ok(true),
        "OFF" => Ok(false),
        _ => Err(s3_error!(InvalidArgument)),
    }
}

#[derive(Default)]
pub(super) struct Lock {
    pub hold: bool,
    pub mode: Option<String>,
    pub until: Option<i64>,
}
impl Lock {
    pub fn headers(
        db: &Connection,
        b: &str,
        k: &str,
        m: Option<ObjectLockMode>,
        date: Option<Timestamp>,
        hold: Option<ObjectLockLegalHoldStatus>,
    ) -> S3Result<Option<Self>> {
        if hold.is_some() {
            policy::check(db, b, k, "s3:PutObjectLegalHold")?;
        }
        if m.is_some() || date.is_some() {
            policy::check(db, b, k, "s3:PutObjectRetention")?;
        }
        if m.is_none() && date.is_none() && hold.is_none() {
            return Ok(None);
        }
        if m.is_some() != date.is_some() {
            return Err(s3_error!(InvalidRequest));
        }
        Ok(Some(Self {
            mode: m.map(|v| mode(v.as_str())).transpose()?,
            until: date.map(deadline).transpose()?,
            hold: hold
                .map(|v| status(v.as_str()))
                .transpose()?
                .unwrap_or(false),
        }))
    }
    // Explicit PUT retention overrides the bucket default in S3. A vault
    // publisher must never be able to shorten or bypass that default.
    pub(super) fn check_bounded_retention(
        &self,
        db: &Connection,
        bucket: &str,
        days: Option<std::num::NonZeroU16>,
    ) -> S3Result<()> {
        let Some(until) = self.until else {
            return Ok(());
        };
        let days = days.ok_or_else(|| s3_error!(AccessDenied))?;
        let configured: bool = db.query_row(
            "SELECT mode IS NOT NULL OR days IS NOT NULL OR years IS NOT NULL FROM versioning WHERE bucket=?",
            [bucket], |row| row.get(0)
        ).map_err(internal)?;
        if configured || until > now() + i64::from(days.get()) * 86_400_000 {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }

    pub fn date(&self) -> Option<Timestamp> {
        self.until.map(instant)
    }
    pub fn legal(&self) -> ObjectLockLegalHoldStatus {
        ObjectLockLegalHoldStatus::from_static(if self.hold { "ON" } else { "OFF" })
    }
    fn load(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let hold: i64 = row.get(0)?;
        let mode: Option<String> = row.get(1)?;
        let until = row.get(2)?;
        if !matches!(hold, 0 | 1)
            || !matches!(
                (mode.as_deref(), until),
                (None, None)
                    | (
                        Some("GOVERNANCE" | "COMPLIANCE"),
                        Some(1..=253_402_300_799_999)
                    )
            )
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
            hold: hold == 1,
            mode,
            until,
        })
    }
    pub fn stage(&self, db: &Connection, b: &str, id: &str) -> S3Result<()> {
        require_lock(db, b)?;
        db.execute(
            "INSERT INTO upload_locks VALUES(?,?,?,?)",
            params![id, self.hold, self.mode, self.until],
        )
        .map_err(write_error)?;
        Ok(())
    }
    pub fn staged(db: &Connection, id: &str) -> S3Result<Option<Self>> {
        db.query_row(
            "SELECT hold,mode,until_ms FROM upload_locks WHERE upload=?",
            [id],
            Self::load,
        )
        .optional()
        .map_err(internal)
    }
}

pub fn begin(db: &mut Connection) -> S3Result<rusqlite::Transaction<'_>> {
    db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(write_error)
}
pub(super) fn enabled(db: &Connection, b: &str) -> S3Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM versioning WHERE bucket=?)",
        [b],
        |r| r.get(0),
    )
    .map_err(internal)
}
// Suspended keeps the history but stores every new write and delete marker as
// the single "null" version of its key, replacing the previous null version.
// A database from before this column reads as never suspended.
pub(crate) fn suspended(db: &Connection, b: &str) -> S3Result<bool> {
    let column: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('versioning') WHERE name='suspended')",
            [],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if !column {
        return Ok(false);
    }
    db.query_row(
        "SELECT coalesce((SELECT suspended FROM versioning WHERE bucket=?),0)",
        [b],
        |r| r.get(0),
    )
    .map_err(internal)
}

pub(super) fn migrate(db: &Connection) -> rusqlite::Result<()> {
    let column: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('versioning') WHERE name='suspended')",
        [],
        |r| r.get(0),
    )?;
    if !column {
        db.execute_batch(
            "ALTER TABLE versioning ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0,1))",
        )?;
    }
    Ok(())
}

// Remove the null version a suspended write or delete replaces. Its parts, tags
// and annotations follow by cascade, as for DeleteObject with a version ID.
fn replace_null(db: &Connection, b: &str, k: &str) -> S3Result<()> {
    db.execute(
        "DELETE FROM history WHERE bucket=? AND key=? AND id='null'",
        params![b, k],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn require_lock(db: &Connection, b: &str) -> S3Result<()> {
    bucket(db, b)?;
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM versioning WHERE bucket=? AND locked=1)",
            [b],
            |r| r.get::<_, bool>(0),
        )
        .map_err(internal)?
    {
        return Err(s3_error!(ObjectLockConfigurationNotFoundError));
    }
    Ok(())
}
pub fn enable(db: &Connection, b: &str, locked: bool, reserve: &capacity::Reserve) -> S3Result<()> {
    bucket(db, b)?;
    if controls::get::<bool>(db, b, "directory")? == Some(true) {
        return Err(s3_error!(InvalidBucketState));
    }
    if controls::default_kms(db, b)?.is_some() {
        return Err(s3_error!(InvalidBucketState));
    }
    sealed_parts::kms::reject(db, b, None)?;
    sealed_parts::customer::reject(db, b, None)?;
    if db.table_exists(None, "object_tiers").map_err(internal)?
        && db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM object_tiers WHERE bucket=?)",
                [b],
                |r| r.get::<_, bool>(0),
            )
            .map_err(internal)?
    {
        return Err(s3_error!(InvalidBucketState));
    }
    // All callers already hold an immediate transaction. Recheck under the
    // writer lock before installing triggers or changing the bucket state.
    #[cfg(unix)]
    if !enabled(db, b)? {
        capacity::check(db, b, reserve)?;
        #[cfg(test)]
        crate::recovery::pause_after_capacity_check();
    }
    // A pre-versioning binary cannot maintain the live view and history together.
    // Install once per database on first opt-in. A legacy writer lacks the function.
    db.execute_batch(
        "
        CREATE TRIGGER IF NOT EXISTS history_insert BEFORE INSERT ON objects
          BEGIN SELECT cutie_history_writer(); END;
        CREATE TRIGGER IF NOT EXISTS history_delete BEFORE DELETE ON objects
          BEGIN SELECT cutie_history_writer(); END;
        CREATE TRIGGER IF NOT EXISTS history_update BEFORE UPDATE ON objects
          BEGIN SELECT cutie_history_writer(); END;
        CREATE TRIGGER IF NOT EXISTS history_bucket_delete BEFORE DELETE ON buckets
          BEGIN SELECT cutie_history_writer(); END;",
    )
    .map_err(write_error)?;
    if db
        .execute(
            "INSERT OR IGNORE INTO versioning(bucket,locked) VALUES(?,?)",
            params![b, locked],
        )
        .map_err(write_error)?
        != 0
    {
        // Before activation the live projection is already encrypted. Decode
        // every size, including empty objects, before sealing its null version.
        let threshold = if sealed_parts::bodies::enabled(db).map_err(internal)? {
            -1
        } else {
            download::CHUNK as i64
        };
        db.execute(
            "INSERT INTO history(bucket,key,id,updated,etag,mime,metadata,data,crc32,sha256)
        SELECT bucket,key,'null',updated,etag,mime,metadata,data,crc32,sha256
        FROM objects LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=? AND length(data)<=?",
            params![b,threshold],
        )
        .map_err(write_error)?;
        // Only history changes while this cursor traverses the live table.
        let mut large = db
            .prepare("SELECT rowid,key,length(data) FROM objects WHERE bucket=? AND length(data)>?")
            .map_err(internal)?;
        let mut rows = large.query(params![b, threshold]).map_err(internal)?;
        while let Some(item) = rows.next().map_err(internal)? {
            let row: i64 = item.get(0).map_err(internal)?;
            let key: String = item.get(1).map_err(internal)?;
            let size: u32 = item.get(2).map_err(internal)?;
            store_large_version(db, b, &key, row, size as usize, None, false)?;
        }
        if db.table_exists(None, "local_tiers").map_err(internal)? {
            db.execute("INSERT INTO history_tiers SELECT h.seq,l.class,l.step,0,l.until FROM history h JOIN local_tiers l USING(bucket,key) WHERE h.bucket=? AND h.id='null'",[b]).map_err(write_error)?;
            db.execute("DELETE FROM local_tiers WHERE bucket=?", [b])
                .map_err(write_error)?;
        }
        db.execute(
            "INSERT INTO history_parts
            SELECT h.seq,p.number,p.start,p.size,p.crc32,p.sha256
            FROM object_parts p JOIN history h USING(bucket,key)
            WHERE p.bucket=? AND h.id='null'",
            [b],
        )
        .map_err(write_error)?;
        db.execute(
            "UPDATE completed_parts SET seq=(SELECT seq FROM history h
            WHERE h.bucket=completed_parts.bucket AND h.key=completed_parts.live AND h.id='null'),
            live=NULL WHERE bucket=? AND live IS NOT NULL",
            [b],
        )
        .map_err(write_error)?;
        db.execute("INSERT INTO history_tags SELECT h.seq,t.tags FROM object_tags t JOIN history h USING(bucket,key) WHERE t.bucket=? AND h.id='null'",[b]).map_err(write_error)?;
        db.execute("UPDATE annotations SET live=NULL,version='null',seq=(SELECT seq FROM history h
            WHERE h.bucket=annotations.bucket AND h.key=annotations.key AND h.id='null') WHERE live=?", [b]).map_err(write_error)?;
        db.execute("DELETE FROM object_tags WHERE bucket=?", [b])
            .map_err(write_error)?;
    } else if locked {
        // Object Lock requires versioning Enabled, as in S3.
        if suspended(db, b)? {
            return Err(s3_error!(InvalidBucketState));
        }
        db.execute("UPDATE versioning SET locked=1 WHERE bucket=?", [b])
            .map_err(write_error)?;
    }
    Ok(())
}

// Keep both handles inside the writer transaction. A SELECT carrying the entire
// body can materialize multiple copies in SQLite's in-memory temporary storage.
// None identifies the initial null version when versioning is first enabled.
fn store_large_version(
    db: &Connection,
    b: &str,
    k: &str,
    row: i64,
    size: usize,
    settings: Option<&Lock>,
    null: bool,
) -> S3Result<String> {
    let initial = settings.is_none();
    let unlocked = Lock::default();
    let lock = settings.unwrap_or(&unlocked);
    let sql = "INSERT INTO history(bucket,key,id,updated,etag,mime,metadata,data,crc32,sha256,hold,mode,until_ms)
    VALUES(?1,?2,coalesce(?8,lower(hex(randomblob(20)))),(SELECT updated FROM objects WHERE rowid=?3),
    (SELECT etag FROM objects WHERE rowid=?3),(SELECT mime FROM objects WHERE rowid=?3),
    (SELECT metadata FROM objects WHERE rowid=?3),zeroblob(?4),
    (SELECT crc32 FROM object_checksums WHERE bucket=?1 AND key=?2),
    (SELECT sha256 FROM object_checksums WHERE bucket=?1 AND key=?2),?5,?6,?7)";
    db.execute(
        sql,
        params![
            b,
            k,
            row,
            size as i64,
            lock.hold,
            lock.mode,
            lock.until,
            (initial || null).then_some("null")
        ],
    )
    .map_err(write_error)?;
    let seq = db.last_insert_rowid();
    let id: String = db
        .query_row("SELECT id FROM history WHERE seq=?", [seq], |r| r.get(0))
        .map_err(internal)?;
    copy_body(db, (db, "objects", row), ("history", seq), size, initial)?;
    if initial && sealed_parts::bodies::enabled(db).map_err(internal)? {
        sealed_parts::bodies::seal(db, "history", seq).map_err(write_error)?;
    }
    Ok(id)
}

fn copy_body(
    db: &Connection,
    source: (&Connection, &str, i64),
    dest: (&str, i64),
    size: usize,
    decode: bool,
) -> S3Result<()> {
    // A fresh PUT has not been sealed yet. A lock change copies unchanged
    // ciphertext within one identity. All other sources need authentication.
    let input = if decode {
        sealed_parts::Reader::open(source.0, source.1, source.2)
    } else {
        sealed_parts::Reader::raw(source.0, "main", source.1, source.2)
    }
    .map_err(internal)?;
    let mut output = db
        .blob_open("main", dest.0, "data", dest.1, false)
        .map_err(write_error)?;
    if input.len() != size || output.len() != size {
        return Err(s3_error!(InternalError));
    }
    let mut buf = vec![0; size.min(download::CHUNK)];
    for offset in (0..size).step_by(download::CHUNK) {
        let chunk = &mut buf[..(size - offset).min(download::CHUNK)];
        input.read_at_exact(chunk, offset).map_err(internal)?;
        output.write_at(chunk, offset).map_err(write_error)?;
        #[cfg(test)]
        if offset + chunk.len() < size {
            crate::recovery::interrupt(if source.1 == dest.0 {
                "history-lock"
            } else if dest.0 == "history" {
                "history-copy"
            } else {
                "history-reveal"
            });
        }
    }
    output.close().map_err(write_error)
}

// Removing a current version or a marker can reveal a very large predecessor.
// The new live projection and deletion must commit in one transaction.
fn reveal(tx: &rusqlite::Transaction<'_>, b: &str, k: &str) -> S3Result<()> {
    let prior: Option<(i64, u32)> = tx
        .query_row(
            "SELECT seq,length(data) FROM history WHERE seq=(
            SELECT max(seq) FROM history WHERE bucket=? AND key=?) AND etag IS NOT NULL",
            params![b, k],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    if let Some((seq, size)) = prior {
        tx.execute(
            "INSERT INTO objects(bucket,key,updated,etag,mime,metadata,data)
          SELECT bucket,key,updated,etag,mime,metadata,zeroblob(0) FROM history WHERE seq=?",
            [seq],
        )
        .map_err(write_error)?;
        let live = size_object(tx, size as usize)?;
        copy_body(
            tx,
            (tx, "history", seq),
            ("objects", live),
            size as usize,
            true,
        )?;
        if sealed_parts::bodies::enabled(tx).map_err(internal)? {
            sealed_parts::bodies::seal(tx, "objects", live).map_err(write_error)?;
        }
    }
    Ok(())
}

pub fn record(
    db: &Connection,
    b: &str,
    k: &str,
    explicit: Option<Lock>,
) -> S3Result<Option<String>> {
    let version = record_plain(db, b, k, explicit)?;
    if sealed_parts::bodies::enabled(db).map_err(internal)? {
        let row = db
            .query_row(
                "SELECT rowid FROM objects WHERE bucket=? AND key=?",
                params![b, k],
                |r| r.get(0),
            )
            .map_err(internal)?;
        sealed_parts::bodies::seal(db, "objects", row).map_err(write_error)?;
        if let Some(arn) = controls::default_kms(db, b)? {
            sealed_parts::kms::protect(db, b, k, &arn)?;
        }
        let verify = controls::explicit_aes(db, b)?;
        if verify {
            sealed_parts::readback(db, "objects", row)?;
        }
        if let Some(id) = &version {
            let seq = db
                .query_row(
                    "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
                    params![b, k, id],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            sealed_parts::bodies::seal(db, "history", seq).map_err(write_error)?;
            if verify {
                sealed_parts::readback(db, "history", seq)?;
            }
        }
    }
    metadata::record(db, b, k, version.as_deref(), "CREATE")?;
    Ok(version)
}

fn record_plain(
    db: &Connection,
    b: &str,
    k: &str,
    explicit: Option<Lock>,
) -> S3Result<Option<String>> {
    if explicit.is_some() {
        require_lock(db, b)?
    }
    if !enabled(db, b)? {
        return Ok(None);
    }
    let mut lock = explicit.unwrap_or_default();
    if lock.until.is_some_and(|t| t <= now()) {
        return Err(s3_error!(InvalidRequest));
    }
    if lock.until.is_none() {
        let (m, days, years): (Option<String>, Option<i64>, Option<i32>) = db
            .query_row(
                "SELECT mode,days,years FROM versioning WHERE bucket=?",
                [b],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(internal)?;
        lock.mode = m;
        lock.until = match (days, years) {
            (Some(d), None) => Some(now() + d * 86_400_000 + 1),
            (None, Some(y)) => Some(years_later(OffsetDateTime::now_utc(), y)?),
            (None, None) => None,
            _ => return Err(s3_error!(InternalError)),
        };
    }
    let (row, size): (i64, u32) = db
        .query_row(
            "SELECT rowid,length(data) FROM objects WHERE bucket=? AND key=?",
            params![b, k],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(internal)?;
    let size = size as usize;
    let null = suspended(db, b)?;
    if null {
        replace_null(db, b, k)?;
    }
    let id = if size > download::CHUNK {
        store_large_version(db, b, k, row, size, Some(&lock), null)?
    } else {
        let sql = "INSERT INTO history(bucket,key,id,updated,etag,mime,metadata,data,crc32,sha256,hold,mode,until_ms)
      SELECT bucket,key,coalesce(?6,lower(hex(randomblob(20)))),updated,etag,mime,metadata,data,crc32,sha256,?1,?2,?3
      FROM objects LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=?4 AND key=?5 RETURNING id";
        let id: String = db
            .query_row(
                sql,
                params![
                    lock.hold,
                    lock.mode,
                    lock.until,
                    b,
                    k,
                    null.then_some("null")
                ],
                |r| r.get(0),
            )
            .map_err(write_error)?;
        id
    };
    db.execute(
        "INSERT INTO history_parts
        SELECT h.seq,p.number,p.start,p.size,p.crc32,p.sha256
        FROM object_parts p JOIN history h USING(bucket,key)
        WHERE p.bucket=? AND p.key=? AND h.id=?",
        params![b, k, id],
    )
    .map_err(write_error)?;
    Ok(Some(id))
}

pub struct Version {
    pub seq: i64,
    pub id: String,
    pub lock: Option<Lock>,
}
pub fn resolve(db: &Connection, b: &str, k: &str, id: Option<&str>) -> S3Result<Option<Version>> {
    if !enabled(db, b)? {
        if id.is_some_and(|s| s != "null") {
            return Err(s3_error!(NoSuchVersion));
        }
        return Ok(None);
    }
    let sql = "SELECT hold,h.mode,until_ms,seq,id,etag IS NULL,updated,locked
        FROM history h JOIN versioning USING(bucket)
        WHERE bucket=? AND key=? AND (?3 IS NULL OR id=?3) ORDER BY seq DESC LIMIT 1";
    let (v, marker, updated) = db
        .query_row(sql, params![b, k, id], |r| {
            let lock = if r.get(7)? {
                Some(Lock::load(r)?)
            } else {
                None
            };
            let v = Version {
                seq: r.get(3)?,
                id: r.get(4)?,
                lock,
            };
            Ok((v, r.get::<_, bool>(5)?, r.get::<_, i64>(6)?))
        })
        .optional()
        .map_err(internal)?
        .ok_or_else(|| {
            if id.is_some() {
                s3_error!(NoSuchVersion)
            } else {
                absent()
            }
        })?;
    if marker {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "x-amz-delete-marker",
            hyper::header::HeaderValue::from_static("true"),
        );
        headers.insert("x-amz-version-id", v.id.parse().map_err(internal)?);
        let mut date = Vec::new();
        time(updated)
            .format(TimestampFormat::HttpDate, &mut date)
            .map_err(internal)?;
        headers.insert(
            "last-modified",
            hyper::header::HeaderValue::from_bytes(&date).map_err(internal)?,
        );
        let mut err = if id.is_some() {
            s3_error!(MethodNotAllowed)
        } else {
            s3_error!(NoSuchKey)
        };
        err.set_headers(headers);
        return Err(err);
    }
    Ok(Some(v))
}

pub fn delete(
    db: &mut Connection,
    i: DeleteObjectInput,
    event_only: bool,
    replica: bool,
    retire: bool,
    receipt: Option<String>,
) -> S3Result<DeleteObjectOutput> {
    let tx = begin(db)?;
    if event_only {
        notifications::require_message(&tx, &i.bucket, &i.key)?;
    }
    bucket(&tx, &i.bucket)?;
    if replica {
        require_lock(&tx, &i.bucket)?;
        match &i.if_match {
            // A first or repeated marker may be appended only if there is no live body.
            None => check_write(&tx, &i.bucket, &i.key, None, Some(ETagCondition::Any))?,
            Some(ETagCondition::ETag(s3s::dto::ETag::Strong(_))) => (),
            _ => return Err(s3_error!(AccessDenied)),
        }
    }
    if retire {
        // A marker keeps an older version from becoming visible. Both
        // deletes roll back together on retention, policy or disk errors.
        let (b, k) = (&i.bucket, &i.key);
        if !enabled(&tx, b)? || suspended(&tx, b)? || replica || event_only {
            return Err(s3_error!(InvalidBucketState));
        }
        let v =
            resolve(&tx, b, k, i.version_id.as_deref())?.ok_or_else(|| s3_error!(NoSuchVersion))?;
        if !tags::load(&tx, b, k, Some(v.seq))?.is_empty() {
            return Err(s3_error!(InvalidObjectState));
        }
        let latest: bool = tx
            .query_row(
                "SELECT max(seq)=? FROM history WHERE bucket=? AND key=?",
                params![v.seq, b, k],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if !latest && receipt.is_some() {
            return Err(s3_error!(PreconditionFailed));
        }
        if latest {
            delete_one(
                &tx,
                DeleteObjectInput {
                    bucket: b.clone(),
                    key: k.clone(),
                    ..Default::default()
                },
            )?;
        }
        if let Some(digest) = receipt {
            external_tier::retired(&tx, b, k, &v.id, v.seq, &digest)?;
        }
    }
    let out = delete_one(&tx, i)?;
    tx.commit().map_err(write_error)?;
    Ok(out)
}

pub(super) fn delete_one(
    tx: &rusqlite::Transaction<'_>,
    mut i: DeleteObjectInput,
) -> S3Result<DeleteObjectOutput> {
    let (b, k) = (&i.bucket, &i.key);
    if i.version_id.is_some() {
        policy::check(tx, b, k, "s3:DeleteObjectVersion")?;
    } else {
        policy::delete_object(tx, b, k, i.if_match.as_ref())?;
    }
    if i.bypass_governance_retention == Some(true) {
        policy::check(tx, b, k, "s3:BypassGovernanceRetention")?;
    }
    if minio_compat()
        && (i.if_match.is_some()
            || i.if_match_size.is_some()
            || i.if_match_last_modified_time.is_some())
    {
        let id = i.version_id.as_deref();
        if matches!(i.if_match, Some(ETagCondition::ETag(_)))
            || i.if_match_size.is_some()
            || i.if_match_last_modified_time.is_some()
        {
            policy::read(tx, b, k, id)?;
        }
        let sql = if enabled(tx, b)? {
            "SELECT etag,updated,coalesce(length(data),0) FROM history WHERE bucket=? AND key=? AND (?3 IS NULL OR id=?3) ORDER BY seq DESC LIMIT 1"
        } else {
            "SELECT etag,updated,length(data) FROM objects WHERE bucket=? AND key=? AND (?3 IS NULL OR ?3='null')"
        };
        let row = tx
            .query_row(sql, params![b, k, id], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .optional()
            .map_err(internal)?;
        let Some((etag, updated, size)) = row else {
            return Ok(DeleteObjectOutput::default());
        };
        if i.if_match_size.is_some_and(|v| v != size)
            || i.if_match_last_modified_time
                .as_ref()
                .is_some_and(|t| time::OffsetDateTime::from(t.clone()).unix_timestamp() != updated)
            || matches!(&i.if_match,Some(ETagCondition::ETag(expected)) if !etag.is_some_and(|v|ETag::Strong(v).strong_cmp(expected)))
        {
            return Err(s3_error!(PreconditionFailed));
        }
        return remove(tx, i);
    }
    // A specific ETag condition needs read access as well as delete access.
    // Check policy before comparing, including for each batch entry.
    if matches!(i.if_match, Some(ETagCondition::ETag(_))) {
        policy::read(tx, b, k, None)?;
    }
    // A missing current object (including a delete marker) fails a delete
    // precondition without creating another marker.
    check_write(tx, b, k, i.if_match.take(), None).map_err(|err| {
        if err.code().as_str() == "NoSuchKey" {
            s3_error!(PreconditionFailed)
        } else {
            err
        }
    })?;
    remove(tx, i)
}

// Delete after the caller authorized the request. Object Lock still applies.
pub(super) fn remove(
    tx: &rusqlite::Transaction<'_>,
    i: DeleteObjectInput,
) -> S3Result<DeleteObjectOutput> {
    let (b, k) = (&i.bucket, &i.key);
    let mut out = DeleteObjectOutput::default();
    let mut removed = false;
    if !enabled(tx, b)? {
        if i.version_id.as_deref().is_some_and(|v| v != "null") {
            return Err(s3_error!(NoSuchVersion));
        }
        removed = tx
            .execute(
                "DELETE FROM objects WHERE bucket=? AND key=?",
                params![b, k],
            )
            .map_err(write_error)?
            > 0;
        out.version_id = i.version_id;
    } else if let Some(id) = i.version_id {
        let sql = "SELECT hold,mode,until_ms,etag IS NULL,
            seq=(SELECT max(seq) FROM history WHERE bucket=?1 AND key=?2)
            FROM history WHERE bucket=?1 AND key=?2 AND id=?3";
        let found = tx
            .query_row(sql, params![b, k, id], |r| {
                Ok((Lock::load(r)?, r.get::<_, bool>(3)?, r.get::<_, bool>(4)?))
            })
            .optional()
            .map_err(internal)?;
        out.version_id = Some(id.clone());
        if let Some((lock, marker, latest)) = found {
            removed = true;
            if lock.hold
                || (lock.until.is_some_and(|t| t > now())
                    && !(lock.mode.as_deref() == Some("GOVERNANCE")
                        && i.bypass_governance_retention == Some(true)))
            {
                return Err(s3_error!(AccessDenied));
            }
            out.delete_marker = marker.then_some(true);
            tx.execute(
                "DELETE FROM history WHERE bucket=? AND key=? AND id=?",
                params![b, k, id],
            )
            .map_err(write_error)?;
            if latest {
                tx.execute(
                    "DELETE FROM objects WHERE bucket=? AND key=?",
                    params![b, k],
                )
                .map_err(write_error)?;
                reveal(tx, b, k)?;
                tx.execute(
                    "INSERT INTO object_parts
                    SELECT h.bucket,h.key,p.number,p.start,p.size,p.crc32,p.sha256
                    FROM history h JOIN history_parts p USING(seq)
                    WHERE h.seq=(SELECT max(seq) FROM history WHERE bucket=? AND key=?)",
                    params![b, k],
                )
                .map_err(write_error)?;
                tx.execute("INSERT INTO object_checksums SELECT bucket,key,crc32,sha256 FROM history
                    WHERE seq=(SELECT max(seq) FROM history WHERE bucket=? AND key=?) AND (crc32 IS NOT NULL OR sha256 IS NOT NULL)",params![b,k]).map_err(write_error)?;
            }
        }
    } else {
        let null = suspended(tx, b)?;
        if null {
            replace_null(tx, b, k)?;
        }
        let sql = "INSERT INTO history(bucket,key,id,updated)
            VALUES(?,?,coalesce(?,lower(hex(randomblob(20)))),unixepoch()) RETURNING id";
        out.version_id = Some(
            tx.query_row(sql, params![b, k, null.then_some("null")], |r| r.get(0))
                .map_err(write_error)?,
        );
        out.delete_marker = Some(true);
        tx.execute(
            "DELETE FROM objects WHERE bucket=? AND key=?",
            params![b, k],
        )
        .map_err(write_error)?;
        metadata::record(tx, b, k, out.version_id.as_deref(), "DELETE_MARKER")?;
        notifications::emit(
            tx,
            b,
            k,
            out.version_id.as_deref(),
            "ObjectRemoved:DeleteMarkerCreated",
        )?;
    }
    if removed {
        metadata::record(tx, b, k, out.version_id.as_deref(), "DELETE")?;
        notifications::emit(tx, b, k, out.version_id.as_deref(), "ObjectRemoved:Delete")?;
    }
    Ok(out)
}

// Called inside the immediate write transaction. A delete marker must not
// turn an already archived digest into an available destination.
pub(super) fn require_new_evidence(db: &Connection, b: &str, key: &str) -> S3Result<()> {
    require_lock(db, b)?;
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM history WHERE bucket=? AND key=?)",
            params![b, key],
            |r| r.get::<_, bool>(0),
        )
        .map_err(internal)?
    {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(())
}

// Server-issued IDs are 40 lowercase hex digits. "null" predates versioning.
fn stored_id(id: &str) -> bool {
    id == "null" || (id.len() == 40 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

pub fn list(
    db: &Connection,
    i: ListObjectVersionsInput,
    exact: bool,
) -> S3Result<ListObjectVersionsOutput> {
    bucket(db, &i.bucket)?;
    let b = &i.bucket;
    let encode = list_encoder(i.encoding_type.as_ref())?;
    let owner = private_acl::read(db, b)?.0;
    let max = i.max_keys.unwrap_or(1000).min(1000);
    if max < 0 || (i.key_marker.is_none() && i.version_id_marker.is_some()) {
        return Err(s3_error!(InvalidArgument));
    }
    list_attributes(i.optional_object_attributes.as_ref())?;
    let prefix = i.prefix.as_deref().unwrap_or("");
    let marker = i.key_marker.as_deref().unwrap_or("");
    let versioned = enabled(db, b)?;
    let boundary = match i.version_id_marker.as_deref() {
        None => 0,
        Some("null") if !versioned => 0,
        Some(id) => match db
            .query_row(
                "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
                params![b, marker, id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(internal)?
        {
            Some(seq) => seq,
            // A client that deletes each page before requesting the next one sends a
            // marker that no longer exists. Version IDs are random, so its position is
            // gone. Resume from the newest remaining version of that key. Never skip.
            None if versioned && stored_id(id) => i64::MAX,
            None => return Err(s3_error!(InvalidArgument)),
        },
    };
    let sql = if versioned {
        "SELECT key,id,updated,etag,length(data),seq=(SELECT max(seq) FROM history x WHERE x.bucket=h.bucket AND x.key=h.key),crc32,sha256
         FROM history h WHERE bucket=?1 AND key>=?2 AND (key>?3 OR (key=?3 AND seq<?4)) ORDER BY key,seq DESC"
    } else {
        "SELECT key,'null',updated,etag,length(data),1,crc32,sha256 FROM objects LEFT JOIN object_checksums USING(bucket,key) WHERE bucket=?1 AND key>=?2 AND key>?3 AND ?4=0 ORDER BY key"
    };
    let mut stmt = db.prepare(sql).map_err(internal)?;
    let mut rows = stmt
        .query(params![b, prefix, marker, boundary])
        .map_err(internal)?;
    let (mut versions, mut markers, mut groups) = (vec![], vec![], vec![]);
    let mut last = String::new();
    let mut last_id = None;
    let mut more = false;
    while max > 0
        && let Some(row) = rows.next().map_err(internal)?
    {
        let key: String = row.get(0).map_err(internal)?;
        if exact && key != prefix {
            break;
        }
        let Some(tail) = key.strip_prefix(prefix) else {
            break;
        };
        let group = i
            .delimiter
            .as_deref()
            .filter(|d| !d.is_empty())
            .and_then(|d| tail.find(d).map(|pos| &key[..prefix.len() + pos + d.len()]));
        if group.is_some_and(|g| g <= marker || g == last) {
            continue;
        }
        if versions.len() + markers.len() + groups.len() == max as usize {
            more = true;
            break;
        }
        if let Some(g) = group {
            last = g.to_owned();
            last_id = None;
            groups.push(CommonPrefix {
                prefix: Some(encode(g)),
            });
            continue;
        }
        last = key;
        last_id = Some(row.get::<_, String>(1).map_err(internal)?);
        let last_modified = Some(time(row.get(2).map_err(internal)?));
        let is_latest = Some(row.get(5).map_err(internal)?);
        let key = Some(encode(&last));
        if let Some(tag) = row.get::<_, Option<String>>(3).map_err(internal)? {
            let (checksum_algorithm, checksum_type) = listed_checksums(row, 6)?;
            versions.push(ObjectVersion {
                checksum_algorithm,
                checksum_type,
                key,
                version_id: last_id.clone(),
                last_modified,
                owner: Some(owner.clone()),
                is_latest,
                e_tag: Some(ETag::Strong(tag)),
                size: row.get(4).map_err(internal)?,
                storage_class: Some(ObjectVersionStorageClass::from_static(if versioned {
                    let seq = db
                        .query_row(
                            "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
                            params![b, last, last_id],
                            |r| r.get(0),
                        )
                        .map_err(internal)?;
                    tiering::historical(db, seq)?
                        .map(|v| v.0)
                        .unwrap_or("STANDARD")
                } else {
                    tiering::class(db, b, &last)?
                })),
                ..Default::default()
            });
        } else {
            markers.push(DeleteMarkerEntry {
                key,
                version_id: last_id.clone(),
                last_modified,
                owner: Some(owner.clone()),
                is_latest,
            });
        }
    }
    Ok(ListObjectVersionsOutput {
        name: Some(i.bucket),
        prefix: Some(encode(prefix)),
        encoding_type: i.encoding_type,
        delimiter: i.delimiter.as_deref().map(encode),
        max_keys: Some(max),
        key_marker: i.key_marker.as_deref().map(encode),
        version_id_marker: i.version_id_marker,
        is_truncated: Some(more),
        next_key_marker: more.then(|| encode(&last)),
        next_version_id_marker: if more { last_id } else { None },
        versions: Some(versions),
        delete_markers: Some(markers),
        common_prefixes: Some(groups),
        ..Default::default()
    })
}

pub fn get_versioning(db: &Connection, b: &str) -> S3Result<GetBucketVersioningOutput> {
    bucket(db, b)?;
    Ok(GetBucketVersioningOutput {
        status: if !enabled(db, b)? {
            None
        } else if suspended(db, b)? {
            Some(BucketVersioningStatus::from_static("Suspended"))
        } else {
            Some(BucketVersioningStatus::from_static("Enabled"))
        },
        ..Default::default()
    })
}
pub fn put_versioning(
    db: &mut Connection,
    i: PutBucketVersioningInput,
    reserve: &capacity::Reserve,
) -> S3Result<PutBucketVersioningOutput> {
    let v = i.versioning_configuration;
    if i.mfa.is_some()
        || v.mfa_delete
            .as_ref()
            .is_some_and(|m| !minio_compat() || m.as_str() != "Disabled")
    {
        return Err(s3_error!(NotImplemented));
    }
    let suspend = match v.status.as_ref().map(|s| s.as_str()) {
        Some("Enabled") => false,
        Some("Suspended") => true,
        _ => return Err(s3_error!(MalformedXML)),
    };
    let tx = begin(db)?;
    if suspend
        && tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM versioning WHERE bucket=? AND locked=1)",
                [&i.bucket],
                |r| r.get::<_, bool>(0),
            )
            .map_err(internal)?
    {
        return Err(s3_error!(InvalidBucketState));
    }
    // Suspending a bucket that never had versioning keeps its objects as null
    // versions, so it is enabled first.
    enable(&tx, &i.bucket, false, reserve)?;
    tx.execute(
        "UPDATE versioning SET suspended=? WHERE bucket=?",
        params![suspend, i.bucket],
    )
    .map_err(write_error)?;
    #[cfg(test)]
    crate::recovery::interrupt("version-before-commit");
    tx.commit().map_err(write_error)?;
    Ok(Default::default())
}
pub fn configure(
    db: &mut Connection,
    i: PutObjectLockConfigurationInput,
    reserve: &capacity::Reserve,
) -> S3Result<PutObjectLockConfigurationOutput> {
    let c = i
        .object_lock_configuration
        .ok_or_else(|| s3_error!(InvalidRequest))?;
    if minio_compat()
        && c.object_lock_enabled
            .as_ref()
            .is_some_and(|v| v.as_str() != "Enabled")
    {
        return Err(s3_error!(MalformedXML));
    }
    if i.token.is_some() || c.object_lock_enabled.as_ref().map(|v| v.as_str()) != Some("Enabled") {
        return Err(s3_error!(InvalidRequest));
    }
    let (m, d, y) = if let Some(rule) = c.rule {
        let r = rule
            .default_retention
            .ok_or_else(|| s3_error!(InvalidRequest))?;
        if minio_compat() {
            if r.days.is_some() == r.years.is_some()
                || !matches!(
                    r.mode.as_ref().map(|v| v.as_str()),
                    Some("GOVERNANCE" | "COMPLIANCE")
                )
            {
                return Err(s3_error!(MalformedXML));
            }
            if r.days.or(r.years).is_some_and(|v| v <= 0) {
                return Err(controls::config_error(
                    "InvalidRetentionPeriod",
                    hyper::StatusCode::BAD_REQUEST,
                ));
            }
        }
        match (r.days, r.years) {
            (Some(1..=36500), None) | (None, Some(1..=100)) => {}
            _ => return Err(s3_error!(InvalidArgument)),
        }
        (
            Some(mode(
                r.mode.ok_or_else(|| s3_error!(InvalidArgument))?.as_str(),
            )?),
            r.days,
            r.years,
        )
    } else {
        (None, None, None)
    };
    let tx = begin(db)?;
    bucket(&tx, &i.bucket)?;
    if !enabled(&tx, &i.bucket)? {
        return Err(s3_error!(InvalidBucketState));
    }
    // Delivery buckets must remain writable without default retention.
    let destination: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM notification_routes WHERE target=?1)
         OR EXISTS(SELECT 1 FROM bucket_logs WHERE target=?1)",
            [&i.bucket],
            |row| row.get(0),
        )
        .map_err(internal)?;
    if destination {
        return Err(s3_error!(InvalidBucketState));
    }
    enable(&tx, &i.bucket, true, reserve)?;
    tx.execute(
        "UPDATE versioning SET mode=?,days=?,years=? WHERE bucket=?",
        params![m, d, y, i.bucket],
    )
    .map_err(write_error)?;
    tx.commit().map_err(write_error)?;
    Ok(Default::default())
}
pub fn config(db: &Connection, b: &str) -> S3Result<GetObjectLockConfigurationOutput> {
    require_lock(db, b)?;
    let (m, days, years): (Option<String>, Option<i32>, Option<i32>) = db
        .query_row(
            "SELECT mode,days,years FROM versioning WHERE bucket=?",
            [b],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(internal)?;
    Ok(GetObjectLockConfigurationOutput {
        object_lock_configuration: Some(ObjectLockConfiguration {
            object_lock_enabled: Some(ObjectLockEnabled::from_static("Enabled")),
            rule: m.map(|v| ObjectLockRule {
                default_retention: Some(DefaultRetention {
                    mode: Some(v.into()),
                    days,
                    years,
                }),
            }),
        }),
    })
}
pub fn locked(db: &Connection, b: &str, k: &str, id: Option<&str>) -> S3Result<(i64, Lock)> {
    require_lock(db, b).map_err(|error| {
        if minio_compat() && error.code().as_str() == "ObjectLockConfigurationNotFoundError" {
            s3_error!(InvalidRequest)
        } else {
            error
        }
    })?;
    let v = resolve(db, b, k, id)?.ok_or_else(|| s3_error!(InvalidRequest))?;
    Ok((v.seq, v.lock.ok_or_else(|| s3_error!(InvalidRequest))?))
}
pub fn retain(
    db: &mut Connection,
    i: PutObjectRetentionInput,
    store: &Store,
) -> S3Result<PutObjectRetentionOutput> {
    let tx = begin(db)?;
    policy::check(&tx, &i.bucket, &i.key, "s3:PutObjectRetention")?;
    if i.bypass_governance_retention == Some(true) {
        policy::check(&tx, &i.bucket, &i.key, "s3:BypassGovernanceRetention")?;
    }
    let (seq, old) = locked(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    let r = i.retention.ok_or_else(|| s3_error!(InvalidRequest))?;
    let m = r.mode.map(|v| mode(v.as_str())).transpose().map_err(|e| {
        if minio_compat() {
            s3_error!(MalformedXML)
        } else {
            e
        }
    })?;
    let t = r.retain_until_date.map(deadline).transpose()?;
    if m.is_some() != t.is_some() {
        return Err(s3_error!(InvalidRequest));
    }
    if old.until.is_some_and(|v| v > now())
        && (t < old.until || m != old.mode)
        && !(old.mode.as_deref() == Some("GOVERNANCE")
            && i.bypass_governance_retention == Some(true))
    {
        return Err(s3_error!(AccessDenied));
    }
    if m != old.mode || t != old.until {
        write_lock(
            &tx,
            store,
            seq,
            Lock {
                hold: old.hold,
                mode: m,
                until: t,
            },
        )?;
    }
    tx.commit().map_err(write_error)?;
    Ok(Default::default())
}
pub fn hold(
    db: &mut Connection,
    i: PutObjectLegalHoldInput,
    store: &Store,
) -> S3Result<PutObjectLegalHoldOutput> {
    let tx = begin(db)?;
    policy::check(&tx, &i.bucket, &i.key, "s3:PutObjectLegalHold")?;
    let (seq, old) = locked(&tx, &i.bucket, &i.key, i.version_id.as_deref())?;
    let hold = status(
        i.legal_hold
            .and_then(|l| l.status)
            .ok_or_else(|| s3_error!(InvalidRequest))?
            .as_str(),
    )
    .map_err(|e| {
        if minio_compat() {
            s3_error!(MalformedXML)
        } else {
            e
        }
    })?;
    if hold != old.hold {
        write_lock(&tx, store, seq, Lock { hold, ..old })?;
    }
    tx.commit().map_err(write_error)?;
    Ok(Default::default())
}

// A regular UPDATE materializes the old and new records, including the BLOB.
// Pin the old version under BEGIN IMMEDIATE and verify every byte against the
// writer before replacing the record. A failed copy rolls back the lock too.
fn write_lock(tx: &rusqlite::Transaction<'_>, store: &Store, seq: i64, lock: Lock) -> S3Result<()> {
    sealed_parts::bodies::update_lock(tx, seq, || replace_lock(tx, store, seq, lock))
}

fn replace_lock(
    tx: &rusqlite::Transaction<'_>,
    store: &Store,
    seq: i64,
    lock: Lock,
) -> S3Result<()> {
    let size: u32 = tx
        .query_row("SELECT length(data) FROM history WHERE seq=?", [seq], |r| {
            r.get(0)
        })
        .map_err(internal)?;
    let size = size as usize;
    if size <= download::CHUNK {
        tx.execute(
            "UPDATE history SET hold=?,mode=?,until_ms=? WHERE seq=?",
            params![lock.hold, lock.mode, lock.until, seq],
        )
        .map_err(write_error)?;
        return Ok(());
    }
    let reader = copy::pinned_reader(store, tx)?;
    {
        let original = tx
            .blob_open("main", "history", "data", seq, true)
            .map_err(internal)?;
        let pinned = reader
            .blob_open("main", "history", "data", seq, true)
            .map_err(internal)?;
        if original.len() != size || pinned.len() != size {
            return Err(s3_error!(InternalError));
        }
        let mut left = vec![0; download::CHUNK];
        let mut right = vec![0; download::CHUNK];
        for offset in (0..size).step_by(download::CHUNK) {
            let n = download::CHUNK.min(size - offset);
            original
                .read_at_exact(&mut left[..n], offset)
                .map_err(internal)?;
            pinned
                .read_at_exact(&mut right[..n], offset)
                .map_err(internal)?;
            if left[..n] != right[..n] {
                return Err(s3_error!(InternalError));
            }
        }
    }
    if tx
        .execute(
            "UPDATE history SET hold=?,mode=?,until_ms=?,data=zeroblob(?) WHERE seq=?",
            params![lock.hold, lock.mode, lock.until, size as i64, seq],
        )
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(InternalError));
    }
    copy_body(tx, (&reader, "history", seq), ("history", seq), size, false)
}

pub(super) fn absent() -> S3Error {
    let mut err = s3_error!(NoSuchKey);
    if minio_compat() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "x-amz-delete-marker",
            hyper::header::HeaderValue::from_static("false"),
        );
        err.set_headers(headers);
    }
    err
}
