//! Hard bucket quotas on stored bytes.
//!
//! Triggers keep `bucket_usage` equal to the bytes of every live object and
//! stored version, so every write path, internal ones included, is counted
//! without a scan. A write that would raise a bucket above its quota aborts in
//! its own transaction; deletes always pass. A versioned bucket keeps the
//! current version in both tables, so it counts twice, as it does on disk.
use super::*;

const MARKER: &str = "cutie: bucket quota exceeded";

const SCHEMA: &str = "
CREATE TABLE bucket_quotas(bucket TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
  bytes INTEGER NOT NULL CHECK(bytes>0));
CREATE TABLE bucket_usage(bucket TEXT PRIMARY KEY, bytes INTEGER NOT NULL);
INSERT INTO bucket_usage SELECT bucket, sum(n) FROM (
  SELECT bucket, length(data) AS n FROM objects
  UNION ALL SELECT bucket, coalesce(length(data),0) FROM history) GROUP BY bucket;
-- REPLACE removes the old row without delete triggers: subtract it first.
-- If the insert then fails, the statement and this update roll back together.
CREATE TRIGGER usage_object_replace BEFORE INSERT ON objects BEGIN
  INSERT INTO bucket_usage VALUES(NEW.bucket,0) ON CONFLICT DO NOTHING;
  UPDATE bucket_usage SET bytes=bytes-coalesce((SELECT length(data) FROM objects
    WHERE bucket=NEW.bucket AND key=NEW.key),0) WHERE bucket=NEW.bucket;
END;
CREATE TRIGGER usage_object_insert AFTER INSERT ON objects BEGIN
  UPDATE bucket_usage SET bytes=bytes+length(NEW.data) WHERE bucket=NEW.bucket;
END;
CREATE TRIGGER usage_object_update AFTER UPDATE OF bucket,data ON objects BEGIN
  UPDATE bucket_usage SET bytes=bytes-length(OLD.data) WHERE bucket=OLD.bucket;
  INSERT INTO bucket_usage VALUES(NEW.bucket,0) ON CONFLICT DO NOTHING;
  UPDATE bucket_usage SET bytes=bytes+length(NEW.data) WHERE bucket=NEW.bucket;
END;
CREATE TRIGGER usage_object_delete AFTER DELETE ON objects BEGIN
  UPDATE bucket_usage SET bytes=bytes-length(OLD.data) WHERE bucket=OLD.bucket;
END;
CREATE TRIGGER usage_history_insert AFTER INSERT ON history BEGIN
  INSERT INTO bucket_usage VALUES(NEW.bucket,0) ON CONFLICT DO NOTHING;
  UPDATE bucket_usage SET bytes=bytes+coalesce(length(NEW.data),0) WHERE bucket=NEW.bucket;
END;
CREATE TRIGGER usage_history_update AFTER UPDATE OF bucket,data ON history BEGIN
  UPDATE bucket_usage SET bytes=bytes-coalesce(length(OLD.data),0) WHERE bucket=OLD.bucket;
  INSERT INTO bucket_usage VALUES(NEW.bucket,0) ON CONFLICT DO NOTHING;
  UPDATE bucket_usage SET bytes=bytes+coalesce(length(NEW.data),0) WHERE bucket=NEW.bucket;
END;
CREATE TRIGGER usage_history_delete AFTER DELETE ON history BEGIN
  UPDATE bucket_usage SET bytes=bytes-coalesce(length(OLD.data),0) WHERE bucket=OLD.bucket;
END;
CREATE TRIGGER usage_bucket_delete AFTER DELETE ON buckets BEGIN
  DELETE FROM bucket_usage WHERE bucket=OLD.name;
END;
CREATE TRIGGER usage_quota AFTER UPDATE OF bytes ON bucket_usage
  WHEN NEW.bytes>OLD.bytes AND NEW.bytes>(SELECT bytes FROM bucket_quotas WHERE bucket=NEW.bucket)
BEGIN SELECT RAISE(ABORT,'cutie: bucket quota exceeded'); END;
";

/// Installs the tables and triggers once, counting existing data in the same transaction.
pub(super) fn install(db: &Connection) -> rusqlite::Result<()> {
    if db.table_exists(None, "bucket_usage")? {
        return Ok(());
    }
    db.execute_batch(&format!("BEGIN IMMEDIATE;{SCHEMA}COMMIT;"))
        .inspect_err(|_| {
            let _ = db.execute_batch("ROLLBACK");
        })
}

/// The S3 error for a write the quota refused, if this is one.
pub(super) fn refused(e: &dyn std::fmt::Display) -> Option<S3Error> {
    e.to_string().contains(MARKER).then(|| {
        let mut error = S3Error::with_message(
            s3s::S3ErrorCode::Custom("QuotaExceeded".into()),
            "The bucket quota does not allow this write.",
        );
        error.set_status_code(hyper::StatusCode::BAD_REQUEST);
        error
    })
}

#[derive(serde::Serialize)]
pub(crate) struct Usage {
    bucket: String,
    used_bytes: i64,
    quota_bytes: Option<i64>,
}

impl Store {
    pub(crate) async fn quotas(&self) -> S3Result<Vec<Usage>> {
        self.snapshot(|db| {
            let mut stmt = db
                .prepare(
                    "SELECT name, coalesce(u.bytes,0), q.bytes FROM buckets
                     LEFT JOIN bucket_usage u ON u.bucket=name
                     LEFT JOIN bucket_quotas q ON q.bucket=name ORDER BY name",
                )
                .map_err(internal)?;
            stmt.query_map([], |r| {
                Ok(Usage {
                    bucket: r.get(0)?,
                    used_bytes: r.get(1)?,
                    quota_bytes: r.get(2)?,
                })
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<_>>()
            .map_err(internal)
        })
        .await
    }

    /// Sets or clears a quota. A quota below current usage is accepted: it blocks
    /// further growth, as in MinIO, and deletes bring the bucket back under it.
    pub(crate) async fn set_quota(&self, bucket: String, bytes: Option<i64>) -> S3Result<()> {
        self.run(move |db| {
            let tx = db.transaction().map_err(write_error)?;
            super::bucket(&tx, &bucket)?;
            match bytes {
                Some(n) => tx.execute(
                    "INSERT INTO bucket_quotas VALUES(?,?) ON CONFLICT(bucket) DO UPDATE SET bytes=excluded.bytes",
                    params![bucket, n],
                ),
                None => tx.execute("DELETE FROM bucket_quotas WHERE bucket=?", [&bucket]),
            }
            .map_err(write_error)?;
            tx.commit().map_err(write_error)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
            CREATE TABLE buckets(name TEXT PRIMARY KEY, created INTEGER NOT NULL);
            CREATE TABLE objects(bucket TEXT REFERENCES buckets(name), key TEXT NOT NULL,
              updated INTEGER NOT NULL, etag TEXT NOT NULL, mime TEXT, metadata TEXT NOT NULL,
              data BLOB NOT NULL, PRIMARY KEY(bucket,key));
            CREATE TABLE history(seq INTEGER PRIMARY KEY, bucket TEXT NOT NULL, key TEXT NOT NULL, data BLOB);
            INSERT INTO buckets VALUES('b',0),('c',0);
            INSERT INTO objects VALUES('b','old',0,'e',NULL,'{}',zeroblob(30));
            INSERT INTO history(bucket,key,data) VALUES('b','old',zeroblob(30)),('b','marker',NULL);",
        )
        .unwrap();
        install(&db).unwrap();
        db
    }

    fn used(db: &Connection, b: &str) -> i64 {
        db.query_row("SELECT bytes FROM bucket_usage WHERE bucket=?", [b], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn put(db: &Connection, key: &str, n: i64) -> rusqlite::Result<usize> {
        db.execute(
            "INSERT OR REPLACE INTO objects VALUES('b',?,0,'e',NULL,'{}',zeroblob(?))",
            params![key, n],
        )
    }

    #[test]
    fn usage_follows_every_write_and_the_quota_blocks_only_growth() {
        let db = db();
        assert_eq!(used(&db, "b"), 60);
        put(&db, "a", 10).unwrap();
        put(&db, "a", 4).unwrap();
        assert_eq!(used(&db, "b"), 64);
        db.execute("UPDATE objects SET data=zeroblob(8) WHERE key='a'", [])
            .unwrap();
        assert_eq!(used(&db, "b"), 68);
        db.execute("INSERT INTO bucket_quotas VALUES('b',70)", [])
            .unwrap();
        put(&db, "a", 10).unwrap();
        let e = put(&db, "x", 1).unwrap_err();
        assert!(refused(&e).is_some(), "{e}");
        assert_eq!(used(&db, "b"), 70);
        // An overwrite of the same size and any delete still pass.
        put(&db, "a", 10).unwrap();
        db.execute("DELETE FROM history WHERE key='old'", [])
            .unwrap();
        assert_eq!(used(&db, "b"), 40);
        // Another bucket is not limited.
        db.execute(
            "INSERT INTO objects VALUES('c','k',0,'e',NULL,'{}',zeroblob(500))",
            [],
        )
        .unwrap();
        assert_eq!(used(&db, "c"), 500);
        db.execute("DELETE FROM objects WHERE bucket='c'", [])
            .unwrap();
        db.execute("DELETE FROM buckets WHERE name='c'", [])
            .unwrap();
        assert!(
            db.query_row(
                "SELECT count(*) FROM bucket_usage WHERE bucket='c'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap()
                == 0
        );
        // A second install is a no-op and keeps the counts.
        install(&db).unwrap();
        assert_eq!(used(&db, "b"), 40);
    }
}
