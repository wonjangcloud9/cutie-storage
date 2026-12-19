//! Runtime users in the encrypted database. See `security::accounts`.
use super::*;
use crate::security::accounts::Record;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runtime_users(access_key TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  secret TEXT NOT NULL, role TEXT NOT NULL, buckets TEXT NOT NULL, created INTEGER NOT NULL);
";

impl Store {
    pub(crate) async fn runtime_users(&self) -> S3Result<Vec<Record>> {
        self.snapshot(|db| {
            let mut stmt = db
                .prepare("SELECT name,access_key,secret,role,buckets,created FROM runtime_users ORDER BY name")
                .map_err(internal)?;
            stmt.query_map([], |r| {
                Ok(Record {
                    name: r.get(0)?,
                    access_key: r.get(1)?,
                    secret: r.get(2)?,
                    role: r.get(3)?,
                    buckets: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                    created_unix: r.get(5)?,
                })
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<_>>()
            .map_err(internal)
        })
        .await
    }

    /// Returns false when the name or key is already taken.
    pub(crate) async fn create_user(&self, r: Record) -> S3Result<bool> {
        self.run(move |db| {
            let buckets = serde_json::to_string(&r.buckets).map_err(internal)?;
            match db.execute(
                "INSERT INTO runtime_users VALUES(?,?,?,?,?,?)",
                params![
                    r.access_key,
                    r.name,
                    r.secret,
                    r.role,
                    buckets,
                    r.created_unix
                ],
            ) {
                Ok(_) => Ok(true),
                Err(e)
                    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) =>
                {
                    Ok(false)
                }
                Err(e) => Err(write_error(e)),
            }
        })
        .await
    }

    /// Returns the deleted user's access key.
    pub(crate) async fn delete_user(&self, name: String) -> S3Result<Option<String>> {
        self.run(move |db| {
            db.query_row(
                "DELETE FROM runtime_users WHERE name=? RETURNING access_key",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(write_error)
        })
        .await
    }
}
