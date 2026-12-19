//! STS sessions in the encrypted database, so temporary keys survive a restart.
//! Only the SHA-256 of each session token is kept, as hex text: copy checks
//! accept no binary column but object bodies. See `security::sts`.
use super::*;
use crate::security::sts::Saved;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sts_sessions(access_key TEXT PRIMARY KEY, parent TEXT NOT NULL,
  role TEXT, arn TEXT, user_id TEXT, secret TEXT NOT NULL, token TEXT NOT NULL,
  expires INTEGER NOT NULL);
";

fn now() -> i64 {
    ::time::OffsetDateTime::now_utc().unix_timestamp()
}

impl Store {
    /// Sessions that have not expired.
    pub(crate) async fn sts_sessions(&self) -> S3Result<Vec<Saved>> {
        self.snapshot(|db| {
            let mut stmt = db
                .prepare("SELECT access_key,parent,role,arn,user_id,secret,token,expires FROM sts_sessions WHERE expires>? ORDER BY expires")
                .map_err(internal)?;
            stmt.query_map([now()], |r| {
                Ok(Saved {
                    access_key: r.get(0)?,
                    parent: r.get(1)?,
                    role: r.get(2)?,
                    arn: r.get(3)?,
                    user_id: r.get(4)?,
                    secret: r.get(5)?,
                    token: r.get(6)?,
                    expires: r.get(7)?,
                })
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<_>>()
            .map_err(internal)
        })
        .await
    }

    /// Stores one session and drops expired ones.
    pub(crate) async fn save_session(&self, s: Saved) -> S3Result<()> {
        self.run(move |db| {
            db.execute("DELETE FROM sts_sessions WHERE expires<=?", [now()])
                .map_err(write_error)?;
            db.execute(
                "INSERT INTO sts_sessions VALUES(?,?,?,?,?,?,?,?)",
                params![
                    s.access_key,
                    s.parent,
                    s.role,
                    s.arn,
                    s.user_id,
                    s.secret,
                    s.token,
                    s.expires
                ],
            )
            .map_err(write_error)?;
            Ok(())
        })
        .await
    }
}
