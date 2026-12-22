//! Opt-in shared STS records use the same authenticated, fenced writes as bucket catalogs.
use super::*;
use crate::security::sts::{PER_KEY, Saved, TOTAL};

pub(super) const NAME: &str = "sts-sessions-v1";

impl Layout {
    fn sessions(&self) -> io::Result<(i64, Vec<Saved>)> {
        match self.revision(NAME) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((0, Vec::new())),
            result => result,
        }
    }
}

impl Engine {
    pub(crate) fn shared_sessions(&self) -> bool {
        self.layout.raft.is_some()
    }

    pub(crate) async fn sts_sessions(&self) -> S3Result<Vec<Saved>> {
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || l.sessions().map(|(_, rows)| rows).map_err(internal))
            .await
            .map_err(internal)?
    }

    pub(crate) async fn save_session(&self, s: Saved) -> S3Result<()> {
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            let _pin = l.pin_gc().map_err(|_| s3_error!(ServiceUnavailable))?;
            let _lock = l.gate.lock().map_err(internal)?;
            let (revision, mut rows) = l.sessions().map_err(internal)?;
            let now = ::time::OffsetDateTime::now_utc().unix_timestamp();
            rows.retain(|r| r.expires > now);
            if rows.len() >= TOTAL
                || rows.iter().filter(|r| r.parent == s.parent).count() >= PER_KEY
            {
                return Err(s3_error!(SlowDown));
            }
            if s.expires <= now || rows.iter().any(|r| r.access_key == s.access_key) {
                return Err(s3_error!(ServiceUnavailable));
            }
            rows.push(s);
            if let Some(raft) = &l.raft {
                let bytes = l.encode(NAME, &rows).map_err(internal)?;
                // Keep this high-churn record within one etcd value.
                if bytes.len() > 384 * 1024 {
                    return Err(s3_error!(SlowDown));
                }
                raft.commit(&[(NAME, revision)], &[(NAME, Some(&bytes))])
                    .map_err(consensus::conflict)
            } else {
                l.record(NAME, &rows).map_err(internal)
            }
        })
        .await
        .map_err(internal)?
    }
}
