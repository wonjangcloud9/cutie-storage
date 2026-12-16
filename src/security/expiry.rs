//! Credential deadlines apply at admission, including on reused TLS connections.
use super::*;
use serde::Deserializer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

// Reject explicit null. An omitted deadline alone means no configured expiry.
pub(super) fn configured<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Clone)]
pub(super) struct Deadline {
    pub(super) unix: u64,
    latest: Instant,
    expired: Arc<AtomicBool>,
}

impl<'de> Deserialize<'de> for Deadline {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let unix = u64::deserialize(d)?;
        Self::at(unix).map_err(D::Error::custom)
    }
}

impl Deadline {
    pub(super) fn at(unix: u64) -> Result<Self, &'static str> {
        if !(1..=253_402_300_799).contains(&unix) {
            return Err("expected positive Unix seconds through year 9999");
        }
        let start = Instant::now();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid clock")?;
        let remaining = Duration::from_secs(unix).saturating_sub(now);
        let latest = start
            .checked_add(remaining)
            .ok_or("unsupported expiration")?;
        Ok(Self {
            unix,
            latest,
            expired: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Deadline {
    fn active_at(&self, now: SystemTime, tick: Instant) -> bool {
        if tick >= self.latest
            || !now
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|d| d.as_secs() < self.unix)
        {
            self.expired.store(true, Ordering::Release);
        }
        !self.expired.load(Ordering::Acquire)
    }

    pub(super) fn active(&self) -> bool {
        self.active_at(SystemTime::now(), Instant::now())
    }
}

impl User {
    pub(super) fn check_deadline(&self) -> S3Result<()> {
        if self
            .expires_at_unix
            .as_ref()
            .is_some_and(|limit| !limit.active())
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Previous {
    token_file: PathBuf,
    expires_at_unix: Deadline,
}

pub struct MetricsTokens {
    current: [u8; 32],
    limit: Option<Deadline>,
    previous: Option<([u8; 32], Deadline)>,
}

impl MetricsTokens {
    pub(crate) fn permits(&self, digest: &[u8; 32]) -> bool {
        let current = bool::from(self.current.ct_eq(digest))
            & self.limit.as_ref().is_none_or(Deadline::active);
        let previous = self
            .previous
            .as_ref()
            .is_some_and(|(old, limit)| bool::from(old.ct_eq(digest)) & limit.active());
        current | previous
    }
}

impl Profile {
    pub fn metrics_token(&self) -> Result<Option<Arc<MetricsTokens>>, Error> {
        let Some(path) = self.metrics_token_file.as_ref() else {
            if self.previous_metrics_token.is_some() || self.metrics_token_expires_at_unix.is_some()
            {
                return Err("missing current metrics token file".into());
            }
            return Ok(None);
        };
        let current = Self::read_token(path)?;
        let previous = if let Some(old) = &self.previous_metrics_token {
            let digest = Self::read_token(&old.token_file)?;
            if bool::from(current.ct_eq(&digest))
                || self
                    .metrics_token_expires_at_unix
                    .as_ref()
                    .is_some_and(|limit| old.expires_at_unix.unix >= limit.unix)
            {
                return Err("invalid metrics token overlap".into());
            }
            Some((digest, old.expires_at_unix.clone()))
        } else {
            None
        };
        Ok(Some(Arc::new(MetricsTokens {
            current,
            previous,
            limit: self.metrics_token_expires_at_unix.clone(),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_is_exclusive_and_clock_rollback_cannot_reactivate_in_process() {
        let limit: Deadline = serde_json::from_str("4102444800").unwrap();
        let before = UNIX_EPOCH + Duration::from_secs(limit.unix - 1);
        let tick = limit.latest - Duration::from_secs(1);
        assert!(limit.active_at(before, tick));
        let other = limit.clone();
        assert!(!limit.active_at(before + Duration::from_secs(1), tick));
        assert!(!other.active_at(before, tick));
        let monotonic: Deadline = serde_json::from_str("4102444800").unwrap();
        assert!(!monotonic.active_at(before, monotonic.latest));
    }
}
