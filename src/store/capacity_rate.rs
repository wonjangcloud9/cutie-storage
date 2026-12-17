//! Process-local admission for restricted evidence PUTs only.
use super::*;
use std::{collections::HashMap, num::NonZeroU32, time::Instant};

#[derive(Default)]
pub(super) struct Rates {
    // Keys are configured principal names, never request keys, temporary
    // credentials or caller-provided role session names.
    principals: HashMap<String, Budget>,
    pub(super) rejected: u64,
}

struct Budget {
    last: Instant,
    credit: u128,
}

// Count fractional tokens using a monotonic clock. A full minute refills
// the entire bucket even after a long idle period.
const COST: u128 = 60_000_000_000;

impl Rates {
    fn take(&mut self, name: &str, rate: NonZeroU32, now: Instant) -> bool {
        let rate = u128::from(rate.get());
        let cap = rate * COST;
        let budget = self.principals.entry(name.to_owned()).or_insert(Budget {
            last: now,
            credit: cap,
        });
        let elapsed = now
            .saturating_duration_since(budget.last)
            .as_nanos()
            .min(COST);
        budget.last = budget.last.max(now);
        budget.credit = (budget.credit + elapsed * rate).min(cap);
        if budget.credit < COST {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        budget.credit -= COST;
        true
    }
}

impl capacity::Reserve {
    pub(super) fn admit_publisher(
        &self,
        principal: Option<&crate::security::Principal>,
        rate: NonZeroU32,
    ) -> S3Result<()> {
        let Some(crate::security::Principal::User(name)) = principal else {
            return Err(s3_error!(AccessDenied));
        };
        let mut rates = self
            .rates
            .lock()
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        if !rates.take(name, rate, Instant::now()) {
            return Err(s3_error!(SlowDown, "Evidence publisher rate exceeded"));
        }
        Ok(())
    }

    pub(super) fn rate_rejections(&self) -> u64 {
        self.rates
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .rejected
    }
}

#[test]
fn fractional_refill_and_idle_cap() {
    let mut rates = Rates::default();
    let rate = NonZeroU32::new(3).unwrap();
    let start = Instant::now();
    for _ in 0..3 {
        assert!(rates.take("miyu", rate, start));
    }
    for i in 0..20 {
        assert!(!rates.take("miyu", rate, start + Duration::from_secs(i)));
    }
    assert!(rates.take("risa", rate, start));
    let next = start + Duration::from_secs(20);
    assert!(rates.take("miyu", rate, next));
    assert!(!rates.take("miyu", rate, next));
    let later = next + Duration::from_secs(600);
    for _ in 0..3 {
        assert!(rates.take("miyu", rate, later));
    }
    assert!(!rates.take("miyu", rate, later));
    assert_eq!(rates.rejected, 22);
}
