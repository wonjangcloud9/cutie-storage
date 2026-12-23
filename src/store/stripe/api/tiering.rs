//! Logical archive on the same encrypted shards. The catalog transaction
//! changes accessibility only; scrub always includes archived pages.
use super::*;
const CLASS: &str = crate::store::tiering::CLASS;
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Rule {
    pub(super) id: String,
    days: i32,
    enabled: bool,
}
impl Rule {
    fn interval(&self) -> Option<u64> {
        self.enabled.then_some(self.days as u64 * 86400)
    }
    pub(super) fn output(&self) -> IntelligentTieringConfiguration {
        IntelligentTieringConfiguration {
            id: self.id.clone(),
            status: IntelligentTieringStatus::from_static(if self.enabled {
                "Enabled"
            } else {
                "Disabled"
            }),
            tierings: vec![Tiering {
                days: self.days,
                access_tier: IntelligentTieringAccessTier::from_static("ARCHIVE_ACCESS"),
            }],
            filter: None,
        }
    }
}
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Clock {
    accessed: u64,
    due: Option<u64>,
}
impl Info {
    pub(in crate::store::stripe) fn class(&self) -> &'static str {
        if self.clock.is_some() {
            CLASS
        } else {
            "STANDARD"
        }
    }
    pub(super) fn archived(&self) -> bool {
        self.clock
            .as_ref()
            .and_then(|v| v.due)
            .is_some_and(|t| t <= now())
    }
    pub(in crate::store::stripe) fn accessible(&self) -> S3Result<()> {
        if self.archived() {
            return Err(s3_error!(InvalidObjectState));
        }
        Ok(())
    }
}
impl Entry {
    fn access(&mut self, interval: Option<u64>) {
        let eligible = self.len() >= 131072;
        if let Some(clock) = self.info.clock.as_mut() {
            clock.accessed = now();
            clock.due = interval.filter(|_| eligible).map(|t| clock.accessed + t);
        }
    }
    pub(super) fn enroll(&mut self, c: &Catalog) -> S3Result<()> {
        let interval = c.features.rule.as_ref().and_then(Rule::interval);
        if interval.is_none() || c.features.versioned {
            return Err(s3_error!(NotImplemented));
        }
        self.info.clock = Some(Clock {
            accessed: now(),
            due: None,
        });
        self.access(interval);
        Ok(())
    }
}
pub(super) fn configure(
    c: &mut Catalog,
    id: String,
    config: Option<IntelligentTieringConfiguration>,
) -> S3Result<()> {
    if !controls::valid_config_id(&id) {
        return Err(s3_error!(InvalidArgument));
    }
    let old = c.features.rule.as_ref();
    let rule = if let Some(config) = config {
        if config.id != id {
            return Err(s3_error!(InvalidArgument));
        }
        if old.is_some_and(|r| r.id != id)
            || config.filter.is_some()
            || config.tierings.len() != 1
            || config.tierings[0].access_tier.as_str() != "ARCHIVE_ACCESS"
        {
            return Err(s3_error!(NotImplemented));
        }
        let days = config.tierings[0].days;
        if !(90..=730).contains(&days) {
            return Err(s3_error!(InvalidArgument));
        }
        let enabled = match config.status.as_str() {
            "Enabled" => true,
            "Disabled" => false,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        Some(Rule { id, days, enabled })
    } else {
        if old.is_none_or(|r| r.id != id) {
            return Err(controls::missing_config());
        }
        None
    };
    let interval = rule.as_ref().and_then(Rule::interval);
    let timed = |e: &Entry| e.len() >= 131072 && !e.info.archived() && e.info.clock.is_some();
    let keys: Vec<_> = c
        .objects
        .all()?
        .filter(|(_, e)| timed(e))
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        if let Some(entry) = c.objects.get_mut(&key)?
            && let Some(clock) = entry.info.clock.as_mut()
        {
            clock.due = interval.map(|t| clock.accessed + t)
        }
    }
    c.features.rule = rule;
    Ok(())
}
pub(super) fn restore(c: &mut Catalog, i: RestoreObjectInput) -> S3Result<()> {
    if i.restore_request.as_ref().is_some_and(|r| r.days.is_some()) {
        return Err(s3_error!(NotImplemented));
    }
    governance::check_read(c, &i.key, i.version_id.as_deref())?;
    governance::check(c, &i.key, "s3:PutObject")?;
    let interval = c.features.rule.as_ref().and_then(Rule::interval);
    let e = lookup(c, &i.key, i.version_id.as_deref())?;
    if !e.info.archived() {
        return Err(s3_error!(InvalidObjectState));
    }
    e.access(interval);
    Ok(())
}
impl Engine {
    pub(super) async fn refresh(&self, b: String, k: String, entry: &Entry) -> S3Result<()> {
        entry.info.accessible()?;
        if entry.info.clock.is_none() {
            return Ok(());
        }
        let id = entry
            .parts
            .first()
            .ok_or_else(|| s3_error!(InternalError))?
            .id
            .clone();
        self.task(move |l| {
            l.update(&b, |c| {
                governance::check_read(c, &k, None)?;
                let interval = c.features.rule.as_ref().and_then(Rule::interval);
                // PUT uses a fresh immutable part ID even for identical bytes.
                if let Some(e) = c.objects.get_mut(&k)?
                    && e.parts.first().is_some_and(|p| p.id == id)
                {
                    e.info.accessible()?;
                    e.access(interval);
                }
                Ok(())
            })
        })
        .await
    }
}
#[cfg(test)]
#[test]
#[ignore = "age an isolated stripe tier fixture while its writer is stopped"]
fn age_fixture() {
    let root = std::env::var("CUTIE_DATA").unwrap();
    assert_eq!(std::env::var("CUTIE_TEST_TIER_FIXTURE").unwrap(), root);
    if let Ok(raw) = std::env::var("CUTIE_ETCD_ENDPOINTS") {
        assert_eq!(std::env::var("CUTIE_TEST_RAFT").unwrap(), "1");
        assert_eq!(
            std::env::var("CUTIE_ETCD_NAMESPACE").unwrap(),
            "test-stripe_tiering"
        );
        let endpoints: Vec<String> = serde_json::from_str(&raw).unwrap();
        assert!(
            endpoints
                .iter()
                .all(|a| a.starts_with("https://127.0.0.1:"))
        );
    }
    let key = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(crate::recovery_key())
        .unwrap()
        .unwrap();
    #[cfg(unix)]
    let _lock = crate::lock_directory(&root).unwrap();
    let engine = Engine::open(&root, &key, 0, 0).unwrap();
    engine
        .layout
        .bucket("stripe-archive", true, |c| {
            let clock = c
                .objects
                .get_mut("large")
                .unwrap()
                .unwrap()
                .info
                .clock
                .as_mut()
                .unwrap();
            assert!(clock.due.is_some());
            clock.accessed -= 91 * 86400;
            clock.due = Some(clock.accessed + 90 * 86400);
            assert!(
                c.objects
                    .get("small")
                    .unwrap()
                    .unwrap()
                    .info
                    .clock
                    .as_ref()
                    .unwrap()
                    .due
                    .is_none()
            );
            Ok(())
        })
        .unwrap();
}
