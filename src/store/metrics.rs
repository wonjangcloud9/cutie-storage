//! Persistent per-bucket filters, process-local request counters. Capture a
//! counter handle before dispatch so a late response cannot affect a new rule.
use super::*;
use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{
        RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

type Rules = BTreeMap<String, Option<String>>;
type Buckets = BTreeMap<String, BTreeMap<String, Rule>>;
#[derive(Default, Clone)]
pub(super) struct Index(Arc<RwLock<Buckets>>);

struct Rule {
    prefix: Option<String>,
    counters: Arc<Counters>,
}
#[derive(Default)]
pub(super) struct Counters([AtomicU64; 4]);

// Keep authenticated scrapes bounded even with many buckets.
const MAX_FILTERS: usize = 10_000;
const LIMIT_RULES: usize = 1000;
const CLASSES: [&str; 4] = ["2xx", "3xx", "4xx", "5xx"];
impl Counters {
    pub(super) fn submit(&self, status: u16) {
        if (200..600).contains(&status) {
            self.0[usize::from(status / 100 - 2)].fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn valid(id: &str, prefix: Option<&str>) -> bool {
    controls::valid_config_id(id)
        && prefix.is_none_or(|v| !v.is_empty() && v.len() <= 1024 && !v.contains('\0'))
}

fn parse(raw: &str) -> Option<Rules> {
    let rules: Rules = serde_json::from_str(raw).ok()?;
    // The canonical map also detects repeated IDs instead of silently using the last one.
    if rules.is_empty()
        || rules.len() > LIMIT_RULES
        || rules.iter().any(|(id, p)| !valid(id, p.as_deref()))
        || serde_json::to_string(&rules).ok()? != raw
    {
        return None;
    }
    Some(rules)
}
pub(super) fn verified(db: &Connection, b: &str) -> rusqlite::Result<bool> {
    if !db.table_exists(None, "bucket_settings")? {
        return Ok(true);
    }
    let raw: Option<String> = db
        .query_row(
            "SELECT value FROM bucket_settings WHERE bucket=? AND kind='metrics'",
            [b],
            |r| r.get(0),
        )
        .optional()?;
    Ok(raw.is_none_or(|v| parse(&v).is_some()))
}

impl Index {
    pub(super) fn load(db: &Connection) -> rusqlite::Result<Self> {
        if !db.table_exists(None, "bucket_settings")? {
            return Ok(Self::default());
        }
        let mut count = 0;
        let mut buckets = BTreeMap::new();
        let mut stmt =
            db.prepare("SELECT bucket,value FROM bucket_settings WHERE kind='metrics'")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let b: String = row.get(0)?;
            let filters = parse(&row.get::<_, String>(1)?).ok_or(rusqlite::Error::InvalidQuery)?;
            count += filters.len();
            if !s3s::path::check_bucket_name(&b) || count > MAX_FILTERS {
                return Err(rusqlite::Error::InvalidQuery);
            }
            buckets.insert(
                b,
                filters
                    .into_iter()
                    .map(|(id, prefix)| {
                        (
                            id,
                            Rule {
                                prefix,
                                counters: Arc::default(),
                            },
                        )
                    })
                    .collect(),
            );
        }
        Ok(Self(Arc::new(RwLock::new(buckets))))
    }
    pub(super) fn remove(&self, b: &str) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).remove(b);
    }
    pub(super) fn is_empty(&self) -> bool {
        self.0.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
    pub(super) fn matching(&self, b: &str, key: Option<&str>) -> Vec<Arc<Counters>> {
        let index = self.0.read().unwrap_or_else(|e| e.into_inner());
        let Some(filters) = index.get(b) else {
            return vec![];
        };
        filters
            .values()
            .filter(|r| {
                r.prefix
                    .as_ref()
                    .is_none_or(|p| key.is_some_and(|k| k.starts_with(p)))
            })
            .map(|r| r.counters.clone())
            .collect()
    }
    fn update(&self, b: String, id: String, change: Option<Rule>) {
        let mut index = self.0.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rule) = change {
            index.entry(b).or_default().insert(id, rule);
        } else if let Some(filters) = index.get_mut(&b) {
            filters.remove(&id);
            if filters.is_empty() {
                index.remove(&b);
            }
        }
    }
}

impl Store {
    pub(crate) async fn request_metrics(&self) -> String {
        let mut result = String::from(
            "# HELP cutie_s3_requests_total Authenticated S3 responses by bucket filter and status class.\n# TYPE cutie_s3_requests_total counter\n",
        );
        result.push_str(&format!("# TYPE cutie_evidence_limit_rejections_total counter\ncutie_evidence_limit_rejections_total {}\n", self.reserve.evidence_rejections()));
        result.push_str(&format!("# TYPE cutie_evidence_rate_rejections_total counter\ncutie_evidence_rate_rejections_total {}\n", self.reserve.rate_rejections()));
        result.push_str(&self.reserve.large_write_metrics());
        if self.reserve.bytes > 0 {
            let path = self.path.clone();
            let free =
                tokio::task::spawn_blocking(move || capacity::available(path.to_str()?).ok())
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| "NaN".to_owned(), |v| v.to_string());
            result.push_str(&format!(
                "# TYPE cutie_data_available_bytes gauge\ncutie_data_available_bytes {free}\n"
            ));
            result.push_str(&format!(
                "# TYPE cutie_write_reserve_bytes gauge\ncutie_write_reserve_bytes {}\n# TYPE cutie_write_reserve_rejections_total counter\ncutie_write_reserve_rejections_total {}\n",
                self.reserve.bytes, self.reserve.rejected()
            ));
        }
        self.scrub_metrics(&mut result);
        let wal = std::fs::metadata(self.wal_path()).map_or(0, |m| m.len());
        result.push_str(&format!(
            "# HELP cutie_database_bytes Size of the database file.\n# TYPE cutie_database_bytes gauge\ncutie_database_bytes {}\n# HELP cutie_wal_bytes Size of the write-ahead log.\n# TYPE cutie_wal_bytes gauge\ncutie_wal_bytes {wal}\n",
            self.database_bytes().unwrap_or(0)
        ));
        crate::webhooks::metrics(&mut result);
        self.metrics.render(&mut result);
        result
    }
}
impl Index {
    pub(super) fn refresh(&self, b: &str, rules: &Rules) -> std::io::Result<()> {
        let mut index = self.0.write().unwrap_or_else(|e| e.into_inner());
        if rules.is_empty() {
            index.remove(b);
            return Ok(());
        }
        if rules.len() > LIMIT_RULES || rules.iter().any(|(id, p)| !valid(id, p.as_deref())) {
            return Err(std::io::Error::other("invalid metrics filters"));
        }
        // A remote commit can put this gateway over its scrape budget.
        // Never turn a successful object write into a metrics failure.
        if index
            .iter()
            .filter(|(name, _)| name.as_str() != b)
            .map(|(_, v)| v.len())
            .sum::<usize>()
            + rules.len()
            > MAX_FILTERS
        {
            index.remove(b);
            return Ok(());
        }
        let current = index.entry(b.to_owned()).or_default();
        current.retain(|id, _| rules.contains_key(id));
        for (id, prefix) in rules {
            if current.get(id).is_none_or(|r| &r.prefix != prefix) {
                current.insert(
                    id.clone(),
                    Rule {
                        prefix: prefix.clone(),
                        counters: Arc::default(),
                    },
                );
            }
        }
        Ok(())
    }
    pub(super) fn render(&self, result: &mut String) {
        let index = self.0.read().unwrap_or_else(|e| e.into_inner());
        for (b, filters) in index.iter() {
            for (id, rule) in filters {
                for (class, count) in CLASSES.iter().zip(&rule.counters.0) {
                    writeln!(result,"cutie_s3_requests_total{{bucket=\"{b}\",filter_id=\"{id}\",status=\"{class}\"}} {}",count.load(Ordering::Relaxed)).unwrap();
                }
            }
        }
    }
}

pub(super) fn dto(id: String, prefix: Option<String>) -> MetricsConfiguration {
    MetricsConfiguration {
        id,
        filter: prefix.map(MetricsFilter::Prefix),
    }
}

fn read(db: &Connection, b: &str) -> S3Result<Rules> {
    bucket(db, b)?;
    Ok(controls::get(db, b, "metrics")?.unwrap_or_default())
}

pub(super) async fn put(
    store: &Store,
    r: S3Request<PutBucketMetricsConfigurationInput>,
) -> S3Result<()> {
    config_xml::verify(&r, "MetricsConfiguration")?;
    let i = r.input;
    let c = i.metrics_configuration;
    let prefix = match c.filter {
        None => None,
        Some(MetricsFilter::Prefix(p)) => Some(p),
        _ => return Err(s3_error!(NotImplemented)),
    };
    if i.id != c.id || !valid(&i.id, prefix.as_deref()) {
        return Err(s3_error!(InvalidArgument));
    }
    edit(
        store,
        i.bucket,
        i.id,
        Some(Rule {
            prefix,
            counters: Arc::default(),
        }),
    )
    .await
}

pub(super) async fn delete(
    store: &Store,
    i: DeleteBucketMetricsConfigurationInput,
) -> S3Result<()> {
    edit(store, i.bucket, i.id, None).await
}

async fn edit(store: &Store, b: String, id: String, change: Option<Rule>) -> S3Result<()> {
    let index = store.metrics.clone();
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let mut rules = read(&tx, &b)?;
            if let Some(rule) = &change {
                if rules.get(&id) == Some(&rule.prefix) {
                    return Ok(());
                }
                if !rules.contains_key(&id)
                    && (rules.len() >= LIMIT_RULES
                        || index
                            .0
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .values()
                            .map(BTreeMap::len)
                            .sum::<usize>()
                            >= MAX_FILTERS)
                {
                    return Err(controls::too_many_configs());
                }
                rules.insert(id.clone(), rule.prefix.clone());
            } else if rules.remove(&id).is_none() {
                return Err(controls::missing_config());
            }
            if rules.is_empty() {
                tx.execute(
                    "DELETE FROM bucket_settings WHERE bucket=? AND kind='metrics'",
                    [&b],
                )
                .map_err(write_error)?;
            } else {
                controls::save(&tx, &b, "metrics", &rules)?;
            }
            tx.commit().map_err(write_error)?;
            index.update(b, id, change);
            Ok(())
        })
        .await
}

pub(super) fn get(
    db: &Connection,
    i: GetBucketMetricsConfigurationInput,
) -> S3Result<GetBucketMetricsConfigurationOutput> {
    let prefix = read(db, &i.bucket)?
        .remove(&i.id)
        .ok_or_else(controls::missing_config)?;
    Ok(GetBucketMetricsConfigurationOutput {
        metrics_configuration: Some(dto(i.id, prefix)),
    })
}

pub(super) fn list(
    db: &Connection,
    i: ListBucketMetricsConfigurationsInput,
) -> S3Result<ListBucketMetricsConfigurationsOutput> {
    let rules = read(db, &i.bucket)?;
    let mut cursor = String::new();
    if let Some(token) = &i.continuation_token {
        let raw = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| s3_error!(InvalidArgument))?;
        let (kind, b, id): (String, String, String) =
            serde_json::from_slice(&raw).map_err(|_| s3_error!(InvalidArgument))?;
        if kind != "metrics" || b != i.bucket || !controls::valid_config_id(&id) {
            return Err(s3_error!(InvalidArgument));
        }
        cursor = id;
    }
    let mut page = rules
        .into_iter()
        .filter(|(id, _)| id > &cursor)
        .map(|(id, p)| dto(id, p));
    let entries: Vec<_> = page.by_ref().take(100).collect();
    let next =
        if page.next().is_some() {
            Some(URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&("metrics", i.bucket, &entries[99].id)).map_err(internal)?,
            ))
        } else {
            None
        };
    Ok(ListBucketMetricsConfigurationsOutput {
        continuation_token: i.continuation_token,
        is_truncated: Some(next.is_some()),
        metrics_configuration_list: Some(entries),
        next_continuation_token: next,
    })
}

#[cfg(test)]
mod stripe_metrics_tests {
    use super::*;

    #[test]
    fn scrape_budget_cannot_block_a_remote_catalog() {
        let index = Index::default();
        let rules = (0..LIMIT_RULES)
            .map(|i| (format!("sample{i}"), None))
            .collect();
        for i in 0..MAX_FILTERS / LIMIT_RULES {
            index.refresh(&format!("bucket{i}"), &rules).unwrap();
        }
        index.refresh("overflow", &rules).unwrap();
        assert!(!index.0.read().unwrap().contains_key("overflow"));
        index.remove("bucket0");
        index.refresh("overflow", &rules).unwrap();
        assert!(index.0.read().unwrap().contains_key("overflow"));
    }
}
