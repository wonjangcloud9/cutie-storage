//! The journal and the affected bucket commit at the same revision.
use super::*;
use serde_json::{Value, json};
#[derive(Clone, Default, Serialize, Deserialize)]
pub(in crate::store::stripe) struct Reports {
    config: Option<metadata::Config>,
    journal: Vec<Event>,
    #[serde(default)]
    pub(super) analytics: BTreeMap<String, Option<String>>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Event {
    recorded: u64,
    key: String,
    version: String,
    event: String,
    size: Option<u64>,
    etag: Option<String>,
}
#[derive(PartialEq)]
pub(in crate::store::stripe) struct ValueId {
    marker: bool,
    etag: String,
    size: u64,
    first: Option<String>,
}
type Snapshot = BTreeMap<(String, String), ValueId>;
impl Catalog {
    pub(super) fn metadata_config(&self, legacy: bool) -> S3Result<&metadata::Config> {
        self.reports
            .config
            .as_ref()
            .filter(|cfg| cfg.legacy.is_some() == legacy)
            .ok_or_else(controls::missing_config)
    }
    pub(super) fn change_metadata(&mut self, change: metadata::Change) -> S3Result<()> {
        use metadata::Change;
        if let Change::Delete { legacy } = change {
            self.metadata_config(legacy)?;
            self.reports.config = None;
            self.reports.journal.clear();
            return Ok(());
        }
        let mut cfg = if matches!(&change, Change::Create(_) | Change::Legacy(_)) {
            if self.reports.config.is_some() {
                return Err(s3_error!(OperationAborted));
            }
            metadata::Config::default()
        } else {
            self.metadata_config(false)?.clone()
        };
        metadata::apply(&mut cfg, change)?;
        self.reports.config = Some(cfg);
        Ok(())
    }
    pub(super) fn entries_for_report(
        &self,
    ) -> S3Result<impl Iterator<Item = (&String, &Entry, bool)>> {
        let mut past = Vec::new();
        for (k, list) in self.features.history.all()? {
            past.push((k, list, !self.objects.contains_key(k)?));
        }
        let current = self.objects.all()?.map(|(k, v)| (k, v, true));
        Ok(current.chain(past.into_iter().flat_map(|(k, list, top)| {
            list.iter()
                .enumerate()
                .map(move |(i, e)| (k, e, top && i + 1 == list.len()))
        })))
    }
    pub(in crate::store::stripe) fn capture(&self, write: bool) -> S3Result<Option<Snapshot>> {
        if !write || self.reports.config.is_none() {
            return Ok(None);
        }
        Ok(Some(
            self.entries_for_report()?
                .map(|(k, e, _)| {
                    (
                        (
                            k.clone(),
                            e.info.version.clone().unwrap_or_else(|| "null".into()),
                        ),
                        ValueId {
                            marker: e.info.marker,
                            etag: e.etag.clone(),
                            size: e.len(),
                            first: e.parts.first().map(|p| p.id.clone()),
                        },
                    )
                })
                .collect(),
        ))
    }
    fn since(&self) -> u64 {
        self.reports
            .config
            .as_ref()
            .and_then(|cfg| cfg.days)
            .map_or(0, |days| now().saturating_sub(days as u64 * 86400))
    }
    pub(in crate::store::stripe) fn track(&mut self, mut before: Snapshot) -> S3Result<()> {
        let Some(after) = self.capture(true)? else {
            return Ok(());
        };
        let since = self.since();
        self.reports.journal.retain(|row| row.recorded >= since);
        for ((key, version), data) in after {
            if before.remove(&(key.clone(), version.clone())).as_ref() == Some(&data) {
                continue;
            }
            self.reports.journal.push(Event {
                recorded: now(),
                key,
                version,
                event: if data.marker {
                    "DELETE_MARKER"
                } else {
                    "CREATE"
                }
                .into(),
                size: (!data.marker).then_some(data.size),
                etag: (!data.marker).then_some(data.etag),
            });
        }
        for (key, version) in before.into_keys() {
            self.reports.journal.push(Event {
                recorded: now(),
                key,
                version,
                event: "DELETE".into(),
                size: None,
                etag: None,
            });
        }
        Ok(())
    }
    pub(in crate::store::stripe) fn report(&self) -> S3Result<Value> {
        let mut inventory = vec![];
        let mut annotations = vec![];
        if let Some(cfg) = &self.reports.config {
            for (key, e, latest) in self.entries_for_report()? {
                let version = e.info.version.as_deref().unwrap_or("null");
                if cfg.inventory {
                    inventory.push(json!({"key":key,"version":version,"latest":latest,"delete_marker":e.info.marker,"size":e.len(),"etag":e.etag,"modified":e.updated}));
                }
                if cfg.annotations {
                    for name in e.info.notes.keys() {
                        annotations.push(json!({"key":key,"version":version,"name":name}));
                    }
                }
            }
        }
        let since = self.since();
        let journal: Vec<_> = self
            .reports
            .journal
            .iter()
            .filter(|row| row.recorded >= since)
            .collect();
        let analytics: BTreeMap<_, _> = self
            .reports
            .analytics
            .iter()
            .map(|(id, prefix)| {
                let (count, bytes) = self
                    .objects
                    .all()?
                    .filter(|(k, e)| {
                        !e.info.marker && k.starts_with(prefix.as_deref().unwrap_or(""))
                    })
                    .fold((0u64, 0u64), |(count, bytes), (_, e)| {
                        (count + 1, bytes + e.len())
                    });
                Ok((id, json!({"objects":count,"bytes":bytes})))
            })
            .collect::<S3Result<_>>()?;
        Ok(
            json!({"journal":journal,"inventory":inventory,"annotations":annotations,"analytics":analytics}),
        )
    }
}
