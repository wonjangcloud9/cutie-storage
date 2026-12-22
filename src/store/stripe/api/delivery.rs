use super::*;
use crate::audit::{Context, Sink};
use crate::store::inventory::{
    FIELDS, Plan,
    report::{encoded, render, stamp},
};
use ::time::OffsetDateTime;
use flate2::{Compression, write::GzEncoder};

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Job {
    plan: Plan,
    target: String,
    generation: String,
    ticket: String,
    due: u64,
}
pub(super) async fn put(
    store: &Engine,
    r: S3Request<PutBucketInventoryConfigurationInput>,
) -> S3Result<()> {
    config_xml::verify(&r, "InventoryConfiguration")?;
    let i = r.input;
    let c = i.inventory_configuration;
    let dest = c.destination.s3_bucket_destination;
    if !controls::valid_config_id(&i.id) || i.id != c.id {
        return Err(s3_error!(InvalidArgument));
    }
    if dest.format.as_str() != "CSV" || dest.encryption.is_some() || dest.account_id.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let target = dest
        .bucket
        .strip_prefix("arn:aws:s3:::")
        .ok_or_else(|| s3_error!(InvalidArgument))?
        .to_string();
    let plan = Plan {
        enabled: c.is_enabled,
        versions: c.included_object_versions.as_str().into(),
        frequency: c.schedule.frequency.as_str().into(),
        filter: c.filter.map(|f| f.prefix),
        prefix: dest.prefix,
        fields: c
            .optional_fields
            .map(|v| v.into_iter().map(|f| f.as_str().to_owned()).collect()),
    };
    plan.validate()?;

    if store.inventory_target.as_deref() != Some(target.as_str()) || i.bucket == target {
        return Err(s3_error!(AccessDenied));
    }
    store
        .task(move |l| {
            let generation = l.bucket(&target, false, |c| Ok(c.generation.clone()))?;
            l.update(&i.bucket, |c| {
                let jobs = &mut c.features.inventory;
                if let Some(old) = jobs.get(&i.id) {
                    if old.plan == plan && old.generation == generation && old.target == target {
                        return Ok(());
                    }
                } else if jobs.len() >= 1000 {
                    return Err(controls::too_many_configs());
                }
                jobs.insert(
                    i.id.clone(),
                    Job {
                        plan: plan.clone(),
                        target: target.clone(),
                        generation: generation.clone(),
                        ticket: id().map_err(internal)?,
                        due: now(),
                    },
                );
                Ok(())
            })
        })
        .await
}
pub(super) fn list(
    c: &Catalog,
    i: ListBucketInventoryConfigurationsInput,
) -> S3Result<ListBucketInventoryConfigurationsOutput> {
    let cursor = if let Some(token) = &i.continuation_token {
        let data = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| s3_error!(InvalidArgument))?;
        let (source, id): (String, String) =
            serde_json::from_slice(&data).map_err(|_| s3_error!(InvalidArgument))?;
        if source != i.bucket || !controls::valid_config_id(&id) {
            return Err(s3_error!(InvalidArgument));
        }
        id
    } else {
        String::new()
    };

    let mut results: Vec<_> = c
        .features
        .inventory
        .iter()
        .filter(|(k, _)| *k > &cursor)
        .take(101)
        .map(|(k, j)| j.plan.clone().dto(k.clone(), j.target.clone()))
        .collect();
    let mut next = None;
    if results.len() > 100 {
        results.pop();
        next = Some(
            URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&(&i.bucket, &results[99].id)).map_err(internal)?),
        );
    }
    Ok(ListBucketInventoryConfigurationsOutput {
        continuation_token: i.continuation_token,
        inventory_configuration_list: Some(results),
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
    })
}

impl Job {
    pub(super) fn dto(&self, id: String) -> InventoryConfiguration {
        self.plan.clone().dto(id, self.target.clone())
    }
}
fn csv(c: &Catalog, source: &str, plan: &Plan) -> S3Result<(Vec<u8>, String)> {
    let all = plan.versions == "All";

    let mut fields = vec!["Bucket", "Key"];
    if all {
        fields.extend(["VersionId", "IsLatest", "IsDeleteMarker"]);
    }
    let optional = FIELDS
        .into_iter()
        .filter(|name| {
            plan.fields
                .as_ref()
                .is_some_and(|list| list.iter().any(|v| v == name))
        })
        .collect::<Vec<_>>();
    fields.extend_from_slice(&optional);

    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    let (mut size, mut count) = (0, 0);
    for (key, e, latest) in c.entries_for_report()?.filter(|(key, e, latest)| {
        key.starts_with(plan.filter.as_deref().unwrap_or("")) && (all || *latest && !e.info.marker)
    }) {
        let marker = e.info.marker;
        let mut values = vec![source.to_string(), encoded(key)];
        if all {
            values.push(e.info.version.clone().unwrap_or_else(|| "null".to_string()));
            values.push(latest.to_string());
            values.push(marker.to_string());
        }
        for field in &optional {
            values.push(match *field {
                "LastModifiedDate" => {
                    stamp(OffsetDateTime::from_unix_timestamp(e.updated as i64).map_err(internal)?)
                        .1
                }
                _ if marker => String::new(),
                "Size" => e.len().to_string(),
                "StorageClass" => e.class().into(),
                "ETag" => e.etag.clone(),
                _ => return Err(s3_error!(InternalError)),
            });
        }
        let line = values
            .into_iter()
            .map(|v| format!("\"{}\"", v.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",")
            + "\n";
        count += 1;
        size += line.len();
        if count > 100000 || size > LIMIT {
            return Err(s3_error!(EntityTooLarge));
        }
        gzip.write_all(line.as_bytes()).map_err(internal)?;
    }
    let data = gzip.finish().map_err(internal)?;
    if data.len() > LIMIT {
        return Err(s3_error!(EntityTooLarge));
    }
    Ok((data, fields.join(", ")))
}
impl Engine {
    pub(crate) fn start_inventory(&self, sink: Sink) -> Result<(), Failure> {
        let Some(target) = self.inventory_target.clone() else {
            return Ok(());
        };
        let weak = Arc::downgrade(&self.layout);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let Some(l) = weak.upgrade() else { break };
                let name = target.clone();
                let audit = sink.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || run(&l, &name, &audit)).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("stripe inventory delivery failed, retry scheduled");
                }
            }
        });
        Ok(())
    }
}

fn run(l: &Layout, target: &str, sink: &Sink) -> S3Result<()> {
    let _pin = l.pin_gc().map_err(internal)?;
    let buckets: BTreeSet<String> = l.load("buckets").map_err(internal)?;
    if !buckets.contains(target) {
        return Ok(());
    }
    let mut failed = false;
    for source in buckets.iter().filter(|s| *s != target) {
        let due = l.bucket(source, false, |c| {
            Ok(c.features
                .inventory
                .iter()
                .filter(|(_, j)| j.target == target && j.plan.enabled && j.due <= now())
                .map(|(k, j)| (k.clone(), j.clone()))
                .collect::<Vec<_>>())
        })?;
        for (rule, job) in due {
            // Audit before acquiring the writer fence. The configuration ticket
            // and due timestamp are rechecked under the fence after the ACK.
            let runtime = tokio::runtime::Handle::current();
            let event = Context::new(sink.clone(), None, None);
            let request = serde_json::json!({
                "actor":"inventory","operation":"InventoryDelivery","bucket":source,
                "target_bucket":target,
                "configuration_sha256":digest(&serde_json::to_vec(&job.plan).map_err(internal)?),
                "id_sha256":digest(rule.as_bytes())
            });
            runtime
                .block_on(event.authenticated(request))
                .map_err(internal)?;
            let status = match deliver(l, source, &rule, target, &job) {
                Ok(true) => 200,
                Ok(false) => 409,
                Err(_) => {
                    failed = true;
                    500
                }
            };
            runtime.block_on(event.response(false, status));
        }
    }
    if failed {
        return Err(s3_error!(InternalError));
    }
    Ok(())
}

fn deliver(l: &Layout, source: &str, rule: &str, target: &str, expected: &Job) -> S3Result<bool> {
    let _guard = l.gate.lock().map_err(internal)?;
    let buckets: BTreeSet<String> = l.load("buckets").map_err(internal)?;
    if !buckets.contains(source) || !buckets.contains(target) {
        return Ok(false);
    }
    let a = bucket_file(source)?;
    let b = bucket_file(target)?;
    let (sv, mut src) = l.catalog(&a).map_err(internal)?;
    let Some(j) = src.features.inventory.get(rule).cloned() else {
        return Ok(false);
    };
    if j.ticket != expected.ticket
        || j.due != expected.due
        || j.target != target
        || !j.plan.enabled
        || j.due > now()
    {
        return Ok(false);
    }
    let (tv, mut dst) = l.catalog(&b).map_err(internal)?;
    if dst.generation != j.generation || dst.features.directory.is_some() {
        return Err(s3_error!(AccessDenied));
    }
    j.plan.validate()?;
    let ticket = format!("{}-{}", j.ticket, j.due);
    let report = render(
        source,
        target,
        rule,
        &j.plan,
        &ticket,
        csv(&src, source, &j.plan)?,
        OffsetDateTime::from_unix_timestamp(j.due as i64).map_err(internal)?,
    )?;
    src.features
        .inventory
        .get_mut(rule)
        .ok_or_else(controls::missing_config)?
        .due = now() + report.interval as u64;
    if dst.features.inventory_receipt.as_deref() != Some(&ticket) {
        let before = dst.capture(true)?;
        for file in report.files {
            if dst.objects.contains_key(&file.key)? {
                return Err(s3_error!(PreconditionFailed));
            }
            let etag = format!("{:x}", Md5::digest(&file.data));
            let sha = STANDARD.encode(Sha256::digest(&file.data));
            let wrap = dst.features.default_kms().map(customer::Wrap::Kms);
            let part = l.stage(
                ingest::Body::memory(file.data),
                etag.clone(),
                None,
                Some(sha),
                customer::body_key(wrap)?.as_ref(),
            )?;
            let headers = Headers {
                mime: Some(file.mime.into()),
                ..Default::default()
            };
            let entry = Entry {
                headers,
                etag,
                updated: now(),
                parts: vec![part],
                info: Info::default(),
            };
            history::publish(&mut dst, file.key, entry, None)?;
        }
        dst.features.inventory_receipt = Some(ticket);
        if let Some(snapshot) = before {
            dst.track(snapshot)?
        }
    }
    if let Some(raft) = &l.raft {
        l.commit_catalogs(
            raft,
            &[(&a, sv), (&b, tv)],
            &mut [(&a, &mut src), (&b, &mut dst)],
            Vec::new(),
            Vec::new(),
        )
        .map_err(consensus::conflict)
    } else {
        l.record(&b, &dst).map_err(internal)?;
        l.record(&a, &src).map_err(internal)
    }?;
    Ok(true)
}
