mod delivery;
use super::*;
use crate::security::fields::Fields;
use base64::Engine as _;
pub(super) mod events;
mod expiry;
pub(super) mod governance;
mod history;
mod notes;
pub(super) mod reports;
mod route;
mod tiering;
use history::*;
#[derive(Clone, Serialize, Deserialize, Default)]
pub(super) struct Features {
    #[serde(default)]
    delivery: events::Delivery,
    #[serde(default)]
    inventory: BTreeMap<String, delivery::Job>,
    #[serde(default)]
    inventory_receipt: Option<String>,
    #[serde(default)]
    directory: Option<u64>,
    #[serde(default)]
    renames: BTreeMap<String, (String, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule: Option<tiering::Rule>,
    #[serde(default)]
    lifecycle: Option<LifecycleRules>,
    #[serde(default)]
    website: Option<String>,
    #[serde(default)]
    aes: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    customer_keys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kms: Option<String>,
    #[serde(default)]
    governance: governance::Settings,
    // Stays set while versioning is suspended, because old versions remain.
    versioned: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    suspended: bool,
    locked: bool,
    defaults: Option<(String, Option<i32>, Option<i32>)>,
    pub(super) history: table::Table<Vec<Entry>>,
    tags: BTreeMap<String, String>,
}
impl Catalog {
    pub(super) fn holds_objects(&self) -> S3Result<bool> {
        Ok(!self.objects.is_empty()
            || self.features.entries()?.next().is_some()
            || self.features.has_pending_events())
    }
    pub(super) fn expire(&mut self) {
        if let Some(rules) = &self.features.lifecycle {
            let current = now();
            self.uploads.retain(|_, u| {
                u.created == 0
                    || !lifecycle::due(rules, &u.key, current.saturating_sub(u.created) as i64)
            });
        }
    }
}
impl Features {
    pub(super) fn default_kms(&self) -> Option<String> {
        self.kms.clone()
    }
    pub(super) fn customer_keys(&self) -> bool {
        self.customer_keys
    }
    // Both read objects later, when no client is there to send a key.
    pub(super) fn needs_readable_bodies(&self) -> bool {
        self.directory.is_some() || self.governance.replication.is_some()
    }
    pub(super) fn entries(&self) -> S3Result<impl Iterator<Item = &Entry>> {
        Ok(self.history.all()?.flat_map(|(_, list)| list))
    }
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub(super) struct Info {
    #[serde(default)]
    upload: Option<String>,
    #[serde(default)]
    numbers: Vec<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock: Option<tiering::Clock>,
    #[serde(default)]
    notes: BTreeMap<String, notes::Note>,
    version: Option<String>,
    marker: bool,
    hold: Option<bool>,
    retention: Option<(String, i64)>,
    tags: BTreeMap<String, String>,
}
macro_rules! info {
    ($i:ident) => {
        Info::parse(
            $i.object_lock_mode,
            $i.object_lock_retain_until_date,
            $i.object_lock_legal_hold_status,
            $i.tagging.as_deref(),
        )?
    };
}
fn aes() -> Option<ServerSideEncryption> {
    Some(ServerSideEncryption::from_static("AES256"))
}
fn check_write(
    c: &Catalog,
    key: &str,
    yes: Option<ETagCondition>,
    no: Option<ETagCondition>,
) -> S3Result<()> {
    if yes.is_some() && no.is_some()
        || (!minio_compat() && matches!(no, Some(ETagCondition::ETag(_))))
    {
        return Err(s3_error!(InvalidRequest));
    }
    let old = c.objects.get(key)?;
    if yes.is_some() && old.is_none() {
        return Err(s3_error!(NoSuchKey));
    }
    if no.is_some_and(|cond| {
        old.is_some_and(|e| match cond {
            ETagCondition::Any => true,
            ETagCondition::ETag(tag) => tag.weak_cmp(&ETag::Strong(e.etag.clone())),
        })
    }) || yes.is_some_and(|cond| {
        old.is_none_or(|e| match cond {
            ETagCondition::Any => false,
            ETagCondition::ETag(tag) => !tag.strong_cmp(&ETag::Strong(e.etag.clone())),
        })
    }) {
        return Err(s3_error!(PreconditionFailed));
    }
    Ok(())
}
// The upload decides the lock of a part.
fn reject_copied(h: &hyper::HeaderMap) -> S3Result<()> {
    if h.keys().any(|k| {
        let s = k.as_str();
        s.starts_with("x-amz-object-lock-")
    }) {
        return Err(s3_error!(NotImplemented));
    }
    Ok(())
}
const REDUCED: &str = "REDUCED_REDUNDANCY";
fn known_class(name: &str) -> bool {
    name == "STANDARD" || minio_compat() && name == REDUCED
}
fn reject_features(h: &hyper::HeaderMap) -> S3Result<()> {
    representation::unique(h)?;
    if h.keys().any(|k| {
        let s = k.as_str();
        s.starts_with("x-amz-grant-")
            || s.starts_with("x-amz-server-side-encryption-")
                && !matches!(
                    s,
                    "x-amz-server-side-encryption-customer-algorithm"
                        | "x-amz-server-side-encryption-customer-key"
                        | "x-amz-server-side-encryption-customer-key-md5"
                        | "x-amz-server-side-encryption-aws-kms-key-id"
                )
            || s.starts_with("x-amz-copy-source")
            || matches!(
                s,
                "x-amz-cutie-transform-token" | "x-amz-bypass-governance-retention"
            )
    }) || h
        .get("x-amz-acl")
        .is_some_and(|v| !(minio_compat() && v == "private"))
        || h.get("x-amz-storage-class")
            .is_some_and(|v| !v.to_str().is_ok_and(known_class))
        || h.get("x-amz-server-side-encryption")
            .is_some_and(|v| v != "AES256" && v != "aws:kms")
    {
        return Err(s3_error!(NotImplemented));
    }
    Ok(())
}
// Takes the key out of the input, so nothing later can log or store it.
macro_rules! customer {
    ($i:expr) => {
        sealed_parts::customer::parse(
            $i.sse_customer_algorithm.take().as_deref(),
            $i.sse_customer_key.take().as_deref(),
            $i.sse_customer_key_md5.take().as_deref(),
        )?
    };
}
macro_rules! source_customer {
    ($i:expr) => {
        sealed_parts::customer::parse(
            $i.copy_source_sse_customer_algorithm.take().as_deref(),
            $i.copy_source_sse_customer_key.take().as_deref(),
            $i.copy_source_sse_customer_key_md5.take().as_deref(),
        )?
    };
}
macro_rules! headers {
    ($i:ident) => {{
        // Every object is private to the owner already.
        if $i
            .acl
            .is_some_and(|a| !(minio_compat() && a.as_str() == "private"))
            || $i
                .storage_class
                .as_ref()
                .is_some_and(|c| !known_class(c.as_str()))
        {
            return Err(s3_error!(NotImplemented));
        }
        Headers {
            mime: $i.content_type,
            meta: $i.metadata,
            cache: $i.cache_control,
            disposition: $i.content_disposition,
            encoding: $i.content_encoding,
            language: $i.content_language,
            expires: representation::expires($i.expires)?,
            class: $i
                .storage_class
                .filter(|c| c.as_str() != "STANDARD")
                .map(|c| c.as_str().to_owned()),
        }
    }};
}
impl Engine {
    async fn lookup(
        &self,
        b: String,
        k: String,
        conditions: download::Conditions,
        range: Option<Range>,
    ) -> S3Result<(Entry, std::ops::Range<u64>, Option<String>, Option<String>)> {
        let version = conditions.version_id.clone();
        let session = conditions.directory.clone();
        let anonymous = conditions.anonymous;
        let part = conditions.part_number;
        let key = conditions.customer.clone();
        let (entry, expiration) = self
            .task(move |l| {
                l.bucket(&b, false, |c| {
                    if session.as_ref().is_some_and(|s| {
                        s.generation != c.generation
                            || s.bucket != b
                            || c.features.directory.is_none()
                    }) {
                        return Err(s3_error!(AccessDenied));
                    }
                    if anonymous {
                        governance::check_anonymous(c, &k, version.as_deref())?;
                    }
                    governance::check_read(c, &k, version.as_deref())?;
                    let entry = lookup(c, &k, version.as_deref())?;
                    l.check_entry_key(entry)
                        .map_err(|_| s3_error!(AccessDenied))?;
                    l.check_customer(entry, key.as_ref())?;
                    let entry = entry.clone();
                    let expiration = match version {
                        None if !anonymous => entry.expiration(c, &k)?,
                        _ => None,
                    };
                    Ok((entry, expiration))
                })
            })
            .await?;
        let n = entry.len();
        conditions.check(&ETag::Strong(entry.etag.clone()), &entry.modified())?;
        let span = if let Some(number) = part {
            if range.is_some() || number <= 0 {
                return Err(s3_error!(InvalidArgument));
            }
            let idx = number as usize - 1;
            let size = entry
                .parts
                .get(idx)
                .ok_or_else(|| s3_error!(InvalidRange))?
                .size;
            let start: u64 = entry.parts[..idx].iter().map(|p| p.size).sum();
            start..start + size
        } else {
            match &range {
                Some(r) => download::byte_span(r, n)?,
                None => 0..n,
            }
        };
        let value = ((range.is_some() || part.is_some()) && !span.is_empty())
            .then(|| format!("bytes {}-{}/{n}", span.start, span.end - 1));
        Ok((entry, span, value, expiration))
    }
}
macro_rules! fetch {
    ($s:ident,$r:ident,$output:ident) => {{
        reject_features(&$r.headers)?;
        let mut i = $r.input;
        let protection = customer::Protection {
            customer: customer!(i),
            ..Default::default()
        };
        let (e, span, content_range, expiration) = $s
            .lookup(
                i.bucket,
                i.key,
                download::Conditions {
                    customer: protection.key().cloned(),
                    guest: None,
                    anonymous: $r.extensions.get::<crate::security::Anonymous>().is_some(),
                    directory: $r
                        .extensions
                        .get::<crate::security::sts::Directory>()
                        .cloned(),
                    event_only: false,
                    lock_info: false,
                    part_number: i.part_number,
                    version_id: i.version_id,
                    if_match: i.if_match,
                    if_none_match: i.if_none_match,
                    if_modified_since: i.if_modified_since,
                    if_unmodified_since: i.if_unmodified_since,
                },
                i.range,
            )
            .await?;
        let admin = matches!(
            $r.extensions.get::<crate::security::Principal>(),
            Some(crate::security::Principal::Admin)
        );
        let kms = e.kms_arn().map_err(internal)?;
        let verified = if i.checksum_mode.is_some()
            && content_range.is_none()
            && !e.etag.contains('-')
            && e.parts.len() == 1
        {
            e.parts.first()
        } else {
            None
        };
        let result = $output {
            checksum_sha256: verified.and_then(|part| part.sha.clone()),
            checksum_crc32: verified.and_then(|part| part.crc.clone()),
            storage_class: (e.class() != "STANDARD")
                .then(|| StorageClass::from(e.class().to_owned())),
            tag_count: (!e.info.tags.is_empty()).then_some(e.info.tags.len() as i32),
            version_id: e.info.version.clone(),
            parts_count: i.part_number.map(|_| e.parts.len() as i32),
            object_lock_legal_hold_status: if admin { e.info.legal() } else { None },
            object_lock_mode: if admin { e.info.mode() } else { None },
            object_lock_retain_until_date: if admin { e.info.date() } else { None },
            last_modified: Some(e.modified()),
            e_tag: Some(ETag::Strong(e.etag.clone())),
            content_length: Some((span.end - span.start) as i64),
            content_range,
            expiration,
            accept_ranges: Some("bytes".into()),
            content_type: e.headers.mime.clone(),
            metadata: e.headers.meta.clone(),
            cache_control: e.headers.cache.clone(),
            content_disposition: e.headers.disposition.clone(),
            content_encoding: e.headers.encoding.clone(),
            content_language: e.headers.language.clone(),
            expires: e.headers.expires.clone(),
            server_side_encryption: if kms.is_some() {
                Some(ServerSideEncryption::from_static("aws:kms"))
            } else {
                protection.sse()
            },
            sse_customer_algorithm: protection.algorithm(),
            sse_customer_key_md5: protection.digest(),
            ssekms_key_id: kms,
            ..Default::default()
        };
        (result, e, span, protection.customer)
    }};
}
#[async_trait::async_trait]
impl crate::store::cors::Rules for Engine {
    async fn rules(&self, bucket: String) -> S3Result<CORSRules> {
        self.task(move |l| {
            l.bucket(&bucket, false, |c| {
                c.cors_rules
                    .take()
                    .ok_or_else(|| s3_error!(NoSuchCORSConfiguration))
            })
        })
        .await
    }
}

#[async_trait::async_trait]
impl S3 for Engine {
    async fn put_bucket_inventory_configuration(
        &self,
        r: S3Request<PutBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketInventoryConfigurationOutput>> {
        delivery::put(self, r).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_inventory_configuration(
        &self,
        r: S3Request<GetBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketInventoryConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let job = c
                    .features
                    .inventory
                    .get(&i.id)
                    .ok_or_else(controls::missing_config)?;
                Ok(S3Response::new(GetBucketInventoryConfigurationOutput {
                    inventory_configuration: Some(job.dto(i.id)),
                }))
            })
        })
        .await
    }
    async fn delete_bucket_inventory_configuration(
        &self,
        r: S3Request<DeleteBucketInventoryConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketInventoryConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                c.features
                    .inventory
                    .remove(&i.id)
                    .ok_or_else(controls::missing_config)?;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn list_bucket_inventory_configurations(
        &self,
        r: S3Request<ListBucketInventoryConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketInventoryConfigurationsOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket.clone(), false, |c| {
                delivery::list(c, i).map(S3Response::new)
            })
        })
        .await
    }

    async fn put_bucket_metrics_configuration(
        &self,
        r: S3Request<PutBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketMetricsConfigurationOutput>> {
        config_xml::verify(&r, "MetricsConfiguration")?;
        let i = r.input;
        let input = i.metrics_configuration;
        if !controls::valid_config_id(&i.id) || input.id != i.id {
            return Err(s3_error!(InvalidArgument));
        }

        let filter = match input.filter {
            None => None,
            Some(MetricsFilter::Prefix(p)) => Some(p),
            _ => return Err(s3_error!(NotImplemented)),
        };
        if !metrics::valid(&i.id, filter.as_deref()) {
            return Err(s3_error!(InvalidArgument));
        }
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                let rules = &mut c.metric_rules;
                if rules.len() >= 1000 && !rules.contains_key(&i.id) {
                    return Err(controls::too_many_configs());
                }
                rules.insert(i.id.clone(), filter.clone());
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn get_bucket_metrics_configuration(
        &self,
        r: S3Request<GetBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetricsConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let filter = c
                    .metric_rules
                    .get(&i.id)
                    .ok_or_else(controls::missing_config)?
                    .clone();
                Ok(S3Response::new(GetBucketMetricsConfigurationOutput {
                    metrics_configuration: Some(metrics::dto(i.id, filter)),
                }))
            })
        })
        .await
    }
    async fn delete_bucket_metrics_configuration(
        &self,
        r: S3Request<DeleteBucketMetricsConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetricsConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                c.metric_rules
                    .remove(&i.id)
                    .ok_or_else(controls::missing_config)?;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn list_bucket_metrics_configurations(
        &self,
        r: S3Request<ListBucketMetricsConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketMetricsConfigurationsOutput>> {
        let i = r.input;
        let cursor = if let Some(token) = &i.continuation_token {
            let bytes = URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| s3_error!(InvalidArgument))?;
            let (kind, bucket, id): (String, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| s3_error!(InvalidArgument))?;
            if kind != "metrics" || bucket != i.bucket || !controls::valid_config_id(&id) {
                return Err(s3_error!(InvalidArgument));
            }
            id
        } else {
            String::new()
        };
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let mut rows = c.metric_rules.iter().filter(|(id, _)| **id > cursor);
                let results: Vec<_> = rows
                    .by_ref()
                    .take(100)
                    .map(|(id, f)| metrics::dto(id.clone(), f.clone()))
                    .collect();
                let next = if rows.next().is_some() {
                    Some(
                        URL_SAFE_NO_PAD.encode(
                            serde_json::to_vec(&("metrics", &i.bucket, &results[99].id))
                                .map_err(internal)?,
                        ),
                    )
                } else {
                    None
                };
                Ok(S3Response::new(ListBucketMetricsConfigurationsOutput {
                    metrics_configuration_list: Some(results),
                    continuation_token: i.continuation_token,
                    is_truncated: Some(next.is_some()),
                    next_continuation_token: next,
                }))
            })
        })
        .await
    }

    async fn get_bucket_notification_configuration(
        &self,
        r: S3Request<GetBucketNotificationConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketNotificationConfigurationOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                Ok(S3Response::new(c.features.delivery.notifications()))
            })
        })
        .await
    }
    async fn put_bucket_notification_configuration(
        &self,
        r: S3Request<PutBucketNotificationConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketNotificationConfigurationOutput>> {
        config_xml::verify_optional_checksum(&r)?;
        notifications::validate_xml(
            &r.extensions
                .get::<XmlBody>()
                .ok_or_else(|| s3_error!(InvalidRequest))?
                .0,
        )?;
        self.task(move |l| l.configure_notifications(r.input))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_logging(
        &self,
        r: S3Request<GetBucketLoggingInput>,
    ) -> S3Result<S3Response<GetBucketLoggingOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                Ok(S3Response::new(GetBucketLoggingOutput {
                    logging_enabled: c.features.delivery.logging(),
                }))
            })
        })
        .await
    }
    async fn put_bucket_logging(
        &self,
        r: S3Request<PutBucketLoggingInput>,
    ) -> S3Result<S3Response<PutBucketLoggingOutput>> {
        verify_xml(&r)?;
        self.task(move |l| l.configure_logging(r.input)).await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_object_encryption(
        &self,
        r: S3Request<UpdateObjectEncryptionInput>,
    ) -> S3Result<S3Response<UpdateObjectEncryptionOutput>> {
        if !matches!(
            r.extensions.get::<crate::security::Principal>(),
            Some(crate::security::Principal::Admin)
        ) || !r.headers.contains_key("authorization")
        {
            return Err(s3_error!(AccessDenied));
        }
        config_xml::verify(&r, "ObjectEncryption")?;
        let i = r.input;
        let ObjectEncryption::SSEKMS(input) = i.object_encryption else {
            return Err(s3_error!(NotImplemented));
        };
        if i.version_id.is_some() || i.request_payer.is_some() || input.bucket_key_enabled.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let arn = input.kms_key_arn;
        sealed_parts::kms::kek(&arn).map_err(|_| s3_error!(AccessDenied))?;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if c.features.versioned || c.features.directory.is_some() {
                    return Err(s3_error!(InvalidBucketState));
                }
                governance::check_read(c, &i.key, None)?;
                governance::check(c, &i.key, "s3:PutObject")?;
                governance::check(c, &i.key, "s3:UpdateObjectEncryption")?;
                let entry = lookup(c, &i.key, None)?;
                if entry.info.clock.is_some() {
                    return Err(s3_error!(InvalidBucketState));
                }
                l.check_customer(entry, None)?;
                l.update_key(entry, &arn).map_err(internal)?;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn put_bucket_analytics_configuration(
        &self,
        r: S3Request<PutBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketAnalyticsConfigurationOutput>> {
        config_xml::verify(&r, "AnalyticsConfiguration")?;
        let i = r.input;
        let input = i.analytics_configuration;
        if !controls::valid_config_id(&i.id) || input.id != i.id {
            return Err(s3_error!(InvalidArgument));
        }
        if input.storage_class_analysis.data_export.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let filter = match input.filter {
            None => None,
            Some(AnalyticsFilter::Prefix(p)) => Some(p),
            _ => return Err(s3_error!(NotImplemented)),
        };
        let plan = analytics::Plan {
            filter,
            prefix: None,
        };
        plan.validate(None)?;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                let rules = &mut c.reports.analytics;
                if rules.len() >= 1000 && !rules.contains_key(&i.id) {
                    return Err(controls::too_many_configs());
                }
                rules.insert(i.id.clone(), plan.filter.clone());
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn get_bucket_analytics_configuration(
        &self,
        r: S3Request<GetBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketAnalyticsConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let filter = c
                    .reports
                    .analytics
                    .get(&i.id)
                    .ok_or_else(controls::missing_config)?
                    .clone();
                Ok(S3Response::new(GetBucketAnalyticsConfigurationOutput {
                    analytics_configuration: Some(
                        analytics::Plan {
                            filter,
                            prefix: None,
                        }
                        .dto(i.id, None),
                    ),
                }))
            })
        })
        .await
    }
    async fn delete_bucket_analytics_configuration(
        &self,
        r: S3Request<DeleteBucketAnalyticsConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketAnalyticsConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                c.reports
                    .analytics
                    .remove(&i.id)
                    .ok_or_else(controls::missing_config)?;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn list_bucket_analytics_configurations(
        &self,
        r: S3Request<ListBucketAnalyticsConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketAnalyticsConfigurationsOutput>> {
        let i = r.input;
        let cursor = if let Some(token) = &i.continuation_token {
            let bytes = URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| s3_error!(InvalidArgument))?;
            let (kind, bucket, id): (String, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| s3_error!(InvalidArgument))?;
            if kind != "analytics" || bucket != i.bucket || !controls::valid_config_id(&id) {
                return Err(s3_error!(InvalidArgument));
            }
            id
        } else {
            String::new()
        };
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let mut rows = c.reports.analytics.iter().filter(|(id, _)| **id > cursor);
                let results: Vec<_> = rows
                    .by_ref()
                    .take(100)
                    .map(|(id, f)| {
                        analytics::Plan {
                            filter: f.clone(),
                            prefix: None,
                        }
                        .dto(id.clone(), None)
                    })
                    .collect();
                let next = if rows.next().is_some() {
                    Some(
                        URL_SAFE_NO_PAD.encode(
                            serde_json::to_vec(&("analytics", &i.bucket, &results[99].id))
                                .map_err(internal)?,
                        ),
                    )
                } else {
                    None
                };
                Ok(S3Response::new(ListBucketAnalyticsConfigurationsOutput {
                    analytics_configuration_list: Some(results),
                    continuation_token: i.continuation_token,
                    is_truncated: Some(next.is_some()),
                    next_continuation_token: next,
                }))
            })
        })
        .await
    }

    async fn get_bucket_abac(
        &self,
        r: S3Request<GetBucketAbacInput>,
    ) -> S3Result<S3Response<GetBucketAbacOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let value = if c.features.governance.abac {
                    "Enabled"
                } else {
                    "Disabled"
                };
                Ok(S3Response::new(GetBucketAbacOutput {
                    abac_status: Some(AbacStatus {
                        status: Some(BucketAbacStatus::from_static(value)),
                    }),
                }))
            })
        })
        .await
    }
    async fn put_bucket_abac(
        &self,
        r: S3Request<PutBucketAbacInput>,
    ) -> S3Result<S3Response<PutBucketAbacOutput>> {
        config_xml::verify(&r, "AbacStatus")?;
        let enabled = match r.input.abac_status.status.as_ref().map(|s| s.as_str()) {
            Some("Enabled") => true,
            Some("Disabled") => false,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                if enabled {
                    controls::unique_keys(&wire_tags(&c.features.tags))?
                } else if let Some((b, policy)) = &c.features.governance.policy
                    && policy::uses_bucket_tags(b, policy)?
                {
                    return Err(s3_error!(InvalidRequest));
                }
                c.features.governance.abac = enabled;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn put_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<PutBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketIntelligentTieringConfigurationOutput>> {
        config_xml::verify(&r, "IntelligentTieringConfiguration")?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                tiering::configure(
                    c,
                    i.id.clone(),
                    Some(i.intelligent_tiering_configuration.clone()),
                )
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<GetBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketIntelligentTieringConfigurationOutput>> {
        let i = r.input;
        let config = self
            .task(move |l| {
                l.bucket(&i.bucket, false, |c| {
                    c.features
                        .rule
                        .as_ref()
                        .filter(|v| v.id == i.id)
                        .map(|r| Some(r.output()))
                        .ok_or_else(controls::missing_config)
                })
            })
            .await?;
        Ok(S3Response::new(
            GetBucketIntelligentTieringConfigurationOutput {
                intelligent_tiering_configuration: config,
            },
        ))
    }
    async fn list_bucket_intelligent_tiering_configurations(
        &self,
        r: S3Request<ListBucketIntelligentTieringConfigurationsInput>,
    ) -> S3Result<S3Response<ListBucketIntelligentTieringConfigurationsOutput>> {
        let i = r.input;
        if i.continuation_token.is_some() {
            return Err(s3_error!(InvalidArgument));
        }
        let config = self
            .task(move |l| {
                l.bucket(&i.bucket, false, |c| {
                    Ok(c.features.rule.as_ref().map(tiering::Rule::output))
                })
            })
            .await?;
        Ok(S3Response::new(
            ListBucketIntelligentTieringConfigurationsOutput {
                intelligent_tiering_configuration_list: config.map(|v| vec![v]),
                is_truncated: Some(false),
                ..Default::default()
            },
        ))
    }
    async fn delete_bucket_intelligent_tiering_configuration(
        &self,
        r: S3Request<DeleteBucketIntelligentTieringConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketIntelligentTieringConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| l.update(&i.bucket, |c| tiering::configure(c, i.id.clone(), None)))
            .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn restore_object(
        &self,
        r: S3Request<RestoreObjectInput>,
    ) -> S3Result<S3Response<RestoreObjectOutput>> {
        config_xml::verify(&r, "RestoreRequest")?;
        let b = r.input.bucket.clone();
        self.task(move |l| l.update(&b, |c| tiering::restore(c, r.input.clone())))
            .await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn create_bucket_metadata_configuration(
        &self,
        r: S3Request<CreateBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<CreateBucketMetadataConfigurationOutput>> {
        config_xml::verify(&r, "MetadataConfiguration")?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Create(
                    r.input.metadata_configuration.clone(),
                ))
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn create_bucket_metadata_table_configuration(
        &self,
        r: S3Request<CreateBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<CreateBucketMetadataTableConfigurationOutput>> {
        config_xml::verify(&r, "MetadataTableConfiguration")?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Legacy(
                    r.input.metadata_table_configuration.clone(),
                ))
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_metadata_configuration(
        &self,
        r: S3Request<GetBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetadataConfigurationOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                metadata::render(&r.input.bucket, c.metadata_config(false)?.clone())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_bucket_metadata_table_configuration(
        &self,
        r: S3Request<GetBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketMetadataTableConfigurationOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                metadata::render_legacy(&r.input.bucket, c.metadata_config(true)?.clone())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn delete_bucket_metadata_configuration(
        &self,
        r: S3Request<DeleteBucketMetadataConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetadataConfigurationOutput>> {
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Delete { legacy: false })
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn delete_bucket_metadata_table_configuration(
        &self,
        r: S3Request<DeleteBucketMetadataTableConfigurationInput>,
    ) -> S3Result<S3Response<DeleteBucketMetadataTableConfigurationOutput>> {
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Delete { legacy: true })
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_inventory_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataInventoryTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataInventoryTableConfigurationOutput>> {
        config_xml::verify(&r, "InventoryTableConfiguration")?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Inventory(
                    r.input.inventory_table_configuration.clone(),
                ))
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_annotation_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataAnnotationTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataAnnotationTableConfigurationOutput>> {
        config_xml::verify(&r, "AnnotationTableConfiguration")?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Annotation(
                    r.input.annotation_table_configuration.clone(),
                ))
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn update_bucket_metadata_journal_table_configuration(
        &self,
        r: S3Request<UpdateBucketMetadataJournalTableConfigurationInput>,
    ) -> S3Result<S3Response<UpdateBucketMetadataJournalTableConfigurationOutput>> {
        config_xml::verify(&r, "JournalTableConfiguration")?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.change_metadata(metadata::Change::Journal(
                    r.input.journal_table_configuration.clone(),
                ))
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn put_bucket_replication(
        &self,
        r: S3Request<PutBucketReplicationInput>,
    ) -> S3Result<S3Response<PutBucketReplicationOutput>> {
        config_xml::verify(&r, "ReplicationConfiguration")?;
        let i = r.input;
        if i.token.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        replication::validate(&i.replication_configuration)?;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if !c.features.versioned || c.features.suspended {
                    return Err(s3_error!(InvalidRequest));
                }
                c.features.governance.replication = Some(i.replication_configuration.clone());
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn get_bucket_replication(
        &self,
        r: S3Request<GetBucketReplicationInput>,
    ) -> S3Result<S3Response<GetBucketReplicationOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let config = c
                    .features
                    .governance
                    .replication
                    .take()
                    .ok_or_else(|| s3_error!(ReplicationConfigurationNotFoundError))?;
                replication::validate(&config)?;
                Ok(S3Response::new(GetBucketReplicationOutput {
                    replication_configuration: Some(config),
                }))
            })
        })
        .await
    }
    async fn delete_bucket_replication(
        &self,
        r: S3Request<DeleteBucketReplicationInput>,
    ) -> S3Result<S3Response<DeleteBucketReplicationOutput>> {
        self.change_settings(r.input.bucket, |p| p.replication = None)
            .await
    }
    async fn put_bucket_policy(
        &self,
        r: S3Request<PutBucketPolicyInput>,
    ) -> S3Result<S3Response<PutBucketPolicyOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                let tags = c
                    .features
                    .governance
                    .abac
                    .then(|| wire_tags(&c.features.tags));
                policy::stripe_policy(&i.bucket, &i.policy, None, tags.as_deref())?;
                // As in S3, BlockPublicPolicy refuses a policy that opens the bucket.
                let block = c.features.governance.public.as_ref();
                if block.is_some_and(|b| b.block_public_policy == Some(true))
                    && policy::grants_read(&i.bucket, &i.policy)?
                {
                    return Err(s3_error!(AccessDenied));
                }
                c.features.governance.policy = Some((i.bucket.clone(), i.policy.clone()));
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn get_bucket_policy(
        &self,
        r: S3Request<GetBucketPolicyInput>,
    ) -> S3Result<S3Response<GetBucketPolicyOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let (_, doc) = c
                    .features
                    .governance
                    .policy
                    .take()
                    .ok_or_else(|| s3_error!(NoSuchBucketPolicy))?;
                Ok(S3Response::new(GetBucketPolicyOutput { policy: Some(doc) }))
            })
        })
        .await
    }
    async fn delete_bucket_policy(
        &self,
        r: S3Request<DeleteBucketPolicyInput>,
    ) -> S3Result<S3Response<DeleteBucketPolicyOutput>> {
        self.change_settings(r.input.bucket, |p| p.policy = None)
            .await
    }
    async fn get_bucket_policy_status(
        &self,
        r: S3Request<GetBucketPolicyStatusInput>,
    ) -> S3Result<S3Response<GetBucketPolicyStatusOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let public = match &c.features.governance.policy {
                    Some((bucket, doc)) => policy::grants_read(bucket, doc)?,
                    None => false,
                };
                Ok(S3Response::new(GetBucketPolicyStatusOutput {
                    policy_status: Some(PolicyStatus {
                        is_public: Some(public),
                    }),
                }))
            })
        })
        .await
    }

    async fn get_bucket_ownership_controls(
        &self,
        r: S3Request<GetBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<GetBucketOwnershipControlsOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let mode = c
                    .features
                    .governance
                    .ownership
                    .take()
                    .ok_or_else(|| s3_error!(OwnershipControlsNotFoundError))?;
                Ok(S3Response::new(GetBucketOwnershipControlsOutput {
                    ownership_controls: Some(OwnershipControls {
                        rules: vec![OwnershipControlsRule {
                            object_ownership: controls::ownership(mode.into())?.into(),
                        }],
                    }),
                }))
            })
        })
        .await
    }
    async fn put_bucket_ownership_controls(
        &self,
        r: S3Request<PutBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<PutBucketOwnershipControlsOutput>> {
        verify_xml(&r)?;
        let mut rules = r.input.ownership_controls.rules;
        if rules.len() != 1 {
            return Err(s3_error!(InvalidArgument));
        }
        let owner = controls::ownership(rules.remove(0).object_ownership)?;
        self.change_settings(r.input.bucket, move |p| p.ownership = Some(owner.clone()))
            .await
    }
    async fn delete_bucket_ownership_controls(
        &self,
        r: S3Request<DeleteBucketOwnershipControlsInput>,
    ) -> S3Result<S3Response<DeleteBucketOwnershipControlsOutput>> {
        self.change_settings(r.input.bucket, |p| p.ownership = None)
            .await
    }
    async fn get_public_access_block(
        &self,
        r: S3Request<GetPublicAccessBlockInput>,
    ) -> S3Result<S3Response<GetPublicAccessBlockOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                let block = c.features.governance.public.take().ok_or_else(|| {
                    let mut e = S3Error::new(s3s::S3ErrorCode::Custom(
                        "NoSuchPublicAccessBlockConfiguration".into(),
                    ));
                    e.set_status_code(hyper::StatusCode::NOT_FOUND);
                    e
                })?;
                Ok(S3Response::new(GetPublicAccessBlockOutput {
                    public_access_block_configuration: Some(block),
                }))
            })
        })
        .await
    }
    async fn put_public_access_block(
        &self,
        r: S3Request<PutPublicAccessBlockInput>,
    ) -> S3Result<S3Response<PutPublicAccessBlockOutput>> {
        verify_xml(&r)?;
        let v = r.input.public_access_block_configuration;
        if [
            v.block_public_acls,
            v.ignore_public_acls,
            v.block_public_policy,
            v.restrict_public_buckets,
        ]
        .iter()
        .any(Option::is_none)
        {
            return Err(s3_error!(InvalidArgument));
        }
        self.change_settings(r.input.bucket, move |p| p.public = Some(v.clone()))
            .await
    }
    async fn delete_public_access_block(
        &self,
        r: S3Request<DeletePublicAccessBlockInput>,
    ) -> S3Result<S3Response<DeletePublicAccessBlockOutput>> {
        self.change_settings(r.input.bucket, |p| p.public = None)
            .await
    }
    async fn get_bucket_acl(
        &self,
        r: S3Request<GetBucketAclInput>,
    ) -> S3Result<S3Response<GetBucketAclOutput>> {
        let (owner, grants) = self.read_acl(r.input.bucket, None).await?;
        Ok(S3Response::new(GetBucketAclOutput {
            owner: Some(owner),
            grants: Some(grants),
        }))
    }
    async fn get_object_acl(
        &self,
        r: S3Request<GetObjectAclInput>,
    ) -> S3Result<S3Response<GetObjectAclOutput>> {
        let i = r.input;
        let (owner, grants) = self.read_acl(i.bucket, Some((i.key, i.version_id))).await?;
        Ok(S3Response::new(GetObjectAclOutput {
            owner: Some(owner),
            grants: Some(grants),
            ..Default::default()
        }))
    }
    async fn put_bucket_acl(
        &self,
        r: S3Request<PutBucketAclInput>,
    ) -> S3Result<S3Response<PutBucketAclOutput>> {
        private_acl::verify(&r)?;
        let i = r.input;
        self.write_acl(
            i.bucket,
            None,
            i.acl.map(|a| a.as_str().to_owned()),
            i.access_control_policy,
        )
        .await
    }
    async fn put_object_acl(
        &self,
        r: S3Request<PutObjectAclInput>,
    ) -> S3Result<S3Response<PutObjectAclOutput>> {
        private_acl::verify(&r)?;
        let i = r.input;
        self.write_acl(
            i.bucket,
            Some((i.key, i.version_id)),
            i.acl.map(|a| a.as_str().to_owned()),
            i.access_control_policy,
        )
        .await
    }
    async fn put_bucket_request_payment(
        &self,
        r: S3Request<PutBucketRequestPaymentInput>,
    ) -> S3Result<S3Response<PutBucketRequestPaymentOutput>> {
        config_xml::verify(&r, "RequestPaymentConfiguration")?;
        match r.input.request_payment_configuration.payer.as_str() {
            "BucketOwner" => {
                self.task(move |l| {
                    l.bucket(&r.input.bucket, false, |_| {
                        Ok(S3Response::new(Default::default()))
                    })
                })
                .await
            }
            "Requester" => Err(s3_error!(NotImplemented)),
            _ => Err(s3_error!(InvalidArgument)),
        }
    }
    async fn get_bucket_request_payment(
        &self,
        r: S3Request<GetBucketRequestPaymentInput>,
    ) -> S3Result<S3Response<GetBucketRequestPaymentOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |_| {
                Ok(S3Response::new(GetBucketRequestPaymentOutput {
                    payer: Some(Payer::from_static("BucketOwner")),
                }))
            })
        })
        .await
    }
    async fn put_bucket_accelerate_configuration(
        &self,
        r: S3Request<PutBucketAccelerateConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketAccelerateConfigurationOutput>> {
        config_xml::verify(&r, "AccelerateConfiguration")?;
        match r
            .input
            .accelerate_configuration
            .status
            .as_ref()
            .map(|v| v.as_str())
        {
            Some("Suspended") => {
                self.change_settings(r.input.bucket, |p| p.suspended = true)
                    .await
            }
            Some("Enabled") => Err(s3_error!(NotImplemented)),
            _ => Err(s3_error!(InvalidArgument)),
        }
    }
    async fn get_bucket_accelerate_configuration(
        &self,
        r: S3Request<GetBucketAccelerateConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketAccelerateConfigurationOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |c| {
                Ok(S3Response::new(GetBucketAccelerateConfigurationOutput {
                    status: c
                        .features
                        .governance
                        .suspended
                        .then(|| BucketAccelerateStatus::from_static("Suspended")),
                    ..Default::default()
                }))
            })
        })
        .await
    }

    async fn get_bucket_cors(
        &self,
        r: S3Request<GetBucketCorsInput>,
    ) -> S3Result<S3Response<GetBucketCorsOutput>> {
        let rules = crate::store::cors::Rules::rules(self, r.input.bucket).await?;
        Ok(S3Response::new(GetBucketCorsOutput {
            cors_rules: Some(rules),
        }))
    }
    async fn put_bucket_cors(
        &self,
        r: S3Request<PutBucketCorsInput>,
    ) -> S3Result<S3Response<PutBucketCorsOutput>> {
        let (bucket, rules) = crate::store::cors::validated(r)?;
        self.task(move |l| {
            l.update(&bucket, |c| {
                c.cors_rules = Some(rules.clone());
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn delete_bucket_cors(
        &self,
        r: S3Request<DeleteBucketCorsInput>,
    ) -> S3Result<S3Response<DeleteBucketCorsOutput>> {
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.cors_rules = None;
                Ok(S3Response::new(Default::default()))
            })
        })
        .await
    }
    async fn create_bucket(
        &self,
        r: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        reject_features(&r.headers)?;
        let directory = directory::requested(&r.input)?;
        if r.input
            .create_bucket_configuration
            .as_ref()
            .is_some_and(|cfg| cfg.tags.is_some() || cfg.location_constraint.is_some())
        {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let name = bucket_file(&r.input.bucket)?;
            let _lock = l.gate.lock().map_err(internal)?;
            let (rev, mut index): (i64, BTreeSet<String>) =
                l.revision("buckets").map_err(internal)?;
            if !index.insert(r.input.bucket) {
                return Err(s3_error!(BucketAlreadyOwnedByYou));
            }
            let mut catalog = l.create_catalog().map_err(internal)?;
            if directory {
                catalog.features.directory = Some(now());
            } else {
                catalog.features.customer_keys =
                    minio_compat() && std::env::var("CUTIE_NEW_BUCKET_SSE_C").as_deref() == Ok("1");
            }
            catalog.features.governance.ownership = r
                .input
                .object_ownership
                .map(controls::ownership)
                .transpose()?;
            if r.input.object_lock_enabled_for_bucket == Some(true) {
                catalog.features.locked = true;
                catalog.features.versioned = true;
            }
            l.publish(&name, &mut catalog, &index, rev)
                .map_err(consensus::conflict)?;
            Ok(S3Response::new(CreateBucketOutput::default()))
        })
        .await
    }
    async fn head_bucket(
        &self,
        r: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        self.task(move |l| {
            l.bucket(&r.input.bucket, false, |_| {
                Ok(S3Response::new(HeadBucketOutput::default()))
            })
        })
        .await
    }
    async fn list_buckets(
        &self,
        r: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let i = r.input;
        if i.max_buckets.is_some() || i.continuation_token.is_some() || i.bucket_region.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let index: BTreeSet<String> = l.load("buckets").map_err(internal)?;
            let mut filtered = Vec::new();
            for b in index {
                let (general, created) = l.bucket(&b, false, |c| {
                    Ok((c.features.directory.is_none(), c.created))
                })?;
                if general {
                    filtered.push((b, created));
                }
            }
            let buckets = filtered
                .into_iter()
                .filter(|(b, _)| b.starts_with(i.prefix.as_deref().unwrap_or("")))
                .map(|(b, created)| Bucket {
                    name: Some(b),
                    creation_date: (created != 0).then(|| time(created as i64)),
                    ..Default::default()
                })
                .collect();
            Ok(S3Response::new(ListBucketsOutput {
                buckets: Some(buckets),
                ..Default::default()
            }))
        })
        .await
    }
    async fn delete_bucket(
        &self,
        r: S3Request<DeleteBucketInput>,
    ) -> S3Result<S3Response<DeleteBucketOutput>> {
        self.task(move |l| {
            l.remove_bucket(&r.input.bucket)?;
            Ok(S3Response::new(DeleteBucketOutput::default()))
        })
        .await
    }
    async fn put_object(
        &self,
        mut r: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        Fields::put(&mut r)?;
        let auto_archive = r
            .input
            .storage_class
            .as_ref()
            .is_some_and(|v| v.as_str() == crate::store::tiering::CLASS);
        if auto_archive {
            if r.headers.get_all("x-amz-storage-class").iter().count() != 1 {
                return Err(s3_error!(InvalidArgument));
            }
            r.headers.remove("x-amz-storage-class");
            r.input.storage_class = None;
        }
        reject_features(&r.headers)?;
        let customer = customer!(r.input);
        let mut protection = customer::Protection::parse(&r, customer)?;
        if auto_archive && !protection.is_default() {
            return Err(s3_error!(NotImplemented));
        }
        // The shared receiver knows AES256 only. The key is applied here.
        r.input.server_side_encryption = None;
        r.input.ssekms_key_id = None;
        let encoding = representation::encoding(
            r.input.content_encoding.take(),
            r.trailing_headers.is_some(),
        )?;
        let bucket = r.input.bucket.clone();
        let (generation, default) = self
            .task({
                let sealed = protection.customer.is_some();
                move |l| {
                    l.bucket(&bucket, false, |c| {
                        if sealed {
                            c.admits_customer()?;
                        }
                        Ok((c.generation.clone(), c.features.kms.clone()))
                    })
                }
            })
            .await?;
        protection.complete(default)?;
        let body_key = customer::body_key(protection.wrap())?;
        let target = customer::Sealed {
            engine: self,
            key: body_key.as_ref(),
        };
        let (mut i, data, etag) = admitted_body(&target, r, self.put_limit, true).await?;
        i.content_encoding = encoding;
        let info = info!(i);
        let headers = headers!(i);
        self.task(move |l| {
            let staged = l.prepare(
                data,
                etag.clone(),
                i.checksum_crc32.clone(),
                i.checksum_sha256.clone(),
                body_key.as_ref(),
            )?;
            if staged.thin {
                l.note_thin(&staged.part.id, &i.bucket, &i.key, None);
            }
            let result = l.update(&i.bucket, |c| {
                if c.generation != generation {
                    return Err(s3_error!(NoSuchBucket));
                }
                if protection.customer.is_some() {
                    c.admits_customer()?;
                }
                check_write(c, &i.key, i.if_match.clone(), i.if_none_match.clone())?;
                let mut entry = Entry {
                    info: info.clone(),
                    headers: headers.clone(),
                    etag: etag.clone(),
                    updated: now(),
                    parts: vec![staged.part.clone()],
                };
                c.records.extend(staged.record.clone());
                if auto_archive {
                    entry.enroll(c)?
                }
                let expiration = entry.expiration(c, &i.key)?;
                let version_id = publish(c, i.key.clone(), entry, Some("ObjectCreated:Put"))?;
                Ok(S3Response::new(PutObjectOutput {
                    expiration,
                    version_id: write_version(version_id),
                    e_tag: Some(ETag::Strong(etag.clone())),
                    server_side_encryption: protection.sse(),
                    ssekms_key_id: protection.kms.clone(),
                    sse_customer_algorithm: protection.algorithm(),
                    sse_customer_key_md5: protection.digest(),
                    checksum_crc32: i.checksum_crc32.clone(),
                    checksum_crc32c: i.checksum_crc32c.clone(),
                    checksum_crc64nvme: i.checksum_crc64nvme.clone(),
                    checksum_sha256: i.checksum_sha256.clone(),
                    ..Default::default()
                }))
            })?;
            staged.run.settle();
            Ok(result)
        })
        .await
    }
    async fn get_object(
        &self,
        r: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        let (b, k) = (r.input.bucket.clone(), r.input.key.clone());
        if let Some(result) = part::response::receive_for(None, Some(self), &r).await? {
            return Ok(result);
        }
        let pin = self.stream_pin().await?;
        let (mut output, e, span, customer) = fetch!(self, r, GetObjectOutput);
        self.refresh(b, k, &e).await?;
        let key = customer.map(|(key, _)| key);
        let body = self.layout.clone().stream(e, pin, span, key);
        output.body = Some(body.ready().await?);
        Ok(S3Response::new(output))
    }
    async fn head_object(
        &self,
        r: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let (mut output, e, _, _) = fetch!(self, r, HeadObjectOutput);
        output.archive_status = e
            .info
            .archived()
            .then(|| ArchiveStatus::from_static("ARCHIVE_ACCESS"));
        Ok(S3Response::new(output))
    }
    async fn delete_object(
        &self,
        mut r: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        representation::unique(&r.headers)?;
        r.headers.remove("x-amz-bypass-governance-retention");
        reject_features(&r.headers)?;
        let i = r.input;
        if i.if_match_size.is_some() || i.if_match_last_modified_time.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let bypass = i.bypass_governance_retention == Some(true);
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                remove(c, &i.key, i.version_id.clone(), i.if_match.clone(), bypass)
                    .map(S3Response::new)
            })
        })
        .await
    }
    async fn list_objects_v2(
        &self,
        r: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        let i = r.input;
        list_attributes(i.optional_object_attributes.as_ref())?;
        let owner = i.fetch_owner.unwrap_or(false).then(|| self.layout.acl().0);
        let encode = list_encoder(i.encoding_type.as_ref())?;
        let max = i.max_keys.unwrap_or(1000).min(1000);
        if max < 0 {
            return Err(s3_error!(InvalidArgument));
        }
        let after = match &i.continuation_token {
            Some(t) => String::from_utf8(
                URL_SAFE_NO_PAD
                    .decode(t)
                    .map_err(|_| s3_error!(InvalidArgument))?,
            )
            .map_err(|_| s3_error!(InvalidArgument))?,
            None => i.start_after.clone().unwrap_or_default(),
        };
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let mut contents = Vec::new();
                let mut groups = Vec::new();
                let prefix = i.prefix.as_deref().unwrap_or("");
                let mut last = String::new();
                let mut next = None;
                let mut at = if after.as_str() < prefix {
                    table::Cursor::at(prefix)
                } else {
                    table::Cursor::after(&after)
                };
                while max > 0
                    && let Some((k, e)) = c.objects.next(&at)?
                    && k.starts_with(prefix)
                {
                    at = table::Cursor::after(k);
                    let group = i
                        .delimiter
                        .as_deref()
                        .filter(|d| !d.is_empty())
                        .and_then(|d| {
                            k[prefix.len()..]
                                .find(d)
                                .map(|n| &k[..prefix.len() + n + d.len()])
                        });
                    if let Some(g) = group {
                        at = table::Cursor::beyond(g);
                    }
                    if group.is_some_and(|g| g == last || g <= after.as_str()) {
                        continue;
                    }
                    if contents.len() + groups.len() >= max as usize {
                        next = Some(URL_SAFE_NO_PAD.encode(&last));
                        break;
                    }
                    if let Some(g) = group {
                        last = g.into();
                        groups.push(CommonPrefix {
                            prefix: Some(encode(g)),
                        });
                        continue;
                    }
                    last = k.clone();
                    contents.push(Object {
                        owner: owner.clone(),
                        key: Some(encode(k)),
                        e_tag: Some(ETag::Strong(e.etag.clone())),
                        last_modified: Some(e.modified()),
                        size: Some(e.len() as i64),
                        storage_class: Some(ObjectStorageClass::from(e.class().to_owned())),
                        ..Default::default()
                    });
                }
                Ok(S3Response::new(ListObjectsV2Output {
                    name: Some(i.bucket.clone()),
                    prefix: i.prefix.as_deref().map(encode),
                    max_keys: Some(max),
                    key_count: Some((contents.len() + groups.len()) as i32),
                    common_prefixes: Some(groups),
                    delimiter: i.delimiter.as_deref().filter(|d| !d.is_empty()).map(encode),
                    start_after: i.start_after.as_deref().map(encode),
                    is_truncated: Some(next.is_some()),
                    continuation_token: i.continuation_token,
                    next_continuation_token: next,
                    encoding_type: i.encoding_type,
                    contents: Some(contents),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn create_multipart_upload(
        &self,
        mut r: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        let owner = governance::principal(&r)?;
        Fields::initiate(&mut r)?;
        reject_features(&r.headers)?;
        let customer = customer!(r.input);
        let asked = customer::Protection::parse(&r, customer)?;
        let i = r.input;
        let algorithm = i.checksum_algorithm.as_ref().map(|a| a.as_str().to_owned());
        if !matches!(algorithm.as_deref(), None | Some("CRC32" | "SHA256"))
            || i.checksum_type
                .as_ref()
                .is_some_and(|t| t.as_str() != "COMPOSITE")
        {
            return Err(s3_error!(NotImplemented));
        }
        let info = info!(i);
        let headers = headers!(i);
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                governance::check_put(c, &i.key, &info)?;
                info.check(c)?;
                let id = id().map_err(internal)?;
                let mut protection = asked.clone();
                protection.complete(c.features.kms.clone())?;
                let lock = match protection.key() {
                    Some(key) => {
                        c.admits_customer()?;
                        Some(l.upload_lock(&id, key).map_err(internal)?)
                    }
                    None => None,
                };
                c.uploads.insert(
                    id.clone(),
                    Upload {
                        owner: owner.clone(),
                        created: now(),
                        info: info.clone(),
                        key: i.key.clone(),
                        headers: headers.clone(),
                        algorithm: algorithm.clone(),
                        parts: Default::default(),
                        external: l.raft.is_some(),
                        customer: lock,
                        kms: protection.kms.clone(),
                    },
                );
                Ok(S3Response::new(CreateMultipartUploadOutput {
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key.clone()),
                    upload_id: Some(id),
                    server_side_encryption: protection.sse(),
                    ssekms_key_id: protection.kms.clone(),
                    sse_customer_algorithm: protection.algorithm(),
                    sse_customer_key_md5: protection.digest(),
                    checksum_algorithm: i.checksum_algorithm.clone(),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn upload_part(
        &self,
        mut r: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        let owner = governance::principal(&r)?;
        reject_features(&r.headers)?;
        let customer = customer!(r.input);
        let mut protection = customer::Protection::parse(&r, customer)?;
        let number = r.input.part_number;
        if !(1..=10000).contains(&number) {
            return Err(s3_error!(InvalidArgument));
        }
        let upload = r.input.upload_id.clone();
        let mut input = PutObjectInput::builder()
            .bucket(r.input.bucket.clone())
            .key(r.input.key.clone())
            .build()
            .map_err(internal)?;
        let mut req = r.map_input(|p| {
            input.body = p.body;
            input.content_length = p.content_length;
            input.content_md5 = p.content_md5;
            input.checksum_crc32 = p.checksum_crc32;
            input.checksum_sha256 = p.checksum_sha256;
            input.checksum_algorithm = p.checksum_algorithm;
            input.checksum_crc32c = p.checksum_crc32c;
            input.checksum_crc64nvme = p.checksum_crc64nvme;
            input
        });
        Fields::put(&mut req)?;
        let initial = owner.clone();
        let (bucket, key, session) = (
            req.input.bucket.clone(),
            req.input.key.clone(),
            upload.clone(),
        );
        let sent = protection.key().cloned();
        let default = self
            .task(move |l| {
                l.bucket(&bucket, false, |c| {
                    let u = c
                        .uploads
                        .get(&session)
                        .filter(|u| u.key == key && u.visible(&initial))
                        .ok_or_else(|| s3_error!(NoSuchUpload))?;
                    l.check_upload(&session, u, sent.as_ref())?;
                    Ok(u.kms.clone())
                })
            })
            .await?;
        protection.follow(default)?;
        let body_key = customer::body_key(protection.wrap())?;
        let target = customer::Sealed {
            engine: self,
            key: body_key.as_ref(),
        };
        let (i, data, etag) = admitted_body(&target, req, self.part_limit, false).await?;
        if i.checksum_crc32c.is_some() || i.checksum_crc64nvme.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            let staged = l.prepare(
                data,
                etag.clone(),
                i.checksum_crc32.clone(),
                i.checksum_sha256.clone(),
                body_key.as_ref(),
            )?;
            let part = &staged.part;
            l.put_part(&i.bucket, &i.key, &upload, number, &staged, |c| {
                governance::check(c, &i.key, "s3:PutObject")?;
                let u = c
                    .uploads
                    .get(&upload)
                    .filter(|u| u.key == i.key && u.visible(&owner))
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                l.check_upload(&upload, u, protection.key())?;
                if matches!(u.algorithm.as_deref(), Some("CRC32")) && part.crc.is_none()
                    || matches!(u.algorithm.as_deref(), Some("SHA256")) && part.sha.is_none()
                {
                    return Err(s3_error!(InvalidRequest));
                }
                Ok(())
            })?;
            Ok(S3Response::new(UploadPartOutput {
                e_tag: Some(ETag::Strong(etag)),
                server_side_encryption: protection.sse(),
                ssekms_key_id: protection.kms.clone(),
                sse_customer_algorithm: protection.algorithm(),
                sse_customer_key_md5: protection.digest(),
                checksum_crc32: i.checksum_crc32,
                checksum_sha256: i.checksum_sha256,
                ..Default::default()
            }))
        })
        .await
    }
    async fn abort_multipart_upload(
        &self,
        r: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let owner = governance::principal(&r)?;
        let i = r.input;
        if i.if_match_initiated_time.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                governance::check(c, &i.key, "s3:AbortMultipartUpload")?;
                c.uploads
                    .remove(&i.upload_id)
                    .filter(|u| u.key == i.key && u.visible(&owner))
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                Ok(S3Response::new(AbortMultipartUploadOutput::default()))
            })
        })
        .await
    }
    async fn list_parts(
        &self,
        r: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        let owner = governance::principal(&r)?;
        let i = r.input;
        let after = i.part_number_marker.unwrap_or(0);
        let max = i.max_parts.unwrap_or(1000).min(1000);
        if after < 0 || max < 1 {
            return Err(s3_error!(InvalidArgument));
        }
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                governance::check(c, &i.key, "s3:ListMultipartUploadParts")?;
                let u = c
                    .uploads
                    .get(&i.upload_id)
                    .filter(|u| u.key == i.key && u.visible(&owner))
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                let staged = l.parts(&i.upload_id, u).map_err(internal)?;
                let mut entries = staged.iter().filter(|(n, _)| **n > after);
                let parts: Vec<_> = entries
                    .by_ref()
                    .take(max as usize)
                    .map(|(n, p)| Part {
                        part_number: Some(*n),
                        e_tag: Some(ETag::Strong(p.etag.clone())),
                        size: Some(p.size as i64),
                        checksum_crc32: p.crc.clone(),
                        checksum_sha256: p.sha.clone(),
                        ..Default::default()
                    })
                    .collect();
                let more = entries.next().is_some();
                let next = parts.last().and_then(|p| p.part_number).filter(|_| more);
                Ok(S3Response::new(ListPartsOutput {
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key),
                    upload_id: Some(i.upload_id),
                    is_truncated: Some(more),
                    next_part_number_marker: next,
                    max_parts: Some(max),
                    parts: Some(parts),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn complete_multipart_upload(
        &self,
        r: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        let owner = governance::principal(&r)?;
        reject_features(&r.headers)?;
        if r.headers
            .keys()
            .any(|h| h.as_str().starts_with("x-amz-checksum-"))
        {
            return Err(s3_error!(NotImplemented));
        }
        let mut i = r.input;
        let customer = customer!(i);
        let requested = i
            .multipart_upload
            .and_then(|m| m.parts)
            .filter(|p| !p.is_empty() && p.len() <= 10000)
            .ok_or_else(|| s3_error!(InvalidPart))?;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                check_write(c, &i.key, i.if_match.clone(), i.if_none_match.clone())?;
                let mut u = c
                    .uploads
                    .remove(&i.upload_id)
                    .filter(|u| u.key == i.key && u.visible(&owner))
                    .ok_or_else(|| s3_error!(NoSuchUpload))?;
                // The parts carry their own keys, so completion needs none.
                if let Some((key, _)) = &customer {
                    l.check_upload(&i.upload_id, &u, Some(key))?;
                }
                let kms = u.kms.clone();
                let sse = match (&u.customer, &kms) {
                    (Some(_), _) => None,
                    (None, Some(_)) => Some(ServerSideEncryption::from_static("aws:kms")),
                    (None, None) => aes(),
                };
                u.parts = l.parts(&i.upload_id, &u).map_err(internal)?;
                u.info.upload = Some(i.upload_id.clone());
                let mut parts = vec![];
                let mut md5 = Md5::new();
                let mut previous = 0;
                for (index, p) in requested.iter().enumerate() {
                    let n = p.part_number.ok_or_else(|| s3_error!(InvalidPart))?;
                    if n <= previous || u.algorithm.is_some() && n != index as i32 + 1 {
                        return Err(s3_error!(InvalidPartOrder));
                    }
                    previous = n;
                    let part = u.parts.remove(&n).ok_or_else(|| s3_error!(InvalidPart))?;
                    if p.e_tag.as_ref() != Some(&ETag::Strong(part.etag.clone()))
                        || p.checksum_crc32.is_some() && p.checksum_crc32 != part.crc
                        || p.checksum_sha256.is_some() && p.checksum_sha256 != part.sha
                    {
                        return Err(s3_error!(InvalidPart));
                    }
                    if p.checksum_crc32c.is_some()
                        || p.checksum_crc64nvme.is_some()
                        || p.checksum_sha1.is_some()
                        || p.checksum_md5.is_some()
                        || p.checksum_sha512.is_some()
                        || p.checksum_xxhash128.is_some()
                        || p.checksum_xxhash3.is_some()
                        || p.checksum_xxhash64.is_some()
                    {
                        return Err(s3_error!(NotImplemented));
                    }
                    if index + 1 < requested.len() && part.size < 5 * 1024 * 1024 {
                        return Err(s3_error!(EntityTooSmall));
                    }
                    md5.update(multipart::part_digest(&part.etag)?);
                    u.info.numbers.push(n);
                    parts.push(part);
                }
                let etag = format!("{:x}-{}", md5.finalize(), parts.len());
                let entry = Entry {
                    info: u.info,
                    headers: u.headers,
                    updated: now(),
                    etag: etag.clone(),
                    parts,
                };
                if i.mpu_object_size.is_some_and(|n| n != entry.len() as i64) {
                    return Err(s3_error!(InvalidArgument));
                }
                let version_id = publish(
                    c,
                    i.key.clone(),
                    entry,
                    Some("ObjectCreated:CompleteMultipartUpload"),
                )?;
                Ok(S3Response::new(CompleteMultipartUploadOutput {
                    version_id: write_version(version_id),
                    bucket: Some(i.bucket.clone()),
                    key: Some(i.key.clone()),
                    e_tag: Some(ETag::Strong(etag)),
                    server_side_encryption: sse,
                    ssekms_key_id: kms,
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn get_bucket_location(
        &self,
        r: S3Request<GetBucketLocationInput>,
    ) -> S3Result<S3Response<GetBucketLocationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let _ = c;
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_bucket_versioning(
        &self,
        r: S3Request<GetBucketVersioningInput>,
    ) -> S3Result<S3Response<GetBucketVersioningOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                Ok(GetBucketVersioningOutput {
                    status: c.features.versioned.then(|| {
                        BucketVersioningStatus::from_static(if c.features.suspended {
                            "Suspended"
                        } else {
                            "Enabled"
                        })
                    }),
                    ..Default::default()
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_bucket_versioning(
        &self,
        r: S3Request<PutBucketVersioningInput>,
    ) -> S3Result<S3Response<PutBucketVersioningOutput>> {
        config_xml::verify(&r, "VersioningConfiguration")?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if c.features.directory.is_some() {
                    return Err(s3_error!(InvalidBucketState));
                }
                let v = i.versioning_configuration.clone();
                if i.mfa.is_some()
                    || v.mfa_delete
                        .as_ref()
                        .is_some_and(|m| m.as_str() != "Disabled")
                {
                    return Err(s3_error!(NotImplemented));
                }
                let suspend = match v.status.as_ref().map(|s| s.as_str()) {
                    Some("Enabled") => false,
                    Some("Suspended") => true,
                    _ => return Err(s3_error!(MalformedXML)),
                };
                // Both need every write to keep its predecessor.
                if suspend && (c.features.locked || c.features.governance.replication.is_some()) {
                    return Err(s3_error!(InvalidBucketState));
                }
                // KMS keys can be replaced in place, which a version must not allow.
                let managed = |e: &Entry| {
                    let mut parts = e.parts.iter();
                    parts.any(|p| p.material.is_some() && !p.needs_customer())
                };
                if c.features.kms.is_some()
                    || c.objects
                        .all()?
                        .any(|(_, e)| e.info.clock.is_some() || managed(e))
                {
                    return Err(s3_error!(InvalidBucketState));
                }
                if !c.features.versioned {
                    let keys: Vec<_> = c.objects.all()?.map(|(k, _)| k.clone()).collect();
                    for k in keys {
                        if let Some(e) = c.objects.get_mut(&k)? {
                            e.info.version = Some("null".into());
                        }
                    }
                    c.features.versioned = true;
                }
                c.features.suspended = suspend;
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn list_object_versions(
        &self,
        r: S3Request<ListObjectVersionsInput>,
    ) -> S3Result<S3Response<ListObjectVersionsOutput>> {
        let i = r.input;
        self.task(move |l| l.bucket(&i.bucket, false, |c| versions_page(c, &i)))
            .await
            .map(S3Response::new)
    }
    async fn get_object_lock_configuration(
        &self,
        r: S3Request<GetObjectLockConfigurationInput>,
    ) -> S3Result<S3Response<GetObjectLockConfigurationOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                require_lock(c)?;
                Ok(GetObjectLockConfigurationOutput {
                    object_lock_configuration: Some(ObjectLockConfiguration {
                        object_lock_enabled: Some(ObjectLockEnabled::from_static("Enabled")),
                        rule: c
                            .features
                            .defaults
                            .clone()
                            .map(|(m, days, years)| ObjectLockRule {
                                default_retention: Some(DefaultRetention {
                                    mode: Some(m.into()),
                                    days,
                                    years,
                                }),
                            }),
                    }),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_lock_configuration(
        &self,
        r: S3Request<PutObjectLockConfigurationInput>,
    ) -> S3Result<S3Response<PutObjectLockConfigurationOutput>> {
        config_xml::verify(&r, "ObjectLockConfiguration")?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if !c.features.versioned || c.features.suspended {
                    return Err(s3_error!(InvalidBucketState));
                }
                let cfg = <std::option::Option<s3s::dto::ObjectLockConfiguration> as Clone>::clone(
                    &i.object_lock_configuration,
                )
                .ok_or_else(|| s3_error!(InvalidRequest))?;
                if i.token.is_some()
                    || cfg.object_lock_enabled.as_ref().map(|v| v.as_str()) != Some("Enabled")
                {
                    return Err(s3_error!(InvalidRequest));
                }
                c.features.defaults = if let Some(rule) = cfg.rule {
                    let d = rule
                        .default_retention
                        .ok_or_else(|| s3_error!(InvalidRequest))?;
                    if !matches!(
                        (d.days, d.years),
                        (Some(1..=36500), None) | (None, Some(1..=100))
                    ) {
                        return Err(s3_error!(InvalidArgument));
                    }
                    Some((
                        lock_mode(d.mode.ok_or_else(|| s3_error!(InvalidRequest))?.as_str())?,
                        d.days,
                        d.years,
                    ))
                } else {
                    None
                };
                c.features.locked = true;
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_object_legal_hold(
        &self,
        r: S3Request<GetObjectLegalHoldInput>,
    ) -> S3Result<S3Response<GetObjectLegalHoldOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                require_object_lock(c)?;
                governance::check(c, &i.key, "s3:GetObjectLegalHold")?;
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                Ok(GetObjectLegalHoldOutput {
                    legal_hold: Some(ObjectLockLegalHold {
                        status: Some(
                            info.legal()
                                .unwrap_or_else(|| ObjectLockLegalHoldStatus::from_static("OFF")),
                        ),
                    }),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_legal_hold(
        &self,
        r: S3Request<PutObjectLegalHoldInput>,
    ) -> S3Result<S3Response<PutObjectLegalHoldOutput>> {
        config_xml::verify(&r, "LegalHold")?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                require_object_lock(c)?;
                governance::check(c, &i.key, "s3:PutObjectLegalHold")?;
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                info.hold = Some(
                    hold(
                        <std::option::Option<s3s::dto::ObjectLockLegalHold> as Clone>::clone(
                            &i.legal_hold,
                        )
                        .and_then(|h| h.status)
                        .ok_or_else(|| s3_error!(InvalidRequest))?
                        .as_str(),
                    )
                    .map_err(malformed)?,
                );
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_object_retention(
        &self,
        r: S3Request<GetObjectRetentionInput>,
    ) -> S3Result<S3Response<GetObjectRetentionOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                require_object_lock(c)?;
                governance::check(c, &i.key, "s3:GetObjectRetention")?;
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                Ok(GetObjectRetentionOutput {
                    retention: Some(ObjectLockRetention {
                        mode: info.retention.as_ref().map(|r| r.0.clone().into()),
                        retain_until_date: info.date(),
                    }),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_retention(
        &self,
        r: S3Request<PutObjectRetentionInput>,
    ) -> S3Result<S3Response<PutObjectRetentionOutput>> {
        config_xml::verify(&r, "Retention")?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                require_object_lock(c)?;
                governance::check(c, &i.key, "s3:PutObjectRetention")?;
                let bypass = i.bypass_governance_retention == Some(true);
                if bypass {
                    governance::check(c, &i.key, "s3:BypassGovernanceRetention")?;
                }
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                let r = <std::option::Option<s3s::dto::ObjectLockRetention> as Clone>::clone(
                    &i.retention,
                )
                .ok_or_else(|| s3_error!(InvalidRequest))?;
                let next = match (r.mode, r.retain_until_date) {
                    (None, None) => None,
                    (Some(mode), Some(date)) => Some((
                        lock_mode(mode.as_str()).map_err(malformed)?,
                        versions::deadline(date)?,
                    )),
                    _ => return Err(s3_error!(InvalidRequest)),
                };
                if let Some((mode, time)) = &info.retention
                    && *time > versions::now()
                    && next.as_ref().is_none_or(|(m, t)| mode != m || t < time)
                    && !(bypass && mode == "GOVERNANCE")
                {
                    return Err(s3_error!(AccessDenied));
                }
                info.retention = next;
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_object_tagging(
        &self,
        r: S3Request<GetObjectTaggingInput>,
    ) -> S3Result<S3Response<GetObjectTaggingOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                governance::check(c, &i.key, "s3:GetObjectTagging")?;
                if i.version_id.is_some() {
                    governance::check(c, &i.key, "s3:GetObjectVersionTagging")?;
                }
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                Ok(GetObjectTaggingOutput {
                    tag_set: wire_tags(&info.tags),
                    version_id: info.version.clone(),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_object_tagging(
        &self,
        r: S3Request<PutObjectTaggingInput>,
    ) -> S3Result<S3Response<PutObjectTaggingOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                governance::check(c, &i.key, "s3:PutObjectTagging")?;
                if i.version_id.is_some() {
                    governance::check(c, &i.key, "s3:PutObjectVersionTagging")?;
                }
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                info.tags = parse_tags(i.tagging.tag_set.clone(), 10)?;
                Ok(PutObjectTaggingOutput {
                    version_id: info.version.clone(),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn delete_object_tagging(
        &self,
        r: S3Request<DeleteObjectTaggingInput>,
    ) -> S3Result<S3Response<DeleteObjectTaggingOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                governance::check(c, &i.key, "s3:DeleteObjectTagging")?;
                if i.version_id.is_some() {
                    governance::check(c, &i.key, "s3:DeleteObjectVersionTagging")?;
                }
                let info = &mut lookup(c, &i.key, i.version_id.as_deref())?.info;
                info.tags.clear();
                Ok(DeleteObjectTaggingOutput {
                    version_id: info.version.clone(),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn put_bucket_tagging(
        &self,
        r: S3Request<PutBucketTaggingInput>,
    ) -> S3Result<S3Response<PutBucketTaggingOutput>> {
        verify_xml(&r)?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if i.tagging.tag_set.is_empty() {
                    return Err(s3_error!(InvalidTag));
                }
                if c.features.governance.abac {
                    return Err(s3_error!(InvalidRequest));
                }
                c.features.tags = parse_tags(i.tagging.tag_set.clone(), 50)?;
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn get_bucket_tagging(
        &self,
        r: S3Request<GetBucketTaggingInput>,
    ) -> S3Result<S3Response<GetBucketTaggingOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                if c.features.tags.is_empty() {
                    return Err(s3_error!(NoSuchTagSet));
                }
                Ok(GetBucketTaggingOutput {
                    tag_set: wire_tags(&c.features.tags),
                })
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn delete_bucket_tagging(
        &self,
        r: S3Request<DeleteBucketTaggingInput>,
    ) -> S3Result<S3Response<DeleteBucketTaggingOutput>> {
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                if c.features.governance.abac {
                    return Err(s3_error!(InvalidRequest));
                }
                c.features.tags.clear();
                Ok(Default::default())
            })
        })
        .await
        .map(S3Response::new)
    }
    async fn delete_objects(
        &self,
        req: S3Request<DeleteObjectsInput>,
    ) -> S3Result<S3Response<DeleteObjectsOutput>> {
        let algorithm = verify_xml(&req)?;
        batch::validate_document(&req)?;
        let i = req.input;
        if i.mfa.is_some() || i.request_payer.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let count = i.delete.objects.len();
        if !(1..=1000).contains(&count) {
            return Err(s3_error!(MalformedXML));
        }
        for item in &i.delete.objects {
            if item.key.is_empty()
                || item.key.len() > 1024
                || item.version_id.as_deref() == Some("")
            {
                return Err(s3_error!(InvalidArgument));
            }
            if item.size.is_some()
                || item.last_modified_time.is_some()
                || (item.version_id.is_some() && item.e_tag.is_some())
            {
                return Err(s3_error!(NotImplemented));
            }
        }
        let bypass = i.bypass_governance_retention == Some(true);
        let result = self
            .task(move |l| {
                l.update(&i.bucket, |c| {
                    let mut deleted = vec![];
                    let mut errors = vec![];
                    for item in i.delete.objects.clone() {
                        let input = DeleteObjectInput {
                            bucket: i.bucket.clone(),
                            key: item.key.clone(),
                            version_id: item.version_id.clone(),
                            if_match: item.e_tag.map(|tag| match tag {
                                ETag::Strong(value) if value == "*" => ETagCondition::Any,
                                other => ETagCondition::ETag(other),
                            }),
                            ..Default::default()
                        };
                        match remove(c, &input.key, input.version_id, input.if_match, bypass) {
                            Ok(out) if i.delete.quiet != Some(true) => {
                                deleted.push(DeletedObject {
                                    key: Some(item.key),
                                    version_id: item.version_id,
                                    delete_marker: out.delete_marker,
                                    delete_marker_version_id: out.delete_marker.and(out.version_id),
                                })
                            }
                            Ok(_) => (),
                            Err(err) => {
                                let code = err.code().as_str();
                                let message = match code {
                                    "AccessDenied" => "Access Denied",
                                    "PreconditionFailed" => {
                                        "The object did not match the supplied ETag"
                                    }
                                    "NoSuchVersion" => "No such version",
                                    _ => return Err(err),
                                };
                                errors.push(Error {
                                    key: Some(item.key),
                                    version_id: item.version_id,
                                    code: Some(code.into()),
                                    message: Some(message.into()),
                                });
                            }
                        }
                    }
                    Ok(DeleteObjectsOutput {
                        deleted: (!deleted.is_empty()).then_some(deleted),
                        errors: (!errors.is_empty()).then_some(errors),
                        ..Default::default()
                    })
                })
            })
            .await?;
        let failed = result.errors.as_ref().map_or(0, Vec::len);
        let _ = crate::audit::CURRENT.try_with(|event| event.batch(count, failed, algorithm));
        Ok(S3Response::new(result))
    }
    async fn list_objects(
        &self,
        r: S3Request<ListObjectsInput>,
    ) -> S3Result<S3Response<ListObjectsOutput>> {
        let page = self
            .list_objects_v2(r.map_input(|i| ListObjectsV2Input {
                bucket: i.bucket,
                prefix: i.prefix,
                delimiter: i.delimiter,
                start_after: i.marker,
                fetch_owner: Some(true),
                max_keys: i.max_keys,
                encoding_type: i.encoding_type,
                optional_object_attributes: i.optional_object_attributes,
                ..Default::default()
            }))
            .await?
            .output;
        let next_marker = page
            .next_continuation_token
            .map(|v| {
                String::from_utf8(URL_SAFE_NO_PAD.decode(v).map_err(internal)?).map_err(internal)
            })
            .transpose()?;
        let encode = list_encoder(page.encoding_type.as_ref())?;
        Ok(S3Response::new(ListObjectsOutput {
            name: page.name,
            prefix: page.prefix,
            marker: Some(page.start_after.unwrap_or_default()),
            next_marker: next_marker.as_deref().map(encode),
            delimiter: page.delimiter,
            max_keys: page.max_keys,
            encoding_type: page.encoding_type,
            is_truncated: page.is_truncated,
            contents: page.contents,
            common_prefixes: page.common_prefixes,
            ..Default::default()
        }))
    }
    async fn copy_object(
        &self,
        mut r: S3Request<CopyObjectInput>,
    ) -> S3Result<S3Response<CopyObjectOutput>> {
        representation::unique(&r.headers)?;
        if r.headers.get_all("x-amz-copy-source").iter().count() != 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if r.headers.contains_key("x-amz-copy-source-range")
            || r.headers.contains_key("x-amz-object-annotation-directive")
        {
            return Err(s3_error!(NotImplemented));
        }
        let customer = customer!(r.input);
        let mut protection = customer::Protection::parse(&r, customer)?;
        let mut i = r.input;
        let source_key = source_customer!(i);
        if i.checksum_algorithm.is_some()
            || i.annotation_directive.is_some()
            || i.bucket_key_enabled.is_some()
            || i.request_payer.is_some()
            || i.website_redirect_location.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let CopySource::Bucket {
            bucket,
            key,
            version_id,
        } = i.copy_source
        else {
            return Err(s3_error!(NotImplemented));
        };
        let mut info = info!(i);
        let headers = headers!(i);
        let replace = match i.metadata_directive.as_ref().map(|v| v.as_str()) {
            None | Some("COPY") => false,
            Some("REPLACE") => true,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        let copy_tags = match i.tagging_directive.as_ref().map(|v| v.as_str()) {
            None | Some("COPY") => true,
            Some("REPLACE") => false,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        self.task(move |l| {
            let mut e = l.bucket(&bucket, false, |c| {
                governance::check_read(c, &key, version_id.as_deref())?;
                let entry = lookup(c, &key, version_id.as_deref())?;
                l.check_entry_key(entry)
                    .map_err(|_| s3_error!(AccessDenied))?;
                l.check_customer(entry, source_key.as_ref().map(|(key, _)| key))?;
                entry.info.accessible()?;
                Ok(entry.clone())
            })?;
            download::Conditions {
                customer: None,
                guest: None,
                anonymous: false,
                directory: None,
                event_only: false,
                lock_info: false,
                part_number: None,
                version_id: None,
                if_match: i.copy_source_if_match,
                if_none_match: i.copy_source_if_none_match,
                if_modified_since: i.copy_source_if_modified_since,
                if_unmodified_since: i.copy_source_if_unmodified_since,
            }
            .check_copy(&ETag::Strong(e.etag.clone()), &e.modified())?;
            let sealed = protection.customer.is_some();
            let default = l.bucket(&i.bucket, false, |c| {
                if sealed {
                    c.admits_customer()?;
                }
                Ok(c.features.kms.clone())
            })?;
            protection.complete(default)?;
            let wrap = protection.wrap();
            let rekeyed = wrap.is_some() || e.parts.iter().any(|p| p.material.is_some());
            let class = headers.class.clone();
            if *bucket == *i.bucket
                && *key == *i.key
                && version_id.is_none()
                && !replace
                && !rekeyed
                && class == e.headers.class
            {
                return Err(s3_error!(InvalidRequest));
            }
            let mut thin = Vec::new();
            for part in &mut e.parts {
                if rekeyed {
                    let source = source_key.as_ref().map(|(key, _)| key);
                    let degraded;
                    (*part, degraded) = l.rekey(part, source, wrap.as_ref()).map_err(internal)?;
                    if degraded {
                        thin.push(part.id.clone());
                    }
                } else {
                    // The copy shares the immutable pages. Every read of either key
                    // checks their hashes, and the scan checks each part once.
                    l.known_pages(part).map_err(internal)?;
                }
            }
            if replace {
                e.headers = headers
            }
            // As in S3, a copy never inherits the class of its source.
            e.headers.class = class;
            if copy_tags {
                info.tags = e.info.tags;
            }
            let copy_source_version_id = e.info.version;
            info.notes = e.info.notes;
            e.info = info;
            e.updated = now();
            let result = CopyObjectResult {
                e_tag: Some(ETag::Strong(e.etag.clone())),
                last_modified: Some(e.modified()),
                ..Default::default()
            };
            for id in &thin {
                l.note_thin(id, &i.bucket, &i.key, None);
            }
            l.update(&i.bucket, |c| {
                if sealed {
                    c.admits_customer()?;
                }
                check_write(c, &i.key, i.if_match.clone(), i.if_none_match.clone())?;
                let version_id = publish(c, i.key.clone(), e.clone(), Some("ObjectCreated:Copy"))?;
                Ok(S3Response::new(CopyObjectOutput {
                    version_id: write_version(version_id),
                    copy_source_version_id: copy_source_version_id.clone(),
                    server_side_encryption: protection.sse(),
                    ssekms_key_id: protection.kms.clone(),
                    sse_customer_algorithm: protection.algorithm(),
                    sse_customer_key_md5: protection.digest(),
                    copy_object_result: Some(result.clone()),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn list_multipart_uploads(
        &self,
        r: S3Request<ListMultipartUploadsInput>,
    ) -> S3Result<S3Response<ListMultipartUploadsOutput>> {
        let owner = governance::principal(&r)?;
        let i = r.input;
        let encode = list_encoder(i.encoding_type.as_ref())?;
        let max = i.max_uploads.unwrap_or(1000).min(1000);
        if max <= 0 || i.key_marker.is_none() && i.upload_id_marker.is_some() {
            return Err(s3_error!(InvalidArgument));
        }
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let prefix = i.prefix.as_deref().unwrap_or("");
                let marker = i.key_marker.as_deref().unwrap_or("");
                let mut entries: Vec<_> = c
                    .uploads
                    .iter()
                    .filter(|(_, u)| u.visible(&owner))
                    .collect();
                entries.sort_by_key(|(id, u)| (&u.key, *id));
                let mut uploads = vec![];
                let mut groups = vec![];
                let mut last = String::new();
                let mut last_id = None;
                let mut more = false;
                for (id, u) in entries {
                    let key = &u.key;
                    if key.as_str() < marker
                        || key == marker && i.upload_id_marker.as_ref().is_none_or(|m| id <= m)
                        || !key.starts_with(prefix)
                    {
                        continue;
                    }
                    let group = i
                        .delimiter
                        .as_deref()
                        .filter(|d| !d.is_empty())
                        .and_then(|d| {
                            key[prefix.len()..]
                                .find(d)
                                .map(|pos| &key[..prefix.len() + pos + d.len()])
                        });
                    if group.is_some_and(|g| g == last || g <= marker) {
                        continue;
                    }
                    if uploads.len() + groups.len() == max as usize {
                        more = true;
                        break;
                    }
                    if let Some(g) = group {
                        last = g.into();
                        last_id = None;
                        groups.push(CommonPrefix {
                            prefix: Some(encode(g)),
                        });
                        continue;
                    }
                    last = key.clone();
                    last_id = Some(id.clone());
                    uploads.push(MultipartUpload {
                        initiated: (u.created != 0).then(|| time(u.created as i64)),
                        key: Some(encode(key)),
                        upload_id: last_id.clone(),
                        storage_class: Some(StorageClass::from(
                            u.headers.class.clone().unwrap_or("STANDARD".into()),
                        )),
                        checksum_algorithm: u.algorithm.clone().map(Into::into),
                        ..Default::default()
                    });
                }
                Ok(S3Response::new(ListMultipartUploadsOutput {
                    bucket: Some(i.bucket.clone()),
                    delimiter: i.delimiter.as_deref().filter(|d| !d.is_empty()).map(encode),
                    prefix: Some(encode(prefix)),
                    key_marker: i.key_marker.as_deref().map(encode),
                    upload_id_marker: i.upload_id_marker,
                    encoding_type: i.encoding_type,
                    max_uploads: Some(max),
                    is_truncated: Some(more),
                    next_key_marker: more.then(|| encode(&last)),
                    next_upload_id_marker: if more { last_id } else { None },
                    uploads: Some(uploads),
                    common_prefixes: Some(groups),
                    ..Default::default()
                }))
            })
        })
        .await
    }
    async fn get_object_attributes(
        &self,
        r: S3Request<GetObjectAttributesInput>,
    ) -> S3Result<S3Response<GetObjectAttributesOutput>> {
        let mut i = r.input;
        let customer = customer!(i);
        self.task(move |l| {
            l.bucket(&i.bucket, false, |c| {
                let names: Vec<_> = i
                    .object_attributes
                    .iter()
                    .flat_map(|v| v.as_str().split(','))
                    .map(str::trim)
                    .collect();
                let max = i.max_parts.unwrap_or(1000);
                let marker = i.part_number_marker.unwrap_or(0);
                if names.is_empty()
                    || names.iter().any(|&v| {
                        !matches!(
                            v,
                            "ETag" | "StorageClass" | "Checksum" | "ObjectSize" | "ObjectParts"
                        )
                    })
                    || !(1..=1000).contains(&max)
                    || !(0..=10000).contains(&marker)
                {
                    return Err(s3_error!(InvalidArgument));
                }
                governance::check_read(c, &i.key, i.version_id.as_deref())?;
                let e = lookup(c, &i.key, i.version_id.as_deref())?;
                l.check_customer(e, customer.as_ref().map(|(key, _)| key))?;
                let wants = |s: &str| names.contains(&s);
                let mut out = GetObjectAttributesOutput {
                    last_modified: Some(e.modified()),
                    version_id: e.info.version.clone(),
                    object_size: wants("ObjectSize").then_some(e.len() as i64),
                    storage_class: wants("StorageClass")
                        .then(|| StorageClass::from(e.class().to_owned())),
                    e_tag: wants("ETag").then(|| ETag::Strong(e.etag.clone())),
                    ..Default::default()
                };
                if wants("Checksum")
                    && e.parts.len() == 1
                    && let Some(p) = e.parts.first()
                    && (p.crc.is_some() || p.sha.is_some())
                {
                    out.checksum = Some(Checksum {
                        checksum_crc32: p.crc.clone(),
                        checksum_sha256: p.sha.clone(),
                        checksum_type: Some(ChecksumType::from_static("FULL_OBJECT")),
                        ..Default::default()
                    })
                }
                if wants("ObjectParts") && e.etag.contains('-') {
                    let parts = e
                        .parts
                        .iter()
                        .enumerate()
                        .skip(marker as usize)
                        .take(max as usize)
                        .map(|(idx, p)| ObjectPart {
                            part_number: Some(idx as i32 + 1),
                            size: Some(p.size as i64),
                            checksum_crc32: p.crc.clone(),
                            checksum_sha256: p.sha.clone(),
                            ..Default::default()
                        })
                        .collect();
                    let more = marker + max < e.parts.len() as i32;
                    out.object_parts = Some(GetObjectAttributesParts {
                        is_truncated: Some(more),
                        next_part_number_marker: more.then_some(marker + max),
                        part_number_marker: Some(marker),
                        max_parts: Some(max),
                        total_parts_count: Some(e.parts.len() as i32),
                        parts: Some(parts),
                    });
                }
                Ok(S3Response::new(out))
            })
        })
        .await
    }
    async fn upload_part_copy(
        &self,
        mut r: S3Request<UploadPartCopyInput>,
    ) -> S3Result<S3Response<UploadPartCopyOutput>> {
        let pin = self.stream_pin().await?;
        let owner = governance::principal(&r)?;
        reject_copied(&r.headers)?;
        let customer = customer!(r.input);
        let mut protection = customer::Protection::parse(&r, customer)?;
        let mut i = r.input;
        let source_key = source_customer!(i);
        if !(1..=10000).contains(&i.part_number)
            || r.headers.get_all("x-amz-copy-source").iter().count() != 1
            || r.headers.get_all("x-amz-copy-source-range").iter().count() > 1
        {
            return Err(s3_error!(InvalidArgument));
        }
        if i.request_payer.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        let CopySource::Bucket {
            bucket,
            key,
            version_id,
        } = i.copy_source
        else {
            return Err(s3_error!(NotImplemented));
        };
        let origin = (bucket.clone(), key.clone(), version_id.clone());
        let initial = owner.clone();
        let (dest, object, upload) = (i.bucket.clone(), i.key.clone(), i.upload_id.clone());
        let keys = (
            source_key.as_ref().map(|(key, _)| key).cloned(),
            protection.key().cloned(),
        );
        let (source, algorithm, default) = self
            .task(move |l| {
                let mode = l.bucket(&dest, false, |c| {
                    let u = c
                        .uploads
                        .get(&upload)
                        .filter(|u| u.key == object && u.visible(&initial))
                        .ok_or_else(|| s3_error!(NoSuchUpload))?;
                    l.check_upload(&upload, u, keys.1.as_ref())?;
                    Ok((u.algorithm.clone(), u.kms.clone()))
                })?;
                let entry = l.bucket(&bucket, false, |c| {
                    governance::check_read(c, &key, version_id.as_deref())?;
                    let entry = lookup(c, &key, version_id.as_deref())?;
                    l.check_entry_key(entry)
                        .map_err(|_| s3_error!(AccessDenied))?;
                    l.check_customer(entry, keys.0.as_ref())?;
                    entry.info.accessible()?;
                    Ok(entry.clone())
                })?;
                Ok((entry, mode.0, mode.1))
            })
            .await?;
        protection.follow(default)?;
        download::Conditions {
            customer: None,
            guest: None,
            anonymous: false,
            directory: None,
            event_only: false,
            lock_info: false,
            part_number: None,
            version_id: None,
            if_match: i.copy_source_if_match,
            if_none_match: i.copy_source_if_none_match,
            if_modified_since: i.copy_source_if_modified_since,
            if_unmodified_since: i.copy_source_if_unmodified_since,
        }
        .check_copy(&ETag::Strong(source.etag.clone()), &source.modified())?;
        let range = multipart::copy_range(
            i.copy_source_range.as_deref(),
            usize::try_from(source.len()).map_err(internal)?,
        )?;
        let size = range.len();
        if size > self.part_limit {
            return Err(s3_error!(EntityTooLarge));
        }
        let copy_source_version_id = source.info.version.clone();
        if let Some(part) = source
            .whole_part(range.start as u64, size as u64, algorithm.as_deref())
            .filter(|_| protection.wrap().is_none())
        {
            let (dest, object, upload) = (i.bucket.clone(), i.key.clone(), i.upload_id.clone());
            let (owner, sent) = (owner.clone(), protection.key().cloned());
            let shared = self
                .task(move |l| {
                    // The marker of this task guards the commit, so the source
                    // must still hold the part now.
                    let (bucket, key, version) = origin;
                    let held = l.bucket(&bucket, false, |c| {
                        governance::check_read(c, &key, version.as_deref())?;
                        let entry = lookup(c, &key, version.as_deref())?;
                        Ok(entry.parts.iter().any(|p| p.id == part.id))
                    });
                    if !held.unwrap_or(false) {
                        return Ok(None);
                    }
                    let part = disk::Staged::known(part);
                    l.put_part(&dest, &object, &upload, i.part_number, &part, |c| {
                        l.admits_part(c, &object, &upload, &owner, sent.as_ref())
                    })?;
                    Ok(Some(part.part))
                })
                .await?;
            if let Some(part) = shared {
                return Ok(S3Response::new(UploadPartCopyOutput {
                    server_side_encryption: protection.sse(),
                    copy_source_version_id,
                    copy_part_result: Some(CopyPartResult {
                        e_tag: Some(ETag::Strong(part.etag)),
                        last_modified: Some(time(now() as i64)),
                        checksum_crc32: part.crc,
                        checksum_sha256: part.sha,
                        ..Default::default()
                    }),
                    ..Default::default()
                }));
            }
        }
        let mut input = PutObjectInput::builder()
            .bucket(i.bucket.clone())
            .key(i.key.clone())
            .build()
            .map_err(internal)?;
        input.content_length = Some(size as i64);
        input.body = Some(
            self.layout
                .clone()
                .stream(
                    source,
                    pin,
                    range.start as u64..range.end as u64,
                    source_key.map(|(key, _)| key),
                )
                .ready()
                .await?,
        );
        let body_key = customer::body_key(protection.wrap())?;
        let target = customer::Sealed {
            engine: self,
            key: body_key.as_ref(),
        };
        let (data, hashes) =
            ingest::receive(&target, &mut input, size, algorithm.as_deref()).await?;
        if data.len() != size {
            return Err(s3_error!(IncompleteBody));
        }
        let etag = format!("{:x}", hashes.md5.finalize());
        let checksum_sha256 = (algorithm.as_deref() == Some("SHA256"))
            .then(|| STANDARD.encode(hashes.sha.finalize()));
        let checksum_crc32 = Crc::fields(hashes.crc.map(|h| h.finish())).0;
        self.task(move |l| {
            let staged = l.prepare(
                data,
                etag.clone(),
                checksum_crc32.clone(),
                checksum_sha256.clone(),
                body_key.as_ref(),
            )?;
            l.put_part(
                &i.bucket,
                &i.key,
                &i.upload_id,
                i.part_number,
                &staged,
                |c| l.admits_part(c, &i.key, &i.upload_id, &owner, protection.key()),
            )?;
            Ok(S3Response::new(UploadPartCopyOutput {
                server_side_encryption: protection.sse(),
                ssekms_key_id: protection.kms.clone(),
                sse_customer_algorithm: protection.algorithm(),
                sse_customer_key_md5: protection.digest(),
                copy_source_version_id,
                copy_part_result: Some(CopyPartResult {
                    e_tag: Some(ETag::Strong(etag)),
                    last_modified: Some(time(now() as i64)),
                    checksum_crc32,
                    checksum_sha256,
                    ..Default::default()
                }),
                ..Default::default()
            }))
        })
        .await
    }
    async fn put_bucket_website(
        &self,
        r: S3Request<PutBucketWebsiteInput>,
    ) -> S3Result<S3Response<PutBucketWebsiteOutput>> {
        config_xml::verify(&r, "WebsiteConfiguration")?;
        let index = r
            .input
            .website_configuration
            .index_document
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let suffix = index.suffix;
        if suffix.is_empty()
            || suffix.len() > 1024
            || matches!(suffix.as_str(), "." | "..")
            || suffix.contains(['/', '\\'])
            || suffix.chars().any(char::is_control)
        {
            return Err(s3_error!(InvalidArgument));
        }
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.features.website = Some(suffix.clone());
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_website(
        &self,
        r: S3Request<GetBucketWebsiteInput>,
    ) -> S3Result<S3Response<GetBucketWebsiteOutput>> {
        let suffix = self
            .task(move |l| {
                l.bucket(&r.input.bucket, false, |c| {
                    c.features
                        .website
                        .clone()
                        .ok_or_else(|| s3_error!(NoSuchWebsiteConfiguration))
                })
            })
            .await?;
        Ok(S3Response::new(GetBucketWebsiteOutput {
            index_document: Some(IndexDocument { suffix }),
            ..Default::default()
        }))
    }
    async fn delete_bucket_website(
        &self,
        r: S3Request<DeleteBucketWebsiteInput>,
    ) -> S3Result<S3Response<DeleteBucketWebsiteOutput>> {
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.features.website = None;
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn put_bucket_encryption(
        &self,
        r: S3Request<PutBucketEncryptionInput>,
    ) -> S3Result<S3Response<PutBucketEncryptionOutput>> {
        aes().ok_or_else(|| s3_error!(NotImplemented))?;
        config_xml::verify(&r, "ServerSideEncryptionConfiguration")?;
        let [rule] = r
            .input
            .server_side_encryption_configuration
            .rules
            .as_slice()
        else {
            return Err(s3_error!(MalformedXML));
        };
        let default = rule
            .apply_server_side_encryption_by_default
            .as_ref()
            .ok_or_else(|| s3_error!(MalformedXML))?;
        let kms = match (default.sse_algorithm.as_str(), &default.kms_master_key_id) {
            ("AES256", None) => None,
            ("aws:kms", Some(arn)) if minio_compat() => {
                sealed_parts::kms::kek(arn).map_err(|_| s3_error!(AccessDenied))?;
                Some(arn.clone())
            }
            ("aws:kms", None) => return Err(s3_error!(InvalidArgument)),
            _ => return Err(s3_error!(NotImplemented)),
        };
        if rule.bucket_key_enabled == Some(true) {
            return Err(s3_error!(NotImplemented));
        }
        // Omitted or SSE-C blocks customer keys, like new AWS buckets; NONE allows them.
        let customer_keys = match &rule.blocked_encryption_types {
            None => false,
            Some(blocked) => match blocked.encryption_type.as_deref() {
                Some([kind]) if kind.as_str() == EncryptionType::SSE_C => false,
                Some([kind]) if kind.as_str() == EncryptionType::NONE => true,
                _ => return Err(s3_error!(NotImplemented)),
            },
        };
        if customer_keys && kms.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.features.aes = true;
                c.features.customer_keys = customer_keys;
                // Uploads and archived objects keep the rule they started with.
                if kms.is_some()
                    && (!c.uploads.is_empty()
                        || c.features.versioned
                        || c.features.directory.is_some()
                        || c.features.rule.is_some())
                {
                    return Err(s3_error!(InvalidBucketState));
                }
                c.features.kms = kms.clone();
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn delete_bucket_encryption(
        &self,
        r: S3Request<DeleteBucketEncryptionInput>,
    ) -> S3Result<S3Response<DeleteBucketEncryptionOutput>> {
        aes().ok_or_else(|| s3_error!(NotImplemented))?;
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.features.aes = false;
                c.features.customer_keys = false;
                c.features.kms = None;
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }

    async fn get_bucket_encryption(
        &self,
        r: S3Request<GetBucketEncryptionInput>,
    ) -> S3Result<S3Response<GetBucketEncryptionOutput>> {
        let algorithm = aes().ok_or_else(|| s3_error!(NotImplemented))?;
        let (explicit, customer_keys, kms) = self
            .task(move |l| {
                l.bucket(&r.input.bucket, false, |c| {
                    Ok((
                        c.features.aes,
                        c.features.customer_keys,
                        c.features.kms.clone(),
                    ))
                })
            })
            .await?;
        if minio_compat() && !explicit {
            return Err(controls::config_error(
                "ServerSideEncryptionConfigurationNotFoundError",
                hyper::StatusCode::NOT_FOUND,
            ));
        }
        Ok(S3Response::new(GetBucketEncryptionOutput {
            server_side_encryption_configuration: Some(ServerSideEncryptionConfiguration {
                rules: vec![ServerSideEncryptionRule {
                    bucket_key_enabled: explicit.then_some(false),
                    blocked_encryption_types: Some(BlockedEncryptionTypes {
                        encryption_type: Some(vec![EncryptionType::from_static(
                            if customer_keys {
                                EncryptionType::NONE
                            } else {
                                EncryptionType::SSE_C
                            },
                        )]),
                    }),
                    apply_server_side_encryption_by_default: Some(ServerSideEncryptionByDefault {
                        sse_algorithm: match &kms {
                            Some(_) => ServerSideEncryption::from_static("aws:kms"),
                            None => algorithm,
                        },
                        kms_master_key_id: kms,
                    }),
                }],
            }),
        }))
    }
    async fn put_bucket_lifecycle_configuration(
        &self,
        r: S3Request<PutBucketLifecycleConfigurationInput>,
    ) -> S3Result<S3Response<PutBucketLifecycleConfigurationOutput>> {
        let rules = lifecycle::accept(&r, false)?;
        let i = r.input;
        self.task(move |l| {
            l.update(&i.bucket, |c| {
                c.features.lifecycle = Some(rules.clone());
                c.expire();
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_bucket_lifecycle_configuration(
        &self,
        r: S3Request<GetBucketLifecycleConfigurationInput>,
    ) -> S3Result<S3Response<GetBucketLifecycleConfigurationOutput>> {
        Ok(S3Response::new(GetBucketLifecycleConfigurationOutput {
            rules: Some(
                self.task(move |l| {
                    l.bucket(&r.input.bucket, false, |c| {
                        c.features
                            .lifecycle
                            .clone()
                            .ok_or_else(|| s3_error!(NoSuchLifecycleConfiguration))
                    })
                })
                .await?,
            ),
            ..Default::default()
        }))
    }
    async fn delete_bucket_lifecycle(
        &self,
        r: S3Request<DeleteBucketLifecycleInput>,
    ) -> S3Result<S3Response<DeleteBucketLifecycleOutput>> {
        self.task(move |l| {
            l.update(&r.input.bucket, |c| {
                c.features.lifecycle = None;
                Ok(())
            })
        })
        .await?;
        Ok(S3Response::new(Default::default()))
    }
    async fn get_object_torrent(
        &self,
        r: S3Request<GetObjectTorrentInput>,
    ) -> S3Result<S3Response<GetObjectTorrentOutput>> {
        derived::torrent(self, r).await.map(S3Response::new)
    }
    async fn select_object_content(
        &self,
        r: S3Request<SelectObjectContentInput>,
    ) -> S3Result<S3Response<SelectObjectContentOutput>> {
        derived::select(self, r).await.map(S3Response::new)
    }
    async fn get_object_annotation(
        &self,
        r: S3Request<GetObjectAnnotationInput>,
    ) -> S3Result<S3Response<GetObjectAnnotationOutput>> {
        notes::get(self, r).await.map(S3Response::new)
    }
    async fn list_object_annotations(
        &self,
        r: S3Request<ListObjectAnnotationsInput>,
    ) -> S3Result<S3Response<ListObjectAnnotationsOutput>> {
        notes::list(self, r).await.map(S3Response::new)
    }
    async fn put_object_annotation(
        &self,
        r: S3Request<PutObjectAnnotationInput>,
    ) -> S3Result<S3Response<PutObjectAnnotationOutput>> {
        notes::put(self, r).await.map(S3Response::new)
    }
    async fn delete_object_annotation(
        &self,
        r: S3Request<DeleteObjectAnnotationInput>,
    ) -> S3Result<S3Response<DeleteObjectAnnotationOutput>> {
        notes::delete(self, r).await.map(S3Response::new)
    }
    async fn create_session(
        &self,
        r: S3Request<CreateSessionInput>,
    ) -> S3Result<S3Response<CreateSessionOutput>> {
        let issuer = r
            .extensions
            .get::<crate::security::Policy>()
            .ok_or_else(|| s3_error!(AccessDenied))?;
        let i = r.input;
        let name = i.bucket;
        let bucket = name.clone();
        let generation = self
            .task(move |l| {
                l.bucket(&name, false, |c| {
                    if c.features.directory.is_none() {
                        return Err(s3_error!(InvalidBucketState));
                    }
                    Ok(c.generation.clone())
                })
            })
            .await?;
        if i.session_mode.as_ref().map(|v| v.as_str()) != Some("ReadOnly")
            || i.bucket_key_enabled.is_some()
            || i.ssekms_encryption_context.is_some()
            || i.ssekms_key_id.is_some()
            || i.server_side_encryption.is_some()
        {
            return Err(s3_error!(NotImplemented));
        }
        let credentials =
            issuer.issue_directory(crate::security::sts::Directory { bucket, generation })?;
        let mut out = S3Response::new(CreateSessionOutput {
            credentials,
            bucket_key_enabled: None,
            ssekms_encryption_context: None,
            ssekms_key_id: None,
            server_side_encryption: None,
        });
        out.headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        Ok(out)
    }
    async fn rename_object(
        &self,
        r: S3Request<RenameObjectInput>,
    ) -> S3Result<S3Response<RenameObjectOutput>> {
        route::rename(self, r).await
    }
}
