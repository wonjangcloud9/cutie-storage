use super::*;

pub(super) fn parse_tags(tags: TagSet, limit: usize) -> S3Result<BTreeMap<String, String>> {
    tags::validate(&tags, limit)?;
    Ok(tags
        .into_iter()
        .map(|t| (t.key.unwrap(), t.value.unwrap()))
        .collect())
}
pub(super) fn wire_tags(tags: &BTreeMap<String, String>) -> TagSet {
    tags.iter()
        .map(|(k, v)| Tag {
            key: Some(k.clone()),
            value: Some(v.clone()),
        })
        .collect()
}
pub(super) fn lock_mode(s: &str) -> S3Result<String> {
    if matches!(s, "COMPLIANCE" | "GOVERNANCE") {
        Ok(s.to_owned())
    } else {
        Err(s3_error!(InvalidArgument))
    }
}
pub(super) fn hold(s: &str) -> S3Result<bool> {
    match s {
        "ON" => Ok(true),
        "OFF" => Ok(false),
        _ => Err(s3_error!(InvalidArgument)),
    }
}
impl Info {
    pub(super) fn parse(
        mode: Option<ObjectLockMode>,
        date: Option<Timestamp>,
        legal: Option<ObjectLockLegalHoldStatus>,
        tagging: Option<&str>,
    ) -> S3Result<Self> {
        let retention = match (mode, date) {
            (None, None) => None,
            (Some(m), Some(d)) => Some((lock_mode(m.as_str())?, versions::deadline(d)?)),
            _ => return Err(s3_error!(InvalidRequest)),
        };
        Ok(Self {
            retention,
            hold: legal.map(|s| hold(s.as_str())).transpose()?,
            tags: parse_tags(tags::parse(tagging)?, 10)?,
            ..Default::default()
        })
    }
    pub(super) fn mode(&self) -> Option<ObjectLockMode> {
        self.retention.as_ref().map(|r| r.0.clone().into())
    }
    pub(super) fn date(&self) -> Option<Timestamp> {
        self.retention
            .as_ref()
            .map(|r| (UNIX_EPOCH + Duration::from_millis(r.1 as u64)).into())
    }
    pub(super) fn legal(&self) -> Option<ObjectLockLegalHoldStatus> {
        self.hold
            .map(|v| ObjectLockLegalHoldStatus::from_static(if v { "ON" } else { "OFF" }))
    }
    pub(super) fn check(&self, c: &Catalog) -> S3Result<()> {
        if !c.features.locked && (self.hold.is_some() || self.retention.is_some()) {
            return Err(s3_error!(InvalidRequest));
        }
        if self
            .retention
            .as_ref()
            .is_some_and(|r| r.1 <= versions::now())
        {
            return Err(s3_error!(InvalidRequest));
        }
        Ok(())
    }
    /// `bypass` lifts GOVERNANCE retention, never COMPLIANCE or a legal hold.
    pub(super) fn can_delete(&self, bypass: bool) -> S3Result<()> {
        if self.hold == Some(true)
            || self
                .retention
                .as_ref()
                .is_some_and(|r| r.1 > versions::now() && !(bypass && r.0 == "GOVERNANCE"))
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }
}
pub(super) fn require_lock(c: &Catalog) -> S3Result<()> {
    if !c.features.locked {
        return Err(s3_error!(ObjectLockConfigurationNotFoundError));
    }
    Ok(())
}
// MinIO answers object requests to a bucket without a lock this way.
pub(super) fn require_object_lock(c: &Catalog) -> S3Result<()> {
    require_lock(c).map_err(|e| {
        if minio_compat() {
            s3_error!(InvalidRequest)
        } else {
            e
        }
    })
}
pub(super) fn malformed(e: S3Error) -> S3Error {
    if minio_compat() {
        s3_error!(MalformedXML)
    } else {
        e
    }
}
pub(super) fn publish(
    c: &mut Catalog,
    key: String,
    mut e: Entry,
    event: Option<&str>,
) -> S3Result<Option<String>> {
    governance::check_put(c, &key, &e.info)?;
    e.info.check(c)?;
    let kms = e.kms_arn().map_err(internal)?;
    if c.features.versioned && kms.is_some() {
        return Err(s3_error!(InvalidBucketState));
    }
    if let Some(arn) = c.features.default_kms()
        && kms != Some(arn)
    {
        // The default changed while the body arrived. A retry applies it.
        return Err(s3_error!(OperationAborted));
    }
    if c.features.locked {
        e.info.hold.get_or_insert(false);
        if e.info.retention.is_none()
            && let Some((m, days, years)) = &c.features.defaults
        {
            let deadline = match (days, years) {
                (Some(d), None) => versions::now() + i64::from(*d) * 86400000 + 1,
                (None, Some(y)) => versions::years_later(::time::OffsetDateTime::now_utc(), *y)?,
                _ => return Err(s3_error!(InternalError)),
            };
            e.info.retention = Some((m.clone(), deadline))
        }
    }
    if c.features.versioned {
        e.info.version = Some(succeed(c, &key)?);
    }
    let version = e.info.version.clone();
    if let Some(name) = event {
        c.features
            .delivery
            .queue(&key, name, version.as_deref(), Some(&e))?;
    }
    c.objects.insert(key, e)?;
    Ok(version)
}
const NULL: &str = "null";
// Move the current body to the history and name its successor. While versioning
// is suspended, a key has one null version, which each write replaces.
fn succeed(c: &mut Catalog, key: &str) -> S3Result<String> {
    let suspended = c.features.suspended;
    let old = c.objects.remove(key)?;
    if old.is_some() || c.features.history.contains_key(key)? {
        let stack = c.features.history.or_default(key)?;
        stack.extend(old);
        if suspended {
            for e in stack.iter().filter(|e| matches_id(e, NULL)) {
                e.info.can_delete(false)?;
            }
            stack.retain(|e| !matches_id(e, NULL));
        }
        if stack.is_empty() {
            c.features.history.remove(key)?;
        }
    }
    if suspended {
        Ok(NULL.into())
    } else {
        id().map_err(internal)
    }
}
fn matches_id(e: &Entry, id: &str) -> bool {
    e.info.version.as_deref().unwrap_or(NULL) == id
}
// Say that a delete marker is why the object is missing.
fn marked(e: &Entry, mut err: S3Error) -> S3Result<S3Error> {
    let mut date = Vec::new();
    e.modified()
        .format(TimestampFormat::HttpDate, &mut date)
        .map_err(internal)?;
    let id = e.info.version.as_deref().unwrap_or(NULL);
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        "x-amz-delete-marker",
        hyper::header::HeaderValue::from_static("true"),
    );
    headers.insert("x-amz-version-id", id.parse().map_err(internal)?);
    headers.insert(
        "last-modified",
        hyper::header::HeaderValue::from_bytes(&date).map_err(internal)?,
    );
    err.set_headers(headers);
    Ok(err)
}
pub(super) fn lookup<'a>(
    c: &'a mut Catalog,
    k: &str,
    version: Option<&str>,
) -> S3Result<&'a mut Entry> {
    let e = if let Some(id) = version {
        if c.objects.get(k)?.is_some_and(|e| matches_id(e, id)) {
            c.objects.get_mut(k)?
        } else {
            let list = c.features.history.get_mut(k)?;
            list.and_then(|list| list.iter_mut().find(|e| matches_id(e, id)))
        }
        .ok_or_else(|| s3_error!(NoSuchVersion))?
    } else {
        if !c.objects.contains_key(k)? {
            let past = c.features.history.get(k)?;
            return Err(match past.and_then(|list| list.last()) {
                Some(e) if e.info.marker => marked(e, s3_error!(NoSuchKey))?,
                _ => versions::absent(),
            });
        }
        c.objects.get_mut(k)?.ok_or_else(|| s3_error!(NoSuchKey))?
    };
    if e.info.marker {
        return Err(marked(e, s3_error!(MethodNotAllowed))?);
    }
    Ok(e)
}
// The latest body lives in objects. If the stack ends in a current delete
// marker, objects has no entry and the marker stays at the top of the stack.
pub(super) fn remove(
    c: &mut Catalog,
    key: &str,
    version: Option<String>,
    cond: Option<ETagCondition>,
    bypass: bool,
) -> S3Result<DeleteObjectOutput> {
    governance::check(c, key, "s3:DeleteObject")?;
    if version.is_some() {
        governance::check(c, key, "s3:DeleteObjectVersion")?
    }
    if bypass {
        governance::check(c, key, "s3:BypassGovernanceRetention")?
    }
    if version.is_some() && cond.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    check_write(c, key, cond, None).map_err(|e| match e.code().as_str() {
        "NoSuchKey" => s3_error!(PreconditionFailed),
        _ => e,
    })?;
    erase(c, key, version, bypass)
}
/// Remove a version, or cover the current one with a delete marker, without
/// asking bucket policies.
pub(super) fn erase(
    c: &mut Catalog,
    key: &str,
    version: Option<String>,
    bypass: bool,
) -> S3Result<DeleteObjectOutput> {
    if version.is_none() && c.features.versioned {
        let marker = succeed(c, key)?;
        c.features.delivery.queue(
            key,
            "ObjectRemoved:DeleteMarkerCreated",
            Some(&marker),
            None,
        )?;
        c.features.history.or_default(key)?.push(Entry {
            info: Info {
                marker: true,
                version: Some(marker.clone()),
                ..Default::default()
            },
            headers: Default::default(),
            updated: now(),
            etag: String::new(),
            parts: vec![],
        });
        return Ok(DeleteObjectOutput {
            version_id: Some(marker),
            delete_marker: Some(true),
            ..Default::default()
        });
    }
    let mut marker = None;
    if let Some(e) = c
        .objects
        .get(key)?
        .filter(|e| version.as_deref().is_none_or(|v| matches_id(e, v)))
    {
        e.info.can_delete(bypass)?;
        c.features
            .delivery
            .queue(key, "ObjectRemoved:Delete", version.as_deref(), None)?;
        c.objects.remove(key)?;
    } else if let Some(v) = version.as_deref()
        && let Some(stack) = c.features.history.get_mut(key)?
        && let Some(idx) = stack.iter().position(|e| matches_id(e, v))
    {
        stack[idx].info.can_delete(bypass)?;
        c.features
            .delivery
            .queue(key, "ObjectRemoved:Delete", version.as_deref(), None)?;
        marker = stack.remove(idx).info.marker.then_some(true);
    }
    if let Some(stack) = c.features.history.get_mut(key)? {
        if !c.objects.contains_key(key)? && stack.last().is_some_and(|e| !e.info.marker) {
            c.objects.insert(key.to_owned(), stack.pop().unwrap())?;
        }
        if stack.is_empty() {
            c.features.history.remove(key)?;
        }
    }
    Ok(DeleteObjectOutput {
        version_id: version,
        delete_marker: marker,
        ..Default::default()
    })
}

pub(super) fn versions_page(
    c: &Catalog,
    i: &ListObjectVersionsInput,
) -> S3Result<ListObjectVersionsOutput> {
    let encode = list_encoder(i.encoding_type.as_ref())?;
    let max = i.max_keys.unwrap_or(1000).min(1000);
    if max < 0 || i.key_marker.is_none() && i.version_id_marker.is_some() {
        return Err(s3_error!(InvalidArgument));
    }
    list_attributes(i.optional_object_attributes.as_ref())?;
    let prefix = i.prefix.as_deref().unwrap_or("");
    let marker = i.key_marker.as_deref().unwrap_or("");
    let mut versions = Vec::new();
    let mut markers = Vec::new();
    let mut groups = Vec::new();
    let mut last = String::new();
    let mut last_id = None;
    let mut more = false;
    // A client that deletes each page before asking for the next sends a marker
    // that no longer exists. Resume from the newest remaining version of that key.
    let known: Vec<_> = c
        .objects
        .get(marker)?
        .into_iter()
        .chain(c.features.history.get(marker)?.into_iter().flatten())
        .collect();
    let resume = i
        .version_id_marker
        .as_deref()
        .filter(|v| known.iter().any(|e| matches_id(e, v)));
    let mut at = if marker < prefix {
        table::Cursor::at(prefix)
    } else if i.version_id_marker.is_some() || i.key_marker.is_none() {
        table::Cursor::at(marker)
    } else {
        table::Cursor::after(marker)
    };
    'outer: loop {
        if max == 0 {
            break;
        }
        let current = c.objects.next(&at)?.map(|(k, _)| k);
        let past = c.features.history.next(&at)?.map(|(k, _)| k);
        let Some(k) = current.into_iter().chain(past).min() else {
            break;
        };
        if !k.starts_with(prefix) {
            break;
        }
        at = table::Cursor::after(k);
        if let Some(d) = i.delimiter.as_ref().filter(|v| !v.is_empty())
            && let Some(idx) = k[prefix.len()..].find(d)
        {
            let group = &k[..prefix.len() + idx + d.len()];
            at = table::Cursor::beyond(group);
            if group <= marker || group == last {
                continue;
            }
            if versions.len() + markers.len() + groups.len() >= max as usize {
                more = true;
                break;
            }
            last = group.to_owned();
            last_id = None;
            groups.push(CommonPrefix {
                prefix: Some(encode(group)),
            });
            continue;
        }
        let mut skip = if k == marker { resume } else { None };
        for (idx, e) in c
            .objects
            .get(k)?
            .into_iter()
            .chain(c.features.history.get(k)?.into_iter().flatten().rev())
            .enumerate()
        {
            if let Some(v) = skip {
                if matches_id(e, v) {
                    skip = None;
                }
                continue;
            }
            if versions.len() + markers.len() + groups.len() >= max as usize {
                more = true;
                break 'outer;
            }
            last = k.to_owned();
            last_id = Some(e.info.version.clone().unwrap_or_else(|| "null".into()));
            let key = Some(encode(k));
            let version_id = last_id.clone();
            let is_latest = Some(idx == 0);
            let last_modified = Some(e.modified());
            if e.info.marker {
                markers.push(DeleteMarkerEntry {
                    key,
                    version_id,
                    is_latest,
                    last_modified,
                    owner: None,
                })
            } else {
                versions.push(ObjectVersion {
                    key,
                    version_id,
                    is_latest,
                    last_modified,
                    e_tag: Some(ETag::Strong(e.etag.clone())),
                    size: Some(e.len() as i64),
                    storage_class: Some(ObjectVersionStorageClass::from(e.class().to_owned())),
                    ..Default::default()
                })
            }
        }
    }
    Ok(ListObjectVersionsOutput {
        name: Some(i.bucket.clone()),
        prefix: Some(encode(prefix)),
        encoding_type: i.encoding_type.clone(),
        delimiter: i.delimiter.as_deref().map(encode),
        max_keys: Some(max),
        key_marker: i.key_marker.as_deref().map(encode),
        version_id_marker: i.version_id_marker.clone(),
        is_truncated: Some(more),
        next_key_marker: more.then(|| encode(&last)),
        next_version_id_marker: if more { last_id } else { None },
        versions: Some(versions),
        delete_markers: Some(markers),
        common_prefixes: Some(groups),
        ..Default::default()
    })
}
