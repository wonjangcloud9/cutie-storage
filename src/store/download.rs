use super::representation::{StoredMetadata, decode};
use super::*;
use hyper::body::Bytes;
use tokio::sync::mpsc;

pub(super) const CHUNK: usize = 256 * 1024;

pub(super) struct Conditions {
    // An unsigned request (see security::Anonymous).
    pub anonymous: bool,
    pub guest: Option<String>,
    // SSE-C key sent with a GET or HEAD.
    pub customer: Option<sealed_parts::customer::Key>,
    pub directory: Option<crate::security::sts::Directory>,
    pub event_only: bool,
    pub lock_info: bool,
    pub part_number: Option<i32>,
    pub version_id: Option<String>,
    pub if_match: Option<ETagCondition>,
    pub if_none_match: Option<ETagCondition>,
    pub if_modified_since: Option<Timestamp>,
    pub if_unmodified_since: Option<Timestamp>,
}

impl Conditions {
    pub(super) fn check_copy(self, tag: &ETag, modified: &Timestamp) -> S3Result<()> {
        if self.unchanged(tag, modified)? {
            return Err(s3_error!(PreconditionFailed));
        }
        Ok(())
    }

    fn unchanged(self, tag: &ETag, modified: &Timestamp) -> S3Result<bool> {
        // RFC 9110 section 13.2.2: each ETag condition overrides its paired date.
        let failed = match self.if_match {
            Some(ETagCondition::Any) => false,
            Some(ETagCondition::ETag(expected)) => !tag.strong_cmp(&expected),
            None => self
                .if_unmodified_since
                .is_some_and(|date| modified > &date),
        };
        if failed {
            return Err(s3_error!(PreconditionFailed));
        }
        let unchanged = match self.if_none_match {
            Some(ETagCondition::Any) => true,
            Some(ETagCondition::ETag(expected)) => tag.weak_cmp(&expected),
            None => self.if_modified_since.is_some_and(|date| modified <= &date),
        };
        Ok(unchanged)
    }

    pub(super) fn check(self, tag: &ETag, modified: &Timestamp) -> S3Result<()> {
        if self.unchanged(tag, modified)? {
            let mut headers = hyper::HeaderMap::new();
            headers.insert(hyper::header::ETAG, tag.to_http_header().map_err(internal)?);
            let mut date = Vec::new();
            modified
                .format(TimestampFormat::HttpDate, &mut date)
                .map_err(internal)?;
            headers.insert(
                hyper::header::LAST_MODIFIED,
                hyper::header::HeaderValue::from_bytes(&date).map_err(internal)?,
            );
            let mut error = s3_error!(NotModified);
            error.set_headers(headers);
            return Err(error);
        }
        Ok(())
    }
}

pub(crate) fn byte_span(r: &Range, n: u64) -> S3Result<std::ops::Range<u64>> {
    // A suffix on a zero-length object can yield an empty
    // span. Never serialize that as a successful full GET.
    match r.check(n) {
        Ok(span) if !span.is_empty() => Ok(span),
        _ => {
            let mut headers = hyper::HeaderMap::new();
            headers.insert(
                hyper::header::CONTENT_RANGE,
                format!("bytes */{n}").parse().map_err(internal)?,
            );
            let mut error = s3_error!(InvalidRange);
            error.set_headers(headers);
            Err(error)
        }
    }
}

struct Part {
    span: std::ops::Range<u64>,
    count: i32,
    crc32: Option<Crc>,
    sha256: Option<String>,
}

enum Layout {
    Missing,
    Invalid,
    Present {
        selected: Option<Part>,
        sparse: bool,
        variable_nonfinal: bool,
    },
}

enum Lookup<'a> {
    Inspect,
    Part(i32),
    Copy(&'a mut Vec<StoredPart>),
}

pub(super) struct StoredPart {
    pub etag: Option<String>,
    pub size: usize,
    pub crc: Option<Crc>,
    pub sha: Option<String>,
}

pub(super) fn copy_parts(
    db: &Connection,
    bucket: &str,
    key: &str,
    seq: Option<i64>,
    total: usize,
    count: &str,
) -> S3Result<Vec<StoredPart>> {
    let mut sizes = Vec::new();
    match layout(
        db,
        bucket,
        key,
        seq,
        Lookup::Copy(&mut sizes),
        total as u64,
        count,
    )? {
        Layout::Missing => Err(s3_error!(NotImplemented)),
        Layout::Invalid => Err(s3_error!(InternalError)),
        Layout::Present { .. } => Ok(sizes),
    }
}

// Read the layout and the blob from the same snapshot. A legacy multipart ETag
// tells us the part count but cannot tell us where any particular part ends.
fn layout(
    db: &Connection,
    bucket: &str,
    key: &str,
    seq: Option<i64>,
    mut lookup: Lookup<'_>,
    total: u64,
    count: &str,
) -> S3Result<Layout> {
    let Ok(count @ 1..=10000) = count.parse::<i32>() else {
        return Ok(Layout::Invalid);
    };
    // Before GetPart support, completed uploads had a layout but no ID
    // binding. A new layout must never mix IDs or partially lose that binding.
    let refs = matches!(lookup, Lookup::Copy(_))
        && db.table_exists(None, "completed_parts").map_err(internal)?;
    let sql = match (seq.is_some(),refs) {
        (true,true)=>"SELECT p.number,p.start,p.size,p.crc32,p.sha256,c.upload,c.etag
            FROM history_parts p LEFT JOIN completed_parts c ON c.seq=p.seq AND c.number=p.number
            WHERE p.seq=?3 ORDER BY p.number",
        (false,true)=>"SELECT p.number,p.start,p.size,p.crc32,p.sha256,c.upload,c.etag
            FROM object_parts p LEFT JOIN completed_parts c ON c.bucket=p.bucket AND c.live=p.key AND c.number=p.number
            WHERE p.bucket=?1 AND p.key=?2 AND ?3 IS NULL ORDER BY p.number",
        (true,false)=>"SELECT number,start,size,crc32,sha256,NULL,NULL FROM history_parts WHERE seq=?3 ORDER BY number",
        (false,false)=>"SELECT number,start,size,crc32,sha256,NULL,NULL FROM object_parts
         WHERE bucket=?1 AND key=?2 AND ?3 IS NULL ORDER BY number",
    };
    let mut upload = None;
    let mut stmt = db.prepare_cached(sql).map_err(internal)?;
    let mut rows = stmt.query(params![bucket, key, seq]).map_err(internal)?;
    let mut selected = None;
    let mut seen = 0;
    let mut offset = 0;
    let mut sparse = false;
    let mut first_size = None;
    let mut variable_nonfinal = false;
    while let Some(row) = rows.next().map_err(internal)? {
        let start = row.get::<_, i64>(1).map_err(internal)? as u64;
        let len = row.get::<_, i64>(2).map_err(internal)? as u64;
        let index = row.get::<_, i32>(0).map_err(internal)?;
        if start != offset || len > total - offset || !(1..=10000).contains(&index) {
            return Ok(Layout::Invalid);
        }
        offset += len;
        seen += 1;
        sparse |= index != seen;
        // A short final part never shifts a subsequent write. Older clients
        // inferred every destination offset from the first part size.
        if seen < count {
            variable_nonfinal |= *first_size.get_or_insert(len) != len;
        }
        if let Lookup::Copy(sizes) = &mut lookup {
            let current = row.get::<_, Option<String>>(5).map_err(internal)?;
            if seen == 1 {
                upload = current;
            } else if current != upload {
                return Ok(Layout::Invalid);
            }
            sizes.push(StoredPart {
                etag: row.get(6).map_err(internal)?,
                size: len as usize,
                crc: row.get(3).map_err(internal)?,
                sha: row.get(4).map_err(internal)?,
            });
        }
        if matches!(lookup, Lookup::Part(number) if index == number) {
            selected = Some(Part {
                span: start..offset,
                count,
                crc32: row.get(3).map_err(internal)?,
                sha256: row.get(4).map_err(internal)?,
            });
        }
    }
    Ok(if seen == 0 {
        Layout::Missing
    } else if seen != count || offset != total {
        Layout::Invalid
    } else {
        Layout::Present {
            selected,
            sparse,
            variable_nonfinal,
        }
    })
}

#[derive(Default, serde::Serialize)]
struct Coverage {
    multipart: u64,
    missing: u64,
    invalid: u64,
    sparse: u64,
    variable_nonfinal: u64,
}

impl Coverage {
    fn ready(&self, fixed_stride: bool) -> bool {
        self.missing == 0
            && self.invalid == 0
            && self.sparse == 0
            && (!fixed_stride || self.variable_nonfinal == 0)
    }
}

// Scan the same rows that GET would resolve. In a versioned bucket the live
// objects table is a duplicate, and a delete marker makes earlier data noncurrent.
pub(crate) fn report(
    path: &std::path::Path,
    key: Option<&crate::security::DbKey>,
    name: &str,
    fixed_stride: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    crate::security::unlock(&db, key)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    bucket(&db, name)?;
    let versioned = db.table_exists(None, "versioning")? && versions::enabled(&db, name)?;
    let (sql, table) = if versioned {
        (
            "SELECT key,etag,length(data),seq,
            NOT EXISTS(SELECT 1 FROM history newer WHERE newer.bucket=h.bucket
                       AND newer.key=h.key AND newer.seq>h.seq)
          FROM history h WHERE bucket=? AND instr(etag,'-')>0",
            "history_parts",
        )
    } else {
        (
            "SELECT key,etag,length(data),NULL,1 FROM objects
          WHERE bucket=? AND instr(etag,'-')>0",
            "object_parts",
        )
    };
    let has_layout = db.table_exists(None, table)?;
    let mut current = Coverage::default();
    let mut noncurrent = Coverage::default();
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query([name])?;
    while let Some(row) = rows.next()? {
        let stats = if row.get::<_, bool>(4)? {
            &mut current
        } else {
            &mut noncurrent
        };
        stats.multipart += 1;
        if !has_layout {
            stats.missing += 1;
            continue;
        }
        let object: String = row.get(0)?;
        let etag: String = row.get(1)?;
        let count = etag.split_once('-').ok_or("invalid multipart ETag")?.1;
        match layout(
            &db,
            name,
            &object,
            row.get(3)?,
            Lookup::Inspect,
            row.get::<_, i64>(2)? as u64,
            count,
        )? {
            Layout::Missing => stats.missing += 1,
            Layout::Invalid => stats.invalid += 1,
            Layout::Present {
                sparse,
                variable_nonfinal,
                ..
            } => {
                stats.sparse += u64::from(sparse);
                stats.variable_nonfinal += u64::from(variable_nonfinal);
            }
        }
    }
    let ready = current.ready(fixed_stride) && noncurrent.ready(fixed_stride);
    println!(
        "{}",
        serde_json::json!({"bucket":name, "current":current,
        "noncurrent":noncurrent, "require_fixed_stride":fixed_stride, "ready":ready})
    );
    if !ready {
        return Err("multipart layouts require review".into());
    }
    Ok(())
}

impl Store {
    pub(super) async fn read(
        &self,
        b: String,
        k: String,
        body: bool,
        range: Option<Range>,
        checksum_mode: bool,
        conditions: Conditions,
    ) -> S3Result<(GetObjectOutput, bool)> {
        let snapshot = self.snapshot(move |db| {
            bucket(&db, &b)?;
            if let Some(scope) = &conditions.directory
                && (scope.bucket != b
                    || directory::identity(&db, &b).ok().as_deref() != Some(&scope.generation))
            {
                return Err(s3_error!(AccessDenied));
            }
            if conditions.event_only {
                notifications::require_message(&db, &b, &k)?;
            }
            if conditions.anonymous
                && (conditions.version_id.is_some()
                    || !policy::public(&db, &b, &k, conditions.guest.as_deref())?)
            {
                return Err(s3_error!(AccessDenied));
            }
            policy::read(&db, &b, &k, conditions.version_id.as_deref())?;
            let version = versions::resolve(&db, &b, &k, conditions.version_id.as_deref())?;
            let lock = version
                .as_ref()
                .and_then(|v| v.lock.as_ref())
                .filter(|_| conditions.lock_info);
            let hold = if lock.is_some() && !policy::denied(&db, &b, &k, "s3:GetObjectLegalHold")? {
                lock
            } else {
                None
            };
            let retention =
                if lock.is_some() && !policy::denied(&db, &b, &k, "s3:GetObjectRetention")? {
                    lock
                } else {
                    None
                };
            let seq = version.as_ref().map(|v| v.seq);
            let customer = conditions.customer.clone();
            let protected =
                sealed_parts::customer::check(&db, &b, &k, seq.is_some(), customer.as_ref())?;
            let table = if seq.is_some() { "history" } else { "objects" };
            let sql = if seq.is_some() {
                "SELECT updated,etag,mime,metadata,length(data),seq,crc32,sha256
                 FROM history WHERE bucket=?1 AND key=?2 AND seq=?3"
            } else {
                "SELECT updated,etag,mime,metadata,length(data),objects.rowid,crc32,sha256
                 FROM objects LEFT JOIN object_checksums USING(bucket,key)
                 WHERE bucket=?1 AND key=?2 AND ?3 IS NULL"
            };
            let (updated, etag, mime, metadata, size, rowid, crc32, sha256) = db
                .query_row(sql, params![b, k, seq], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, Option<Crc>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                })
                .optional()
                .map_err(internal)?
                .ok_or_else(versions::absent)?;
            let tag = ETag::Strong(etag);
            let modified = time(updated);
            let part = conditions.part_number;
            let is_anonymous = conditions.anonymous;
            let requested = conditions.version_id.clone();
            conditions.check(&tag, &modified)?;
            let n = size as u64;
            if part.is_some_and(|number| !(1..=10000).contains(&number) || range.is_some()) {
                return Err(s3_error!(InvalidArgument));
            }
            let mut parts_count = None;
            let part_checksums =
                minio_compat() && body && part.is_some() && tag.value().contains('-');
            let kind = stored_checksum_type(crc32.as_ref(), sha256.as_deref());
            let mut crc32 = crc32;
            let mut sha256 = sha256;
            let missing_part = || {
                if minio_compat() {
                    s3_error!(InvalidPart)
                } else {
                    s3_error!(InvalidRange)
                }
            };
            let span = match (part, tag.value().split_once('-'), range.as_ref()) {
                (Some(number), Some((_, count)), _) => {
                    let selected = match layout(&db, &b, &k, seq, Lookup::Part(number), n, count)? {
                        Layout::Missing => return Err(s3_error!(NotImplemented)),
                        Layout::Invalid => return Err(s3_error!(InternalError)),
                        Layout::Present { selected, .. } => selected.ok_or_else(missing_part)?,
                    };
                    parts_count = Some(selected.count);
                    crc32 = selected.crc32;
                    sha256 = selected.sha256;
                    selected.span
                }
                (Some(number), None, _) if number != 1 => return Err(missing_part()),
                (_, _, Some(r)) => byte_span(r, n)?,
                _ => 0..n,
            };
            let include_checksum = (checksum_mode || part_checksums) && range.is_none();
            let content_range = ((range.is_some() || parts_count.is_some()) && !span.is_empty())
                .then(|| format!("bytes {}-{}/{n}", span.start, span.end - 1));
            let count = if policy::denied(&db, &b, &k, tags::read_action(requested.as_deref()))? {
                0
            } else {
                tags::load(&db, &b, &k, seq)?.len()
            };
            let expiration = if requested.is_none() && !is_anonymous {
                lifecycle::expiration(&db, &b, &k, seq)?
            } else {
                None
            };
            let tier = if seq.is_some() {
                None
            } else {
                tiering::state(&db, &b, &k)?
            };
            let local = if let Some(seq) = seq {
                tiering::historical(&db, seq)?
            } else {
                tiering::local(&db, &b, &k)?
            };
            let archived = matches!(local, Some(("GLACIER", None)))
                || tier.as_ref().is_some_and(|(_, cold)| *cold);
            if body && archived {
                return Err(s3_error!(InvalidObjectState));
            }

            let restore = tiering::restored(local.and_then(|(_, until)| until))?;
            let storage_class = local
                .map(|(c, _)| StorageClass::from_static(c))
                .or_else(|| {
                    tier.as_ref()
                        .map(|_| StorageClass::from_static(tiering::CLASS))
                });
            let ssekms_key_id = sealed_parts::kms::identifier(&db, &b, &k, rowid)?;
            let access = tier
                .filter(|_| body)
                .map(|(generation, _)| (b, k, generation));
            let payload = if body {
                Some(stream_blob(
                    db,
                    table,
                    rowid,
                    span.start as usize,
                    span.end as usize,
                    customer.clone().filter(|_| protected),
                )?)
            } else {
                None
            };
            let checksum_type = (include_checksum
                && (part.is_none() || part_checksums)
                && (crc32.is_some() || sha256.is_some()))
            .then_some(kind);
            let (crc32, crc32c, crc64nvme) = Crc::fields(crc32);
            let StoredMetadata(metadata, cache_control, content_disposition, extra) =
                decode(&metadata)?;
            let output = GetObjectOutput {
                sse_customer_algorithm: protected.then(|| "AES256".into()),
                sse_customer_key_md5: customer
                    .as_ref()
                    .filter(|_| protected)
                    .map(|key| STANDARD.encode(<md5::Md5 as md5::Digest>::digest(key.as_ref()))),
                ssekms_key_id,
                restore,
                storage_class,
                expiration,
                tag_count: (count > 0).then_some(count as i32),
                version_id: version.as_ref().map(|v| v.id.clone()).or(requested),
                object_lock_legal_hold_status: hold.map(versions::Lock::legal),
                object_lock_mode: retention.and_then(|l| l.mode.clone()).map(Into::into),
                object_lock_retain_until_date: retention.and_then(versions::Lock::date),
                body: None,
                checksum_type,
                checksum_crc32c: crc32c.filter(|_| include_checksum),
                checksum_crc64nvme: crc64nvme.filter(|_| include_checksum),
                content_length: Some((span.end - span.start) as i64),
                content_range,
                parts_count,
                checksum_crc32: crc32.filter(|_| include_checksum),
                checksum_sha256: sha256.filter(|_| include_checksum),
                accept_ranges: Some("bytes".into()),
                last_modified: Some(modified),
                e_tag: Some(tag),
                content_type: mime,
                metadata,
                cache_control,
                content_disposition,
                content_encoding: extra.encoding,
                content_language: extra.language,
                expires: extra.expires,
                ..Default::default()
            };
            Ok((output, payload, archived && local.is_none(), access))
        });
        let (mut output, payload, archived, access) = snapshot.await?;
        output.server_side_encryption = if output.ssekms_key_id.is_some() {
            Some(ServerSideEncryption::from_static("aws:kms"))
        } else if output.sse_customer_algorithm.is_some() {
            None
        } else {
            self.sse()
        };
        if let Some(payload) = payload {
            output.body = Some(payload.ready().await?);
        }
        if let Some((b, k, generation)) = access {
            self.run(move |db| tiering::touch(db, &b, &k, &generation))
                .await?;
        }
        Ok((output, archived))
    }
}

pub(super) enum PendingBody {
    Complete(Bytes),
    Streaming(mpsc::Receiver<Result<Bytes, std::io::Error>>),
    Paced(super::stripe::Download),
}

impl PendingBody {
    // Report the first read failure before committing response headers.
    // Await on the async task so no blocking worker waits on another worker.
    pub(super) async fn ready(self) -> S3Result<StreamingBlob> {
        use futures_util::StreamExt;
        let mut rx = match self {
            Self::Complete(bytes) => return Ok(StreamingBlob::from_bytes(bytes)),
            Self::Streaming(rx) => rx,
            Self::Paced(mut pages) => {
                let first = pages.next().await;
                let first = first
                    .ok_or_else(|| s3_error!(InternalError))?
                    .map_err(internal)?;
                let rest = futures_util::stream::unfold(pages, |mut pages| async move {
                    pages.next().await.map(|chunk| (chunk, pages))
                });
                return Ok(StreamingBlob::wrap(
                    futures_util::stream::once(async move { Ok(first) }).chain(rest),
                ));
            }
        };
        let first = rx
            .recv()
            .await
            .ok_or_else(|| s3_error!(InternalError))?
            .map_err(internal)?;
        let rest = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        Ok(StreamingBlob::wrap(
            futures_util::stream::once(async move { Ok(first) }).chain(rest),
        ))
    }
}

// What a stream must find unchanged before it resumes on a released snapshot.
fn identity(
    db: &Connection,
    table: &str,
    row: i64,
) -> rusqlite::Result<(Option<String>, i64, i64)> {
    db.query_row(
        &format!("SELECT etag,updated,length(data) FROM {table} WHERE rowid=?"),
        [row],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
}

// Keep one SQLite BLOB cursor for the entire range. Reopening after the first
// chunk walks the overflow chain back to the same offset on large objects, so a
// stream reopens only when the writer asks for its snapshot (see checkpoint).
// A released stream resumes only on the same row with the same content. If the
// object was replaced meanwhile the response is cut short. Never splice bytes
// of two generations into one body.
pub(super) fn stream_blob(
    db: Reader,
    table: &'static str,
    row: i64,
    start: usize,
    end: usize,
    customer: Option<sealed_parts::customer::Key>,
) -> S3Result<PendingBody> {
    use sealed_parts::customer::scope;
    if end - start <= CHUNK {
        let mut bytes = vec![0; end - start];
        let blob = scope(customer.as_ref(), || {
            sealed_parts::Reader::open(&db, table, row)
        })
        .map_err(internal)?;
        if !bytes.is_empty() {
            blob.read_at_exact(&mut bytes, start).map_err(internal)?;
        }
        return Ok(PendingBody::Complete(bytes.into()));
    }
    let (tx, rx) = mpsc::channel(1);
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let produce = || -> rusqlite::Result<()> {
            let mut pressure = checkpoint::pressure();
            let mut blob = Some(scope(customer.as_ref(), || {
                sealed_parts::Reader::open(&db, table, row)
            })?);
            let mut released = None;
            for pos in (start..end).step_by(CHUNK) {
                if tx.is_closed() {
                    break;
                }
                if blob.is_some() && pressure.has_changed().unwrap_or(false) {
                    released = Some(identity(&db, table, row)?);
                    blob = None;
                    db.execute_batch("COMMIT")?;
                }
                if let Some(before) = &released {
                    // Mark the signal seen first: one that arrives after the new
                    // snapshot begins must release it again.
                    pressure.borrow_and_update();
                    db.execute_batch("BEGIN DEFERRED")?;
                    if identity(&db, table, row).ok().as_ref() != Some(before) {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                    blob = Some(scope(customer.as_ref(), || {
                        sealed_parts::Reader::open(&db, table, row)
                    })?);
                    released = None;
                }
                let mut bytes = vec![0; (end - pos).min(CHUNK)];
                blob.as_ref()
                    .ok_or(rusqlite::Error::InvalidQuery)?
                    .read_at_exact(&mut bytes, pos)?;
                // The client may be slow. Do not pin the log while it catches up.
                let slot = loop {
                    let pinned = blob.is_some();
                    let slot = runtime.block_on(async {
                        tokio::select! {
                            biased;
                            slot = tx.reserve() => Some(slot),
                            Ok(()) = pressure.changed(), if pinned => None,
                        }
                    });
                    match slot {
                        Some(slot) => break slot,
                        None => {
                            released = Some(identity(&db, table, row)?);
                            blob = None;
                            db.execute_batch("COMMIT")?;
                        }
                    }
                };
                match slot {
                    Ok(slot) => slot.send(Ok(bytes.into())),
                    Err(_) => return Ok(()),
                }
            }
            Ok(())
        };
        if let Err(err) = produce() {
            if matches!(err, rusqlite::Error::QueryReturnedNoRows) {
                eprintln!("download interrupted: object replaced while its snapshot was released");
            } else {
                eprintln!("download read error: {err}");
            }
            let _ = tx.blocking_send(Err(std::io::Error::other("object read failed")));
        }
    });
    Ok(PendingBody::Streaming(rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_stream_read_must_succeed_before_response() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE objects(data BLOB); INSERT INTO objects VALUES(zeroblob(4));",
        )
        .unwrap();
        let body = stream_blob(Reader::detached(db), "objects", 1, 1, CHUNK + 2, None).unwrap();
        assert!(body.ready().await.is_err());
    }
    #[tokio::test]
    async fn late_read_error_is_not_a_clean_eof() {
        let db = Connection::open_in_memory().unwrap();
        db.execute("CREATE TABLE objects(data BLOB)", []).unwrap();
        db.execute("INSERT INTO objects VALUES(zeroblob(?))", [CHUNK as i64])
            .unwrap();
        let mut body = stream_blob(Reader::detached(db), "objects", 1, 0, CHUNK + 1, None)
            .unwrap()
            .ready()
            .await
            .unwrap();
        assert_eq!(body.try_next().await.unwrap().unwrap().len(), CHUNK);
        assert!(body.try_next().await.is_err());
    }
}
