//! Server-side copies. Resolve both keys under the same write lock so neither
//! the source snapshot nor the destination precondition can change mid-copy.
use super::*;
use s3s::crypto::{Checksum as _, Crc32c, Crc64Nvme};

pub(super) struct Source {
    row: i64,
    pub version: Option<versions::Version>,
    tag: String,
    mime: Option<String>,
    metadata: String,
    pub size: usize,
    crc: Option<Crc>,
    sha: Option<String>,
}

pub(super) fn resolve(
    tx: &Connection,
    source: &str,
    key: &str,
    version_id: Option<&str>,
    conditions: download::Conditions,
    admin_kms: bool,
) -> S3Result<Source> {
    bucket(tx, source)?;
    policy::read(tx, source, key, version_id)?;
    if !admin_kms {
        sealed_parts::kms::reject(tx, source, Some(key))?;
    }
    if conditions.customer.is_some() {
        sealed_parts::customer::check(
            tx,
            source,
            key,
            versions::enabled(tx, source)?,
            conditions.customer.as_ref(),
        )?;
    } else {
        sealed_parts::customer::reject(tx, source, Some(key))?;
    }
    let version = versions::resolve(tx, source, key, version_id)?;
    let seq = version.as_ref().map(|v| v.seq);
    let sql = if seq.is_some() {
        "SELECT seq,updated,etag,mime,metadata,length(data),crc32,sha256
         FROM history WHERE bucket=? AND key=? AND seq=?"
    } else {
        "SELECT objects.rowid,updated,etag,mime,metadata,length(data),crc32,sha256
         FROM objects LEFT JOIN object_checksums USING(bucket,key)
         WHERE bucket=? AND key=? AND ? IS NULL"
    };
    let (row, updated, tag, mime, metadata, size, crc, sha) = tx
        .query_row(sql, params![source, key, seq], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<Crc>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })
        .optional()
        .map_err(internal)?
        .ok_or_else(|| s3_error!(NoSuchKey))?;
    conditions.check_copy(&ETag::Strong(tag.clone()), &time(updated))?;
    if let Some(seq) = seq {
        if matches!(tiering::historical(tx, seq)?, Some(("GLACIER", None))) {
            return Err(s3_error!(InvalidObjectState));
        }
    } else if let Some((generation, cold)) = tiering::state(tx, source, key)? {
        if cold {
            return Err(s3_error!(InvalidObjectState));
        }
        tiering::touch(tx, source, key, &generation)?;
    }
    Ok(Source {
        row,
        version,
        tag,
        mime,
        metadata,
        size: usize::try_from(size).map_err(internal)?,
        crc,
        sha,
    })
}

impl Source {
    pub(super) fn verify_part(
        &self,
        db: &Connection,
        bucket: &str,
        key: &str,
        span: &std::ops::Range<usize>,
        algorithm: Option<&str>,
    ) -> S3Result<PartDigest> {
        if span.len() > MAX_BODY {
            return Err(s3_error!(EntityTooLarge));
        }
        let table = if self.version.is_some() {
            "history"
        } else {
            "objects"
        };
        // Verify the original before assigning a new digest to a subrange.
        // Both reads use the same transaction and bounded scratch buffers.
        let sizes = if let Some((_, count)) = self.tag.split_once('-') {
            let seq = self.version.as_ref().map(|v| v.seq);
            Some(download::copy_parts(
                db, bucket, key, seq, self.size, count,
            )?)
        } else {
            None
        };
        let mut selected = Selection {
            span: span.clone(),
            md5: Md5::new(),
            crc: algorithm.and_then(crc::Stream::new),
            sha: (algorithm == Some("SHA256")).then(sha2::Sha256::new),
        };
        let (whole, composite) = transfer(
            db,
            table,
            self.row,
            Some(Output::Part(&mut selected)),
            self.size,
            sizes.as_deref(),
            (self.crc.as_ref().map(Crc::algorithm), self.sha.is_some()),
        )?;
        let checked = composite.as_ref().unwrap_or(&whole);
        if checked.etag != self.tag
            || self
                .crc
                .as_ref()
                .is_some_and(|c| !c.verified(&whole, checked))
            || self.sha.as_ref().is_some_and(|s| *s != checked.sha)
        {
            return Err(s3_error!(BadDigest));
        }
        Ok(PartDigest {
            tag: format!("{:x}", selected.md5.finalize()),
            crc: selected.crc.map(crc::Stream::finish),
            sha: selected.sha.map(|h| STANDARD.encode(h.finalize())),
        })
    }

    // The destination already has its final metadata. Updating the metadata
    // after filling a large SQLite BLOB can materialize the entire row.
    pub(super) fn fill_part(
        &self,
        db: &Connection,
        span: std::ops::Range<usize>,
        row: i64,
    ) -> S3Result<()> {
        let table = if self.version.is_some() {
            "history"
        } else {
            "objects"
        };
        let input = sealed_parts::Reader::open(db, table, self.row).map_err(internal)?;
        let mut output = db
            .blob_open("main", "upload_parts", "data", row, false)
            .map_err(write_error)?;
        if output.len() != span.len() {
            return Err(s3_error!(InternalError));
        }
        let mut buffer = vec![0; download::CHUNK];
        for offset in (0..span.len()).step_by(download::CHUNK) {
            let n = (span.len() - offset).min(download::CHUNK);
            input
                .read_at_exact(&mut buffer[..n], span.start + offset)
                .map_err(internal)?;
            output.write_at(&buffer[..n], offset).map_err(write_error)?;
            #[cfg(test)]
            if offset == 0 {
                crate::recovery::interrupt("part-copy-chunk");
            }
        }
        output.close().map_err(write_error)
    }
}

pub(super) struct PartDigest {
    pub tag: String,
    pub crc: Option<Crc>,
    pub sha: Option<String>,
}

pub(super) struct Selection {
    span: std::ops::Range<usize>,
    md5: Md5,
    crc: Option<crc::Stream>,
    sha: Option<sha2::Sha256>,
}

impl Selection {
    fn update(&mut self, offset: usize, block: &[u8]) {
        let start = self.span.start.max(offset);
        let end = self.span.end.min(offset + block.len());
        if start < end {
            let selected = &block[start - offset..end - offset];
            self.md5.update(selected);
            if let Some(hash) = &mut self.crc {
                hash.update(selected);
            }
            if let Some(hash) = &mut self.sha {
                hash.update(selected);
            }
        }
    }
}

pub(super) enum Output<'a> {
    Object(&'a Connection, i64),
    Part(&'a mut Selection),
}

// Resolve directory aliases (including macOS /var), never a symlink for
// the database itself. Pin and check the committed source before allocating
// the destination. transfer() also verifies the data against writer digests.
fn live_reader(
    store: &Store,
    writer: &Connection,
    bucket: &str,
    key: &str,
    row: i64,
    size: usize,
    tag: &str,
) -> S3Result<Connection> {
    let reader = pinned_reader(store, writer)?;
    let matches: bool = reader.query_row(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE rowid=? AND bucket=? AND key=? AND length(data)=? AND etag=?)",
        params![row, bucket, key, size as i64, tag], |r| r.get(0)
    ).map_err(internal)?;
    if !matches {
        return Err(s3_error!(InternalError));
    }
    Ok(reader)
}

pub(super) fn pinned_reader(store: &Store, writer: &Connection) -> S3Result<Connection> {
    let dir = store
        .path
        .parent()
        .ok_or_else(|| s3_error!(InternalError))?;
    let path = dir.canonicalize().map_err(internal)?.join(
        store
            .path
            .file_name()
            .ok_or_else(|| s3_error!(InternalError))?,
    );
    let reader = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(internal)?;
    crate::security::unlock(&reader, store.key.as_ref()).map_err(internal)?;
    reader.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cache_size=-1024; BEGIN DEFERRED").map_err(internal)?;
    let owner: String = writer
        .query_row("SELECT id FROM owner_identity WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .map_err(internal)?;
    let matches: bool = reader
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM owner_identity WHERE singleton=1 AND id=?)",
            [owner],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if !matches {
        return Err(s3_error!(InternalError));
    }
    Ok(reader)
}

pub(super) fn execute(
    db: &mut Connection,
    i: CopyObjectInput,
    store: &Store,
    kms: Option<String>,
    admin_kms: bool,
    guest: Option<compat::Peer>,
) -> S3Result<S3Response<CopyObjectOutput>> {
    let CopySource::Bucket {
        bucket: source,
        key,
        version_id,
    } = i.copy_source
    else {
        return Err(s3_error!(NotImplemented));
    };
    if i.acl.as_ref().is_some_and(|a| {
        a.as_str() != "bucket-owner-full-control"
            && !(minio_compat() && a.as_str() == "private")
            && !(compat::public_enabled()
                && matches!(
                    a.as_str(),
                    "public-read" | "public-read-write" | "authenticated-read"
                ))
    }) || i.bucket_key_enabled.is_some()
        || i.grant_full_control.is_some()
        || i.grant_read.is_some()
        || i.grant_read_acp.is_some()
        || i.grant_write_acp.is_some()
        || i.ssekms_encryption_context.is_some()
        || (kms.is_none() && store.unsupported_sse(i.server_side_encryption.as_ref()))
        || i.request_payer.is_some()
        || i.website_redirect_location.is_some()
    {
        return Err(s3_error!(NotImplemented));
    }
    let class = tiering::requested(i.storage_class.as_ref())?;
    let replace = match i.metadata_directive.as_ref().map(|v| v.as_str()) {
        Some("COPY") | None => false,
        Some("REPLACE") => true,
        _ => return Err(s3_error!(InvalidArgument)),
    };
    let include_annotations = match i.annotation_directive.as_ref().map(|d| d.as_str()) {
        None | Some("COPY") => true,
        Some("EXCLUDE") => false,
        _ => return Err(s3_error!(InvalidArgument)),
    };
    let source_key = sealed_parts::customer::parse(
        i.copy_source_sse_customer_algorithm.as_deref(),
        i.copy_source_sse_customer_key.as_deref(),
        i.copy_source_sse_customer_key_md5.as_deref(),
    )?
    .map(|(k, _)| k);
    let customer = sealed_parts::customer::parse(
        i.sse_customer_algorithm.as_deref(),
        i.sse_customer_key.as_deref(),
        i.sse_customer_key_md5.as_deref(),
    )?;
    if (customer.is_some() || source_key.is_some()) && (!minio_compat() || !store.sealed_bodies) {
        return Err(s3_error!(NotImplemented));
    }
    if customer.is_some() && i.server_side_encryption.is_some() {
        return Err(s3_error!(InvalidRequest));
    }
    let tx = versions::begin(db)?;
    if customer.is_some() {
        if !controls::customer_keys(&tx, &i.bucket)? {
            return Err(s3_error!(AccessDenied));
        }
        if versions::enabled(&tx, &i.bucket)?
            || controls::get::<bool>(&tx, &i.bucket, "directory")?.is_some()
            || tiering::lookup(&tx, &i.bucket, None)?.is_some()
        {
            return Err(s3_error!(InvalidBucketState));
        }
    }
    bucket(&tx, &i.bucket)?;
    let delegated = guest.is_some();
    if let Some(peer) = guest {
        // The same grants as a GET of the source and a PUT of the destination,
        // read in the transaction that copies.
        bucket(&tx, &source)?;
        if !policy::public(&tx, &source, &key, peer.1.as_deref())?
            || !compat::allows(&tx, &i.bucket, None, true, Some(peer))?
            || versions::enabled(&tx, &i.bucket)?
            // Neither grant covers annotations, or tags as checked below.
            || tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM annotations WHERE bucket=? AND key=?)",
                    params![source, key],
                    |r| r.get(0),
                )
                .map_err(internal)?
        {
            return Err(s3_error!(AccessDenied));
        }
    }
    let Source {
        row,
        version,
        tag,
        mut mime,
        mut metadata,
        size,
        crc,
        sha,
    } = resolve(
        &tx,
        &source,
        &key,
        version_id.as_deref(),
        download::Conditions {
            guest: None,
            anonymous: false,
            customer: source_key.clone(),
            directory: None,
            event_only: false,
            lock_info: false,
            if_match: i.copy_source_if_match,
            if_none_match: i.copy_source_if_none_match,
            if_modified_since: i.copy_source_if_modified_since,
            if_unmodified_since: i.copy_source_if_unmodified_since,
            part_number: None,
            version_id: None,
        },
        admin_kms,
    )?;
    let seq = version.as_ref().map(|v| v.seq);
    let tags = match i.tagging_directive.as_ref().map(|v| v.as_str()) {
        None | Some("COPY") if i.tagging.is_none() => {
            policy::check(&tx, &source, &key, tags::read_action(version_id.as_deref()))?;
            tags::load(&tx, &source, &key, seq)?
        }
        Some("REPLACE") => tags::parse(i.tagging.as_deref())?,
        _ => return Err(s3_error!(InvalidArgument)),
    };
    if delegated && !tags.is_empty() {
        return Err(s3_error!(AccessDenied));
    }
    policy::put_object(
        &tx,
        &i.bucket,
        &i.key,
        &tags,
        policy::Preconditions::new(i.if_match.as_ref(), i.if_none_match.as_ref())
            .encryption(i.server_side_encryption.is_some()),
    )?;
    check_write(&tx, &i.bucket, &i.key, i.if_match, i.if_none_match)?;
    tags::check_new(&tx, &i.bucket, &i.key, &tags)?;
    let same = source.as_ref() == i.bucket && key.as_ref() == i.key;
    if same && !replace && class.is_none() && (version_id.is_none() || seq.is_none()) {
        return Err(s3_error!(InvalidRequest));
    }
    if replace {
        mime = i.content_type;
        metadata = representation::Extra {
            encoding: representation::encoding(i.content_encoding, false)?,
            language: i.content_language,
            expires: i.expires,
        }
        .encode(&i.metadata, &i.cache_control, &i.content_disposition)?;
    }
    let algorithm = i
        .checksum_algorithm
        .as_ref()
        .map(|v| v.as_str())
        .or_else(|| crc.as_ref().map(Crc::algorithm))
        .unwrap_or(if sha.is_some() { "SHA256" } else { "CRC64NVME" });
    if !matches!(algorithm, "CRC32" | "CRC32C" | "CRC64NVME" | "SHA256") {
        return Err(s3_error!(NotImplemented));
    }
    let lock = versions::Lock::headers(
        &tx,
        &i.bucket,
        &i.key,
        i.object_lock_mode,
        i.object_lock_retain_until_date,
        i.object_lock_legal_hold_status,
    )?;
    store.reserve.body(&tx, Some(&i.bucket), size as u64)?;
    // A versioned source lives in history even when the two names coincide.
    let sealed_self =
        same && seq.is_none() && sealed_parts::bodies::enabled(&tx).map_err(internal)?;
    let in_place = same && seq.is_none() && !sealed_self;
    let sizes = tag
        .split_once('-')
        .map(|(_, count)| download::copy_parts(&tx, &source, &key, seq, size, count))
        .transpose()?;
    let table = if seq.is_some() { "history" } else { "objects" };
    // Writes to another row in objects can invalidate the source BLOB's
    // overflow-page cache. Read that table through an independent WAL snapshot
    // under the existing IMMEDIATE writer lock. History has a separate tree.
    let reader = if !in_place && seq.is_none() && (sealed_self || size > download::CHUNK) {
        Some(live_reader(store, &tx, &source, &key, row, size, &tag)?)
    } else {
        None
    };
    let input = reader.as_ref().unwrap_or(&tx);
    // Publishing the final ETag via UPDATE would rewrite the entire BLOB.
    // A multipart source needs a whole-body MD5 rather than its composite tag.
    let destination_tag = if !in_place && sizes.is_some() {
        let blob = sealed_parts::Reader::open(input, table, row).map_err(internal)?;
        let mut hash = Md5::new();
        let mut buf = vec![0; download::CHUNK];
        for start in (0..size).step_by(download::CHUNK) {
            let n = download::CHUNK.min(size - start);
            blob.read_at_exact(&mut buf[..n], start).map_err(internal)?;
            hash.update(&buf[..n]);
        }
        format!("{:x}", hash.finalize())
    } else {
        tag.clone()
    };
    let dest = if in_place {
        row
    } else if sealed_self {
        // The WAL reader retains the old key and ciphertext. Preserve the
        // parent row so ON DELETE does not discard annotations on self-copy.
        tx.execute(
            "DELETE FROM sealed_live_v1 WHERE bucket=? AND key=?",
            params![i.bucket, i.key],
        )
        .map_err(write_error)?;
        tx.execute("UPDATE objects SET updated=unixepoch(),etag=?,mime=?,metadata=?,data=zeroblob(?) WHERE rowid=?",
            params![destination_tag,mime,metadata,size as i64,row]).map_err(write_error)?;
        row
    } else {
        tx.execute(
            "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,zeroblob(0))",
            params![i.bucket, i.key, destination_tag, mime, metadata],
        )
        .map_err(write_error)?;
        size_object(&tx, size)?
    };
    let (full, composite) = sealed_parts::customer::scope(source_key.as_ref(), || {
        transfer(
            input,
            table,
            row,
            (!in_place).then_some(Output::Object(&tx, dest)),
            size,
            sizes.as_deref(),
            (crc.as_ref().map(Crc::algorithm), sha.is_some()),
        )
    })?;
    drop(reader);
    let checked = composite.as_ref().unwrap_or(&full);
    if (!in_place && destination_tag != full.etag)
        || checked.etag != tag
        || crc.is_some_and(|c| !c.verified(&full, checked))
        || sha.is_some_and(|s| s != checked.sha)
    {
        return Err(s3_error!(BadDigest));
    }
    let Digests {
        etag,
        crc: full_crc,
        castagnoli,
        nvme,
        sha: full_sha,
    } = full;
    if in_place || sealed_self {
        tx.execute(
            "DELETE FROM object_parts WHERE bucket=? AND key=?",
            params![i.bucket, i.key],
        )
        .map_err(write_error)?;
        tx.execute(
            "DELETE FROM object_checksums WHERE bucket=? AND key=?",
            params![i.bucket, i.key],
        )
        .map_err(write_error)?;
        // A copy takes only the class it names, as after any other write.
        tx.execute(
            "DELETE FROM local_tiers WHERE bucket=? AND key=?",
            params![i.bucket, i.key],
        )
        .map_err(write_error)?;
    }
    let updated = if in_place {
        tx.query_row(
            "UPDATE objects SET updated=unixepoch(),etag=?,mime=?,metadata=? WHERE rowid=? RETURNING updated",
            params![etag, mime, metadata, dest], |r| r.get(0)
        ).map_err(write_error)?
    } else {
        tx.query_row("SELECT updated FROM objects WHERE rowid=?", [dest], |r| {
            r.get(0)
        })
        .map_err(internal)?
    };
    let crc = match algorithm {
        "CRC32" => Some(Crc::Crc32(full_crc)),
        "CRC32C" => Some(Crc::Castagnoli(castagnoli)),
        "CRC64NVME" => Some(Crc::Nvme(nvme)),
        _ => None,
    };
    let checksum_sha256 = (algorithm == "SHA256").then_some(full_sha);
    tx.execute(
        "INSERT INTO object_checksums VALUES(?,?,?,?)",
        params![i.bucket, i.key, crc, checksum_sha256],
    )
    .map_err(write_error)?;
    let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) = Crc::fields(crc);
    let destination_version = versions::record(&tx, &i.bucket, &i.key, lock)?;
    let kms = sealed_parts::kms::finish(
        &tx,
        &i.bucket,
        &i.key,
        kms,
        admin_kms,
        customer.is_some()
            || i.server_side_encryption
                .as_ref()
                .is_some_and(|v| v.as_str() != "aws:kms"),
    )?;
    if let Some((key, _)) = &customer {
        sealed_parts::customer::protect(&tx, &i.bucket, &i.key, key)?;
    }
    if let Some(class) = class {
        tiering::assign(
            &tx,
            &i.bucket,
            &i.key,
            destination_version.as_deref(),
            class,
        )?;
    }
    annotations::copy(
        &tx,
        (&source, &key, version.as_ref().map(|v| v.id.as_str())),
        (&i.bucket, &i.key, destination_version.as_deref()),
        include_annotations,
    )?;
    tags::save(
        &tx,
        &i.bucket,
        &i.key,
        destination_version.as_deref(),
        &tags,
    )?;
    notifications::emit(
        &tx,
        &i.bucket,
        &i.key,
        destination_version.as_deref(),
        "ObjectCreated:Copy",
    )?;
    if let Some(acl @ ("public-read" | "public-read-write" | "authenticated-read")) =
        i.acl.as_ref().map(|a| a.as_str())
    {
        compat::canned(&tx, &i.bucket, Some(&i.key), acl)?;
    }
    tx.commit().map_err(write_error)?;
    Ok(S3Response::new(CopyObjectOutput {
        server_side_encryption: if kms.is_some() {
            Some(ServerSideEncryption::from_static("aws:kms"))
        } else {
            store.sse().filter(|_| customer.is_none())
        },
        ssekms_key_id: kms,
        sse_customer_algorithm: customer.as_ref().map(|_| "AES256".into()),
        sse_customer_key_md5: customer.map(|(_, md5)| md5),
        copy_source_version_id: version.map(|v| v.id),
        version_id: destination_version,
        copy_object_result: Some(CopyObjectResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(time(updated)),
            checksum_crc32,
            checksum_crc32c,
            checksum_crc64nvme,
            checksum_sha256,
            checksum_type: Some(ChecksumType::from_static("FULL_OBJECT")),
            ..Default::default()
        }),
        ..Default::default()
    }))
}

#[derive(Default)]
struct Hashes {
    md5: Md5,
    crc: crc32fast::Hasher,
    castagnoli: Crc32c,
    nvme: Crc64Nvme,
    sha: sha2::Sha256,
}

pub(super) struct Digests {
    pub etag: String,
    pub crc: String,
    pub castagnoli: String,
    pub nvme: [u8; 8],
    pub sha: String,
}

impl Crc {
    pub(super) fn verified(&self, whole: &Digests, parts: &Digests) -> bool {
        let chosen = if self.composite() { parts } else { whole };
        self.matches(&chosen.crc, &chosen.castagnoli, chosen.nvme)
    }
}

impl Hashes {
    fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.crc.update(data);
        self.castagnoli.update(data);
        self.nvme.update(data);
        self.sha.update(data);
    }

    fn verify_block(&mut self, data: &[u8], required: (Option<&str>, bool), etag: bool) {
        if etag {
            self.md5.update(data);
        }
        match required.0 {
            Some("CRC32") => self.crc.update(data),
            Some("CRC32C") => self.castagnoli.update(data),
            Some("CRC64NVME") => self.nvme.update(data),
            _ => {}
        }
        if required.1 {
            self.sha.update(data);
        }
    }

    fn include_part(
        &mut self,
        part: Self,
        expected: &download::StoredPart,
        required: (Option<&str>, bool),
    ) -> S3Result<()> {
        let md5 = part.md5.finalize();
        let crc = part.crc.finalize().to_be_bytes();
        let castagnoli = part.castagnoli.finalize();
        let sha = part.sha.finalize();
        if expected
            .etag
            .as_ref()
            .is_some_and(|v| *v != format!("{md5:x}"))
            || (required.0.is_some() && expected.crc.as_ref().map(Crc::algorithm) != required.0)
            || (required.1 && expected.sha.is_none())
            || expected.crc.as_ref().is_some_and(|v| {
                !v.matches(
                    &STANDARD.encode(crc),
                    &STANDARD.encode(castagnoli),
                    part.nvme.finalize(),
                )
            })
            || expected
                .sha
                .as_ref()
                .is_some_and(|v| *v != STANDARD.encode(sha))
        {
            return Err(s3_error!(BadDigest));
        }
        self.md5.update(md5);
        self.crc.update(&crc);
        self.castagnoli.update(&castagnoli);
        self.sha.update(sha);
        Ok(())
    }

    fn finish(self, suffix: &str) -> Digests {
        Digests {
            etag: format!("{:x}{suffix}", self.md5.finalize()),
            crc: STANDARD.encode(self.crc.finalize().to_be_bytes()) + suffix,
            nvme: self.nvme.finalize(),
            castagnoli: STANDARD.encode(self.castagnoli.finalize()) + suffix,
            sha: STANDARD.encode(self.sha.finalize()) + suffix,
        }
    }
}

// Validate the original multipart digests before publishing a single-part copy.
pub(super) fn transfer(
    db: &Connection,
    table: &str,
    row: i64,
    mut destination: Option<Output<'_>>,
    size: usize,
    sizes: Option<&[download::StoredPart]>,
    required: (Option<&str>, bool),
) -> S3Result<(Digests, Option<Digests>)> {
    let input = sealed_parts::Reader::open(db, table, row).map_err(internal)?;
    let mut output = match &destination {
        Some(Output::Object(writer, dest)) => Some(
            writer
                .blob_open("main", "objects", "data", *dest, false)
                .map_err(write_error)?,
        ),
        _ => None,
    };
    let mut whole = Hashes::default();
    let mut composite = Hashes::default();
    let mut buffer = vec![0; 256 * 1024];
    let mut offset = 0;
    let single = [download::StoredPart {
        etag: None,
        size,
        crc: None,
        sha: None,
    }];
    for expected in sizes.unwrap_or(&single) {
        let end = offset + expected.size;
        let mut part = Hashes::default();
        while offset < end {
            let len = buffer.len().min(end - offset);
            let block = &mut buffer[..len];
            input.read_at_exact(block, offset).map_err(internal)?;
            if let Some(Output::Part(selected)) = &mut destination {
                selected.update(offset, block);
                // For a range the destination has its own digest. Only source
                // algorithms stored on disk are needed for verification.
                whole.verify_block(block, required, sizes.is_none());
            } else {
                whole.update(block);
            }
            if sizes.is_some() {
                part.verify_block(
                    block,
                    (
                        expected.crc.as_ref().map(Crc::algorithm),
                        expected.sha.is_some(),
                    ),
                    true,
                );
            }
            if let Some(out) = &mut output {
                out.write_at(block, offset).map_err(write_error)?;
            }
            offset += len;
            // Only a real copy writes; the scrub and offline checks pass no output.
            #[cfg(test)]
            if offset < size && output.is_some() {
                crate::recovery::interrupt("copy-object");
            }
        }
        if sizes.is_some() {
            composite.include_part(part, expected, required)?;
        }
    }
    if let Some(out) = output {
        out.close().map_err(write_error)?;
    }
    Ok((
        whole.finish(""),
        sizes.map(|p| composite.finish(&format!("-{}", p.len()))),
    ))
}
