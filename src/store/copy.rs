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
) -> S3Result<Source> {
    bucket(tx, source)?;
    policy::read(tx, source, key, version_id)?;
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
    pub(super) fn read_part(
        &self,
        db: &Connection,
        bucket: &str,
        key: &str,
        span: std::ops::Range<usize>,
    ) -> S3Result<Vec<u8>> {
        if span.len() > MAX_PART {
            return Err(s3_error!(EntityTooLarge));
        }
        let table = if self.version.is_some() {
            "history"
        } else {
            "objects"
        };
        let blob = db
            .blob_open("main", table, "data", self.row, true)
            .map_err(internal)?;
        let mut data = vec![0; span.len()];
        if !data.is_empty() {
            blob.read_at_exact(&mut data, span.start)
                .map_err(internal)?;
        }
        if span.len() == self.size {
            let mut hashes = Hashes::default();
            let checked = if let Some((_, count)) = self.tag.split_once('-') {
                let seq = self.version.as_ref().map(|v| v.seq);
                let sizes = download::copy_parts(db, bucket, key, seq, self.size, count)?;
                let mut offset = 0;
                for expected in sizes {
                    let len = expected.size;
                    let mut part = Hashes::default();
                    part.update(&data[offset..offset + len]);
                    hashes.include_part(
                        part,
                        &expected,
                        (self.crc.as_ref().map(Crc::algorithm), self.sha.is_some()),
                    )?;
                    offset += len;
                }
                hashes.finish(&format!("-{count}"))
            } else {
                hashes.update(&data);
                hashes.finish("")
            };
            let invalid_crc = match &self.crc {
                Some(c) if !c.composite() && self.tag.contains('-') => {
                    // Part digests cannot verify a full-object checksum.
                    let mut hash =
                        crc::Stream::new(c.algorithm()).ok_or_else(|| s3_error!(BadDigest))?;
                    hash.update(&data);
                    &hash.finish() != c
                }
                Some(c) => !c.matches(&checked.crc, &checked.castagnoli, checked.nvme),
                None => false,
            };
            if self.tag != checked.etag
                || invalid_crc
                || self.sha.as_ref().is_some_and(|s| s != &checked.sha)
            {
                return Err(s3_error!(BadDigest));
            }
        }
        Ok(data)
    }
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
    let matches: bool = reader.query_row(
        "SELECT EXISTS(SELECT 1 FROM owner_identity WHERE singleton=1 AND id=?) AND
         EXISTS(SELECT 1 FROM objects WHERE rowid=? AND bucket=? AND key=? AND length(data)=? AND etag=?)",
        params![owner, row, bucket, key, size as i64, tag], |r| r.get(0)
    ).map_err(internal)?;
    if !matches {
        return Err(s3_error!(InternalError));
    }
    Ok(reader)
}

pub(super) fn execute(
    db: &mut Connection,
    i: CopyObjectInput,
    store: &Store,
) -> S3Result<S3Response<CopyObjectOutput>> {
    let CopySource::Bucket {
        bucket: source,
        key,
        version_id,
    } = i.copy_source
    else {
        return Err(s3_error!(NotImplemented));
    };
    if i.acl
        .as_ref()
        .is_some_and(|a| a.as_str() != "bucket-owner-full-control")
        || i.bucket_key_enabled.is_some()
        || i.content_encoding.is_some()
        || i.content_language.is_some()
        || i.expires.is_some()
        || i.grant_full_control.is_some()
        || i.grant_read.is_some()
        || i.grant_read_acp.is_some()
        || i.grant_write_acp.is_some()
        || i.copy_source_sse_customer_algorithm.is_some()
        || i.copy_source_sse_customer_key.is_some()
        || i.copy_source_sse_customer_key_md5.is_some()
        || i.sse_customer_algorithm.is_some()
        || i.sse_customer_key.is_some()
        || i.sse_customer_key_md5.is_some()
        || i.ssekms_encryption_context.is_some()
        || i.ssekms_key_id.is_some()
        || i.server_side_encryption.is_some()
        || i.request_payer.is_some()
        || i.website_redirect_location.is_some()
        || i.storage_class.is_some_and(|v| v.as_str() != "STANDARD")
    {
        return Err(s3_error!(NotImplemented));
    }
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
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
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
            event_only: false,
            lock_info: false,
            if_match: i.copy_source_if_match,
            if_none_match: i.copy_source_if_none_match,
            if_modified_since: i.copy_source_if_modified_since,
            if_unmodified_since: i.copy_source_if_unmodified_since,
            part_number: None,
            version_id: None,
        },
    )?;
    let seq = version.as_ref().map(|v| v.seq);
    let tags = match i.tagging_directive.as_ref().map(|v| v.as_str()) {
        None | Some("COPY") if i.tagging.is_none() => tags::load(&tx, &source, &key, seq)?,
        Some("REPLACE") => tags::parse(i.tagging.as_deref())?,
        _ => return Err(s3_error!(InvalidArgument)),
    };
    policy::check(&tx, &i.bucket, &i.key, "s3:PutObject")?;
    check_write(&tx, &i.bucket, &i.key, i.if_match, i.if_none_match)?;
    let same = source.as_ref() == i.bucket && key.as_ref() == i.key;
    if same && !replace && (version_id.is_none() || seq.is_none()) {
        return Err(s3_error!(InvalidRequest));
    }
    if replace {
        mime = i.content_type;
        metadata = encode_metadata(&i.metadata, &i.cache_control, &i.content_disposition)?;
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
    // A versioned source lives in history even when the two names coincide.
    let in_place = same && seq.is_none();
    let sizes = tag
        .split_once('-')
        .map(|(_, count)| download::copy_parts(&tx, &source, &key, seq, size, count))
        .transpose()?;
    let table = if seq.is_some() { "history" } else { "objects" };
    // Writes to another row in objects can invalidate the source BLOB's
    // overflow-page cache. Read that table through an independent WAL snapshot
    // under the existing IMMEDIATE writer lock. History has a separate tree.
    let reader = if !in_place && seq.is_none() && size > download::CHUNK {
        Some(live_reader(store, &tx, &source, &key, row, size, &tag)?)
    } else {
        None
    };
    let input = reader.as_ref().unwrap_or(&tx);
    // Publishing the final ETag via UPDATE would rewrite the entire BLOB.
    // A multipart source needs a whole-body MD5 rather than its composite tag.
    let destination_tag = if !in_place && sizes.is_some() {
        let mut blob = input
            .blob_open("main", table, "data", row, true)
            .map_err(internal)?;
        let mut hash = Md5::new();
        std::io::copy(&mut blob, &mut hash).map_err(internal)?;
        format!("{:x}", hash.finalize())
    } else {
        tag.clone()
    };
    let dest = if in_place {
        row
    } else {
        tx.execute(
            "INSERT OR REPLACE INTO objects VALUES(?,?,unixepoch(),?,?,?,zeroblob(?))",
            params![
                i.bucket,
                i.key,
                destination_tag,
                mime,
                metadata,
                size as i64
            ],
        )
        .map_err(write_error)?;
        tx.last_insert_rowid()
    };
    let (full, composite) = transfer(
        input,
        table,
        row,
        (!in_place).then_some((&tx, dest)),
        size,
        sizes.as_deref(),
        (crc.as_ref().map(Crc::algorithm), sha.is_some()),
    )?;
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
    if in_place {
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
    tx.commit().map_err(write_error)?;
    Ok(S3Response::new(CopyObjectOutput {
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
    destination: Option<(&Connection, i64)>,
    size: usize,
    sizes: Option<&[download::StoredPart]>,
    required: (Option<&str>, bool),
) -> S3Result<(Digests, Option<Digests>)> {
    let input = db
        .blob_open("main", table, "data", row, true)
        .map_err(internal)?;
    let mut output = destination
        .map(|(writer, dest)| writer.blob_open("main", "objects", "data", dest, false))
        .transpose()
        .map_err(write_error)?;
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
            whole.update(block);
            if sizes.is_some() {
                part.update(block);
            }
            if let Some(out) = &mut output {
                out.write_at(block, offset).map_err(write_error)?;
            }
            offset += len;
            #[cfg(test)]
            if offset < size {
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
