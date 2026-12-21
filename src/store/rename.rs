//! Atomic local directory-bucket rename. Defer key references only inside a
//! single IMMEDIATE transaction. A sealed object's key is authenticated data.
use super::*;
use sha2::Sha256;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS rename_receipts(
 bucket TEXT NOT NULL REFERENCES buckets(name) ON DELETE CASCADE,
 token TEXT NOT NULL, request TEXT NOT NULL, expires INTEGER NOT NULL,
 PRIMARY KEY(bucket,token));
CREATE INDEX IF NOT EXISTS receipt_expiry ON rename_receipts(expires);";

fn condition(v: Option<String>) -> S3Result<Option<ETagCondition>> {
    v.map(|s| {
        ETagCondition::parse_http_header(s.as_bytes()).map_err(|_| s3_error!(InvalidArgument))
    })
    .transpose()
}

fn check(
    db: &Connection,
    b: &str,
    k: &str,
    c: download::Conditions,
    required: bool,
) -> S3Result<()> {
    let current = db
        .query_row(
            "SELECT etag,updated FROM objects WHERE bucket=? AND key=?",
            params![b, k],
            |r| Ok((r.get::<_, String>(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    if let Some((tag, updated)) = current {
        c.check_copy(&ETag::Strong(tag), &time(updated))
    } else if required {
        Err(s3_error!(NoSuchKey))
    } else if c.if_match.is_some() || c.if_modified_since.is_some() {
        Err(s3_error!(PreconditionFailed))
    } else {
        Ok(())
    }
}

// Fingerprint the actual conditional headers. An exact retry cannot move a
// second object subsequently written under the same source key.
pub(super) async fn run(store: &Store, r: S3Request<RenameObjectInput>) -> S3Result<()> {
    let mut hash = Sha256::new();
    hash.update(r.input.key.as_bytes());
    for h in [
        "x-amz-rename-source",
        "x-amz-rename-source-if-match",
        "x-amz-rename-source-if-none-match",
        "x-amz-rename-source-if-modified-since",
        "x-amz-rename-source-if-unmodified-since",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "x-amz-client-token",
    ] {
        if r.headers.get_all(h).iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
        if let Some(v) = r.headers.get(h) {
            hash.update([0]);
            hash.update(h.as_bytes());
            hash.update([0]);
            hash.update(v.as_bytes());
        }
    }
    let request = format!("{:x}", hash.finalize());
    let i = r.input;
    let s = store.clone();
    store.run(move |db| execute(db, i, &s, &request)).await
}

fn execute(db: &mut Connection, i: RenameObjectInput, s: &Store, request: &str) -> S3Result<()> {
    let tx = versions::begin(db)?;
    let b = &i.bucket;
    bucket(&tx, b)?;
    if controls::get::<bool>(&tx, b, "directory")? != Some(true) {
        return Err(s3_error!(NotImplemented));
    }
    directory::identity(&tx, b)?;
    if versions::enabled(&tx, b)? || controls::get::<String>(&tx, b, "policy")?.is_some() {
        return Err(s3_error!(AccessDenied));
    }
    let k = percent_encoding::percent_decode_str(
        i.rename_source
            .strip_prefix('/')
            .unwrap_or(&i.rename_source),
    )
    .decode_utf8()
    .map_err(|_| s3_error!(InvalidArgument))?;
    let k = k.as_ref();
    let dest = &i.key;
    sealed_parts::kms::reject(&tx, b, Some(k))?;
    sealed_parts::kms::reject(&tx, b, Some(dest))?;
    sealed_parts::customer::reject(&tx, b, Some(k))?;
    sealed_parts::customer::reject(&tx, b, Some(dest))?;
    if k == dest
        || [k, dest]
            .iter()
            .any(|v| v.is_empty() || v.len() > 1024 || v.ends_with('/') || v.contains('\0'))
    {
        return Err(s3_error!(InvalidArgument));
    }
    if let Some(token) = i.client_token {
        if token.is_empty() || token.len() > 64 || !token.bytes().all(|x| x.is_ascii_graphic()) {
            return Err(s3_error!(InvalidArgument));
        }
        let id = format!("{:x}", Sha256::digest(token.as_bytes()));
        tx.execute("DELETE FROM rename_receipts WHERE expires<=unixepoch()", [])
            .map_err(write_error)?;
        if let Some(prev) = tx
            .query_row(
                "SELECT request FROM rename_receipts WHERE bucket=? AND token=?",
                params![b, id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(internal)?
        {
            if prev == request {
                return Ok(());
            }
            let mut error = S3Error::new(s3s::S3ErrorCode::Custom(
                "IdempotencyParameterMismatch".into(),
            ));
            error.set_status_code(hyper::StatusCode::BAD_REQUEST);
            return Err(error);
        }
        tx.execute(
            "INSERT INTO rename_receipts VALUES(?,?,?,unixepoch()+86400)",
            params![b, id, request],
        )
        .map_err(write_error)?;
    }
    let unsupported: bool = tx
        .query_row(
            "SELECT EXISTS(
         SELECT 1 FROM notification_routes WHERE source=?1 OR target=?1
         UNION ALL SELECT 1 FROM notification_messages WHERE bucket=?1 AND key IN (?2,?3)
         UNION ALL SELECT 1 FROM object_tiers WHERE bucket=?1 AND key IN (?2,?3))",
            params![b, k, dest],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if unsupported {
        return Err(s3_error!(NotImplemented));
    }
    check(
        &tx,
        b,
        k,
        download::Conditions {
            guest: None,
            anonymous: false,
            customer: None,
            directory: None,
            event_only: false,
            lock_info: false,
            part_number: None,
            version_id: None,
            if_match: condition(i.source_if_match)?,
            if_none_match: condition(i.source_if_none_match)?,
            if_modified_since: i.source_if_modified_since,
            if_unmodified_since: i.source_if_unmodified_since,
        },
        true,
    )?;
    check(
        &tx,
        b,
        dest,
        download::Conditions {
            guest: None,
            anonymous: false,
            customer: None,
            directory: None,
            event_only: false,
            lock_info: false,
            part_number: None,
            version_id: None,
            if_match: i.destination_if_match,
            if_none_match: i.destination_if_none_match,
            if_modified_since: i.destination_if_modified_since,
            if_unmodified_since: i.destination_if_unmodified_since,
        },
        false,
    )?;
    let reader = if s.sealed_bodies {
        Some(copy::pinned_reader(s, &tx)?)
    } else {
        None
    };
    tx.execute_batch("PRAGMA defer_foreign_keys=ON")
        .map_err(write_error)?;
    tx.execute(
        "DELETE FROM objects WHERE bucket=? AND key=?",
        params![b, dest],
    )
    .map_err(write_error)?;
    for sql in [
        "UPDATE objects SET key=?3 WHERE bucket=?1 AND key=?2",
        "UPDATE object_checksums SET key=?3 WHERE bucket=?1 AND key=?2",
        "UPDATE object_tags SET key=?3 WHERE bucket=?1 AND key=?2",
        "UPDATE annotations SET key=?3 WHERE live=?1 AND key=?2",
        "UPDATE object_parts SET key=?3 WHERE bucket=?1 AND key=?2",
        "UPDATE completed_parts SET live=?3 WHERE bucket=?1 AND live=?2",
    ] {
        tx.execute(sql, params![b, k, dest]).map_err(write_error)?;
    }
    if let Some(reader) = reader {
        let (row, size) = tx
            .query_row(
                "SELECT rowid,length(data) FROM objects WHERE bucket=? AND key=?",
                params![b, dest],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as usize)),
            )
            .map_err(internal)?;
        tx.execute(
            "DELETE FROM sealed_live_v1 WHERE bucket=? AND key=?",
            params![b, k],
        )
        .map_err(write_error)?;
        copy::transfer(
            &reader,
            "objects",
            row,
            Some(copy::Output::Object(&tx, row)),
            size,
            None,
            (None, false),
        )?;
        sealed_parts::bodies::seal(&tx, "objects", row).map_err(write_error)?;
        sealed_parts::readback(&tx, "objects", row)?;
    }
    metadata::record(&tx, b, k, None, "DELETE")?;
    metadata::record(&tx, b, dest, None, "CREATE")?;
    tx.commit().map_err(write_error)
}
