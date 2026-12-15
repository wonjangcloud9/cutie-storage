use super::*;
use hyper::body::Bytes;
use tokio::sync::mpsc;

const CHUNK: usize = 256 * 1024;

impl Store {
    pub(super) async fn read(
        &self,
        b: String,
        k: String,
        body: bool,
        range: Option<Range>,
        checksum_mode: bool,
    ) -> S3Result<GetObjectOutput> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            // Pin one SQLite snapshot for both the response headers and all body bytes.
            let db = Connection::open_with_flags(
                path.as_ref(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(internal)?;
            db.execute_batch("PRAGMA cache_size=-1024; BEGIN DEFERRED")
                .map_err(internal)?;
            bucket(&db, &b)?;
            let (updated, etag, mime, metadata, size, rowid, crc32, sha256) = db
                .query_row(
                    "SELECT updated,etag,mime,metadata,length(data),objects.rowid, crc32, sha256
 FROM objects LEFT JOIN object_checksums USING(bucket,key)
 WHERE bucket=?1 AND key=?2",
                    params![b, k],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, Option<String>>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(internal)?
                .ok_or_else(|| s3_error!(NoSuchKey))?;
            let n = size as u64;
            let span = match range.as_ref() {
                Some(r) => r.check(n)?,
                None => 0..n,
            };
            let include_checksum = checksum_mode && range.is_none();
            let content_range =
                range.map(|_| format!("bytes {}-{}/{n}", span.start, span.end.saturating_sub(1)));
            let payload = if body {
                Some(stream_blob(
                    db,
                    rowid,
                    span.start as usize,
                    span.end as usize,
                )?)
            } else {
                None
            };
            let composite =
                include_checksum && etag.contains('-') && (crc32.is_some() || sha256.is_some());
            Ok(GetObjectOutput {
                body: payload,
                checksum_type: composite.then(|| ChecksumType::from_static("COMPOSITE")),
                content_length: Some((span.end - span.start) as i64),
                content_range,
                checksum_crc32: crc32.filter(|_| include_checksum),
                checksum_sha256: sha256.filter(|_| include_checksum),
                accept_ranges: Some("bytes".into()),
                last_modified: Some(time(updated)),
                e_tag: Some(ETag::Strong(etag)),
                content_type: mime,
                metadata: serde_json::from_str(&metadata).map_err(internal)?,
                ..Default::default()
            })
        })
        .await
        .map_err(internal)?
    }
}

// Called on a blocking worker. Small reads finish before returning to Hyper.
// For larger reads, closing the channel releases the transaction on disconnect.
fn stream_blob(db: Connection, row: i64, start: usize, end: usize) -> S3Result<StreamingBlob> {
    let first_end = (start + CHUNK).min(end);
    let mut first = vec![0; first_end - start];
    if !first.is_empty() {
        let blob = db
            .blob_open("main", "objects", "data", row, true)
            .map_err(internal)?;
        blob.read_at_exact(&mut first, start).map_err(internal)?;
    }
    if first_end == end {
        return Ok(StreamingBlob::from_bytes(first.into()));
    }
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    tx.try_send(Ok(first.into())).map_err(internal)?;
    tokio::task::spawn_blocking(move || {
        let produce = || -> rusqlite::Result<()> {
            let blob = db.blob_open("main", "objects", "data", row, true)?;
            for pos in (first_end..end).step_by(CHUNK) {
                let mut bytes = vec![0; (end - pos).min(CHUNK)];
                blob.read_at_exact(&mut bytes, pos)?;
                if tx.blocking_send(Ok(bytes.into())).is_err() {
                    break;
                }
            }
            Ok(())
        };
        if let Err(err) = produce() {
            eprintln!("download read error: {err}");
            let _ = tx.blocking_send(Err(std::io::Error::other("object read failed")));
        }
    });
    Ok(StreamingBlob::wrap(futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|chunk| (chunk, rx)) },
    )))
}
