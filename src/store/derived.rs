//! Derive content only through the normal policy-checked, decrypted GET.
use super::*;
use aws_lc_rs::digest;
use hyper::body::Bytes;

const MAX_CSV: usize = 8 * 1024 * 1024;
const PIECE: usize = 256 * 1024;

async fn object<T>(
    store: &impl S3,
    req: S3Request<T>,
    bucket: String,
    key: String,
) -> S3Result<GetObjectOutput> {
    let input = GetObjectInput::builder()
        .bucket(bucket)
        .key(key)
        .build()
        .map_err(internal)?;
    Ok(store.get_object(req.map_input(|_| input)).await?.output)
}

pub(super) async fn torrent(
    store: &impl S3,
    req: S3Request<GetObjectTorrentInput>,
) -> S3Result<GetObjectTorrentOutput> {
    if req.input.request_payer.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let bucket = req.input.bucket.clone();
    let key = req.input.key.clone();
    let mut value = object(store, req, bucket, key.clone()).await?;
    let name = key
        .rsplit('/')
        .next()
        .filter(|s| {
            !matches!(*s, "" | "." | "..")
                && !s.contains(['\\', ':'])
                && !s.chars().any(char::is_control)
        })
        .unwrap_or("object");
    let mut body = value.body.take().ok_or_else(|| s3_error!(InternalError))?;
    // SHA-1 is only the v1 wire format's piece identifier. Never use it
    // to verify storage integrity or to authorize access.
    let mut pieces = Vec::new();
    let mut hash = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    let mut n = 0usize;
    while let Some(bytes) = body.try_next().await.map_err(internal)? {
        let mut chunk = bytes.as_ref();
        while !chunk.is_empty() {
            let (part, rest) = chunk.split_at(chunk.len().min(PIECE - n % PIECE));
            hash.update(part);
            n += part.len();
            if n.is_multiple_of(PIECE) {
                pieces.extend_from_slice(hash.finish().as_ref());
                hash = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
            }
            chunk = rest;
        }
    }
    if value.content_length != Some(n as i64) {
        return Err(s3_error!(InternalError));
    }
    if !n.is_multiple_of(PIECE) {
        pieces.extend_from_slice(hash.finish().as_ref());
    }
    let mut meta = format!(
        "d4:infod6:lengthi{n}e4:name{}:{name}12:piece lengthi{PIECE}e6:pieces{}:",
        name.len(),
        pieces.len()
    )
    .into_bytes();
    meta.extend(pieces);
    meta.extend_from_slice(b"7:privatei1eee");
    Ok(GetObjectTorrentOutput {
        body: Some(StreamingBlob::from_bytes(meta.into())),
        request_charged: None,
    })
}

struct Query {
    statement: super::select::Statement,
    // IGNORE skips the header; USE also makes its names available.
    header: Option<bool>,
}

// Splits one CSV record. Quoted fields keep their quotes; see select::unquote.
fn split(line: &str) -> S3Result<Vec<&str>> {
    let mut fields = Vec::new();
    let mut rest = line;
    loop {
        if fields.len() == 1024 {
            return Err(s3_error!(InvalidArgument));
        }
        let mut quoted = rest.starts_with('"');
        let mut end = usize::from(quoted);
        let bytes = rest.as_bytes();
        while end < bytes.len() {
            if bytes[end] == b'"' {
                if !quoted {
                    return Err(s3_error!(InvalidArgument));
                }
                if bytes.get(end + 1) == Some(&b'"') {
                    end += 2;
                    continue;
                }
                quoted = false;
                end += 1;
                if end < bytes.len() && bytes[end] != b',' {
                    return Err(s3_error!(InvalidArgument));
                }
                break;
            }
            if !quoted && bytes[end] == b',' {
                break;
            }
            end += 1;
        }
        if quoted {
            return Err(s3_error!(InvalidArgument));
        }
        fields.push(&rest[..end]);
        if end == rest.len() {
            break;
        }
        rest = &rest[end + 1..];
    }
    Ok(fields)
}

impl Query {
    fn parse(r: &SelectObjectContentRequest) -> S3Result<Self> {
        let input = &r.input_serialization;
        let output = &r.output_serialization;
        let (Some(csv), Some(out)) = (&input.csv, &output.csv) else {
            return Err(s3_error!(NotImplemented));
        };
        if r.expression_type.as_str() != "SQL"
            || r.scan_range.is_some()
            || r.request_progress
                .as_ref()
                .and_then(|p| p.enabled)
                .unwrap_or(false)
            || input.json.is_some()
            || input.parquet.is_some()
            || output.json.is_some()
            || input
                .compression_type
                .as_ref()
                .is_some_and(|v| v.as_str() != "NONE")
            || csv.allow_quoted_record_delimiter == Some(true)
            || csv.comments.as_deref().is_some_and(|c| c != "#")
            || out
                .quote_fields
                .as_ref()
                .is_some_and(|v| v.as_str() != "ASNEEDED")
            || [&csv.field_delimiter, &out.field_delimiter]
                .iter()
                .any(|v| v.as_deref().is_some_and(|c| c != ","))
            || [&csv.record_delimiter, &out.record_delimiter]
                .iter()
                .any(|v| v.as_deref().is_some_and(|c| c != "\n"))
            || [
                &csv.quote_character,
                &csv.quote_escape_character,
                &out.quote_character,
                &out.quote_escape_character,
            ]
            .iter()
            .any(|v| v.as_deref().is_some_and(|c| c != "\""))
        {
            return Err(s3_error!(NotImplemented));
        }
        let header = match csv.file_header_info.as_ref().map(|s| s.as_str()) {
            None | Some("NONE") => None,
            Some("IGNORE") => Some(false),
            Some("USE") => Some(true),
            _ => return Err(s3_error!(InvalidArgument)),
        };
        Ok(Self {
            statement: super::select::parse(&r.expression)?,
            header,
        })
    }

    fn execute(mut self, data: &[u8]) -> S3Result<Vec<u8>> {
        use super::select::Projection;
        let text = std::str::from_utf8(data).map_err(|_| s3_error!(InvalidArgument))?;
        let mut lines = text.lines().filter(|l| !l.starts_with('#'));
        let names: Option<Vec<String>> = match self.header {
            None => None,
            Some(use_names) => {
                let first = lines.next().unwrap_or_default();
                let fields = split(first)?;
                use_names.then(|| {
                    fields
                        .iter()
                        .map(|f| f.trim_matches('"').replace("\"\"", "\""))
                        .collect()
                })
            }
        };
        self.statement.bind(names.as_deref())?;
        let statement = &self.statement;
        let mut result = Vec::new();
        let mut matched = 0usize;
        for line in lines {
            if matched >= statement.limit {
                break;
            }
            if line.len() > 1024 * 1024 {
                return Err(s3_error!(EntityTooLarge));
            }
            let fields = split(line)?;
            if !statement.matches(&fields)? {
                continue;
            }
            matched += 1;
            match &statement.projection {
                Projection::Count => continue,
                Projection::All => result.extend_from_slice(line.as_bytes()),
                Projection::Columns(columns) => {
                    for (i, column) in columns.iter().enumerate() {
                        if i > 0 {
                            result.push(b',');
                        }
                        let index = super::select::resolve(column, None)?;
                        let v = fields
                            .get(index)
                            .ok_or_else(|| s3_error!(InvalidArgument))?;
                        result.extend_from_slice(v.as_bytes());
                    }
                }
            }
            result.push(b'\n');
            if result.len() > MAX_CSV {
                return Err(s3_error!(EntityTooLarge));
            }
        }
        if statement.projection == Projection::Count {
            result = format!("{matched}\n").into_bytes();
        }
        Ok(result)
    }
}

pub(super) async fn select(
    store: &impl S3,
    req: S3Request<SelectObjectContentInput>,
) -> S3Result<SelectObjectContentOutput> {
    let i = &req.input;
    if i.sse_customer_algorithm.is_some()
        || i.sse_customer_key.is_some()
        || i.sse_customer_key_md5.is_some()
    {
        return Err(s3_error!(NotImplemented));
    }
    let query = Query::parse(&i.request)?;
    let (bucket, key) = (i.bucket.clone(), i.key.clone());
    let value = object(store, req, bucket, key).await?;
    if value.content_length.unwrap_or_default() > MAX_CSV as i64 {
        return Err(s3_error!(EntityTooLarge));
    }
    let mut body = value.body.ok_or_else(|| s3_error!(InternalError))?;
    let mut data = Vec::new();
    while let Some(chunk) = body.try_next().await.map_err(internal)? {
        if chunk.len() > MAX_CSV - data.len() {
            return Err(s3_error!(EntityTooLarge));
        }
        data.extend_from_slice(&chunk);
    }
    let n = data.len() as i64;
    if Some(n) != value.content_length {
        return Err(s3_error!(InternalError));
    }
    let output = tokio::task::spawn_blocking(move || query.execute(&data))
        .await
        .map_err(internal)??;
    let stats = Stats {
        bytes_processed: Some(n),
        bytes_scanned: Some(n),
        bytes_returned: Some(output.len() as i64),
    };
    let mut events = Vec::new();
    for block in output.chunks(64 * 1024) {
        events.push(Ok(SelectObjectContentEvent::Records(RecordsEvent {
            payload: Some(Bytes::copy_from_slice(block)),
        })));
    }
    events.push(Ok(SelectObjectContentEvent::Stats(StatsEvent {
        details: Some(stats),
    })));
    events.push(Ok(SelectObjectContentEvent::End(EndEvent {})));
    Ok(SelectObjectContentOutput {
        payload: Some(SelectObjectContentEventStream::new(
            futures_util::stream::iter(events),
        )),
    })
}

#[cfg(test)]
#[test]
fn fuzz_csv_records() {
    let seeds: &[&[u8]] = &[b"1,\"a,b\",x", b"\"\"\"q\"\"\",,", b"plain"];
    let dictionary: &[&[u8]] = &[b"\"", b",", b"\"\"", b"\r", "\u{d55c}".as_bytes()];
    crate::fuzzing::run("csv", 2, 20_000, seeds, dictionary, |data| {
        if let Ok(fields) = split(&String::from_utf8_lossy(data)) {
            assert!(fields.len() <= 1024);
        }
    });
}
