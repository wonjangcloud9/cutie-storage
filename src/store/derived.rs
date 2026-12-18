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
    columns: Vec<usize>,
    limit: usize,
    skip_header: bool,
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
        let skip_header = match csv.file_header_info.as_ref().map(|s| s.as_str()) {
            None | Some("NONE") => false,
            Some("IGNORE" | "USE") => true,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        // No user expression is ever passed to the storage database.
        let text = r.expression.trim().to_ascii_lowercase();
        let words: Vec<_> = text.split_ascii_whitespace().collect();
        let Some(from) = words.iter().position(|w| *w == "from") else {
            return Err(s3_error!(InvalidArgument));
        };
        if words.first() != Some(&"select") || from < 2 || words.get(from + 1) != Some(&"s3object")
        {
            return Err(s3_error!(InvalidArgument));
        }
        let mut tail = &words[from + 2..];
        if let ["s", rest @ ..] | ["as", "s", rest @ ..] = tail {
            tail = rest;
        }
        let limit = match tail {
            [] => usize::MAX,
            ["limit", n] => n.parse().map_err(|_| s3_error!(InvalidArgument))?,
            _ => return Err(s3_error!(NotImplemented)),
        };
        let projection = words[1..from].join(" ");
        let mut columns = Vec::new();
        if projection != "*" && projection != "s.*" {
            for field in projection.split(',').map(str::trim) {
                let col = field
                    .strip_prefix("s._")
                    .or_else(|| field.strip_prefix('_'))
                    .and_then(|n| n.parse::<usize>().ok())
                    .filter(|n| (1..=1024).contains(n))
                    .ok_or_else(|| s3_error!(InvalidArgument))?;
                if columns.len() == 64 {
                    return Err(s3_error!(InvalidArgument));
                }
                columns.push(col - 1);
            }
        }
        Ok(Self {
            columns,
            limit,
            skip_header,
        })
    }

    fn execute(self, data: &[u8]) -> S3Result<Vec<u8>> {
        let text = std::str::from_utf8(data).map_err(|_| s3_error!(InvalidArgument))?;
        let mut result = Vec::new();
        let mut fields = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .skip(usize::from(self.skip_header))
            .take(self.limit)
        {
            if line.len() > 1024 * 1024 {
                return Err(s3_error!(EntityTooLarge));
            }
            fields.clear();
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
            if self.columns.is_empty() {
                result.extend_from_slice(line.as_bytes());
            } else {
                for (i, &column) in self.columns.iter().enumerate() {
                    if i > 0 {
                        result.push(b',');
                    }
                    let v = fields
                        .get(column)
                        .ok_or_else(|| s3_error!(InvalidArgument))?;
                    result.extend_from_slice(v.as_bytes());
                    if result.len() > MAX_CSV {
                        return Err(s3_error!(EntityTooLarge));
                    }
                }
            }
            result.push(b'\n');
            if result.len() > MAX_CSV {
                return Err(s3_error!(EntityTooLarge));
            }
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
