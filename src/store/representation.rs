//! Object representation headers stay with the metadata authenticated by the
//! body and part keys, including historical versions and unfinished uploads.
use super::*;

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Extra {
    pub encoding: Option<String>,
    pub language: Option<String>,
    pub expires: Option<String>,
}

pub(super) fn unique(headers: &hyper::HeaderMap) -> S3Result<()> {
    for key in [
        "content-encoding",
        "content-language",
        "expires",
        "cache-control",
        "content-disposition",
    ] {
        if headers.get_all(key).iter().count() > 1 {
            return Err(s3_error!(InvalidRequest));
        }
    }
    Ok(())
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn signed_stream(headers: &hyper::HeaderMap) -> bool {
    headers.get("x-amz-content-sha256").is_some_and(|value| {
        value == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
            || value == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
    })
}

// The wire budget includes framing. The decoded object and part limits
// are enforced separately. Signed frames carry a 64-hex-digit HMAC.
pub(crate) fn framing(headers: &hyper::HeaderMap, limit: usize) -> usize {
    let signed = signed_stream(headers);
    if (!signed && !headers.contains_key("x-amz-trailer"))
        || !headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',')
                    .any(|c| c.trim().eq_ignore_ascii_case("aws-chunked"))
            })
    {
        return 0;
    }
    let overhead = if signed { 96 } else { 8 };
    (64 * 1024).max(limit.div_ceil(8192) * overhead + 1024)
}

// Go and Java send the transport coding as a separate field line. Fold
// exactly this pair in wire order, as required by SigV4, before verification.
// Leave all other duplicates for the normal rejection path.
pub(crate) fn fold_transport(headers: &mut hyper::HeaderMap) {
    use hyper::header::{CONTENT_ENCODING, HeaderValue};
    if !headers.contains_key("x-amz-trailer") && !signed_stream(headers) {
        return;
    }
    let values = headers.get_all(CONTENT_ENCODING);
    let mut iter = values.iter().filter_map(|v| v.to_str().ok());
    let (Some(a), Some(b)) = (iter.next(), iter.next()) else {
        return;
    };
    if values.iter().count() != 2
        || !token(a)
        || !token(b)
        || a.eq_ignore_ascii_case("aws-chunked") == b.eq_ignore_ascii_case("aws-chunked")
    {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&format!("{a},{b}")) {
        headers.insert(CONTENT_ENCODING, value);
    }
}

// Only a streaming PUT decoded by the SigV4 layer may carry the transport coding.
// Preserve the order of actual representation codings without decompressing.
pub(super) fn encoding(value: Option<String>, streaming: bool) -> S3Result<Option<String>> {
    let Some(value) = value else { return Ok(None) };
    let mut codings = Vec::new();
    let mut transport = false;
    for coding in value.split(',').map(str::trim) {
        if !token(coding) {
            return Err(s3_error!(InvalidArgument));
        }
        if coding.eq_ignore_ascii_case("aws-chunked") {
            if !streaming || transport {
                return Err(s3_error!(InvalidRequest));
            }
            transport = true;
        } else {
            codings.push(coding);
        }
    }
    Ok((!codings.is_empty()).then(|| codings.join(",")))
}

/// An `Expires` header that clients can use as they sent it.
pub(super) fn expires(value: Option<String>) -> S3Result<Option<String>> {
    if let Some(value) = &value {
        Timestamp::parse(TimestampFormat::HttpDate, value)
            .map_err(|_| s3_error!(InvalidArgument))?;
        hyper::header::HeaderValue::from_str(value).map_err(|_| s3_error!(InvalidArgument))?;
    }
    Ok(value)
}

impl Extra {
    fn empty(&self) -> bool {
        self.encoding.is_none() && self.language.is_none() && self.expires.is_none()
    }

    fn validate(&self) -> S3Result<()> {
        if let Some(value) = &self.language {
            hyper::header::HeaderValue::from_str(value).map_err(|_| s3_error!(InvalidArgument))?;
        }
        expires(self.expires.clone()).map(drop)
    }
    pub(super) fn encode(
        self,
        user: &Option<Metadata>,
        cache: &Option<String>,
        disposition: &Option<String>,
    ) -> S3Result<String> {
        if self.empty() {
            return encode_metadata(user, cache, disposition);
        }
        self.validate()?;
        serde_json::to_string(&(user, cache, disposition, self)).map_err(internal)
    }
}

#[derive(serde::Deserialize)]
pub(super) struct StoredMetadata(
    pub Option<Metadata>,
    pub Option<String>,
    pub Option<String>,
    #[serde(default)] pub Extra,
);

pub(super) fn decode(value: &str) -> S3Result<StoredMetadata> {
    if value.starts_with('[') {
        let stored: StoredMetadata = serde_json::from_str(value).map_err(internal)?;
        stored.3.validate().map_err(|_| s3_error!(InternalError))?;
        encoding(stored.3.encoding.clone(), false).map_err(|_| s3_error!(InternalError))?;
        Ok(stored)
    } else {
        Ok(StoredMetadata(
            serde_json::from_str(value).map_err(internal)?,
            None,
            None,
            Extra::default(),
        ))
    }
}

// The live projection of a versioned key is counted in both objects and
// history. An older reader cannot safely serve any nonzero category.
pub(super) fn check(
    db: &Connection,
) -> Result<serde_json::Map<String, serde_json::Value>, Box<dyn std::error::Error>> {
    let mut extended = serde_json::Map::new();
    for table in ["objects", "history", "uploads"] {
        let mut count = 0_u64;
        if !db.table_exists(Some("main"), table)? {
            continue;
        }
        let mut stmt = db.prepare(&format!(
            "SELECT metadata FROM {table} WHERE metadata IS NOT NULL"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let stored =
                decode(row.get_ref(0)?.as_str()?).map_err(|_| "invalid object metadata")?;
            count += u64::from(!stored.3.empty());
        }
        if count != 0 {
            extended.insert(table.into(), count.into());
        }
    }
    Ok(extended)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{CONTENT_ENCODING, HeaderMap, HeaderValue};

    #[test]
    fn folding_preserves_sigv4_order_and_rejects_other_duplicates() {
        for (first, second) in [("gzip", "aws-chunked"), ("aws-chunked", "gzip")] {
            let mut headers = HeaderMap::new();
            headers.append(CONTENT_ENCODING, HeaderValue::from_static(first));
            headers.append(CONTENT_ENCODING, HeaderValue::from_static(second));
            fold_transport(&mut headers);
            assert!(unique(&headers).is_err());
            headers.insert(
                "x-amz-trailer",
                HeaderValue::from_static("x-amz-checksum-crc32"),
            );
            fold_transport(&mut headers);
            unique(&headers).unwrap();
            let signed = headers[CONTENT_ENCODING].to_str().unwrap();
            assert_eq!(signed, format!("{first},{second}"));
            assert_eq!(
                encoding(Some(signed.into()), true).unwrap().as_deref(),
                Some("gzip")
            );
            headers.append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            fold_transport(&mut headers);
            assert!(unique(&headers).is_err());
        }
        for bad in ["aws-chunked,aws-chunked", "identity,,gzip", "gzip\r\nx:1"] {
            assert!(encoding(Some(bad.into()), true).is_err());
        }
    }
}
