//! Directory buckets are local to this installation. Each creation gets a
//! fresh random identity so sessions cannot follow a deleted bucket name.
use super::*;
use hyper::{HeaderMap, Method, Uri};

pub(super) fn requested(i: &CreateBucketInput) -> S3Result<bool> {
    // Validate on creation only so existing path-style buckets remain accessible.
    if i.bucket.contains(".-") || i.bucket.contains("-.") {
        return Err(s3_error!(InvalidBucketName));
    }
    let Some(c) = &i.create_bucket_configuration else {
        return Ok(false);
    };
    if c.bucket.is_none() && c.location.is_none() {
        return Ok(false);
    }
    let (Some(info), Some(zone)) = (&c.bucket, &c.location) else {
        return Err(s3_error!(InvalidArgument));
    };
    if info.type_.as_ref().map(|v| v.as_str()) != Some("Directory")
        || info.data_redundancy.as_ref().map(|v| v.as_str()) != Some("SingleAvailabilityZone")
        || zone.type_.as_ref().map(|v| v.as_str()) != Some("AvailabilityZone")
        || zone.name.as_deref() != Some("local-1")
        || c.location_constraint.is_some()
        || c.tags.is_some()
        || i.object_lock_enabled_for_bucket.is_some()
        || i.object_ownership.is_some()
    {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(true)
}

pub(super) fn register(db: &Connection, b: &str) -> S3Result<()> {
    let id: String = db
        .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
        .map_err(internal)?;
    controls::save(db, b, "directory", &true)?;
    controls::save(db, b, "directory_id", &id)
}

pub(super) fn identity(db: &Connection, b: &str) -> S3Result<String> {
    bucket(db, b)?;
    if controls::get::<bool>(db, b, "directory")? != Some(true) {
        return Err(s3_error!(InvalidBucketState));
    }
    controls::get::<String>(db, b, "directory_id")?
        .filter(|s| s.len() == 32 && s.bytes().all(|v| v.is_ascii_hexdigit()))
        .ok_or_else(|| s3_error!(InternalError))
}

pub(super) fn listing(method: &Method, uri: &Uri, h: &HeaderMap) -> bool {
    *method == Method::GET
        && uri.path() == "/"
        && (uri.query().is_some_and(|q| {
            q.split('&').any(|p| {
                p.starts_with("max-directory-buckets=") || p == "x-id=ListDirectoryBuckets"
            })
        }) || h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("/s3express/aws4_request")))
}

#[derive(Clone)]
pub(super) struct Page {
    pub(super) last: String,
    pub(super) max: i32,
}
impl Page {
    pub(super) fn parse(uri: &Uri) -> S3Result<Self> {
        let mut max = None;
        let mut last = None;
        let mut id = false;
        if let Some(q) = uri.query() {
            for item in q.split('&') {
                let (k, v) = item
                    .split_once('=')
                    .ok_or_else(|| s3_error!(InvalidArgument))?;
                match k {
                    "x-id" if !id && v == "ListDirectoryBuckets" => id = true,
                    "max-directory-buckets" if max.is_none() => {
                        max = Some(
                            v.parse::<i32>()
                                .ok()
                                .filter(|n| (1..=1000).contains(n))
                                .ok_or_else(|| s3_error!(InvalidArgument))?,
                        )
                    }
                    "continuation-token" if last.is_none() => {
                        let text = URL_SAFE_NO_PAD
                            .decode(v)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                            .ok_or_else(|| s3_error!(InvalidArgument))?;
                        last = Some(
                            text.strip_prefix("dir:")
                                .filter(|s| s3s::path::check_bucket_name(s))
                                .ok_or_else(|| s3_error!(InvalidArgument))?
                                .to_owned(),
                        );
                    }
                    _ => return Err(s3_error!(InvalidArgument)),
                }
            }
        }
        Ok(Self {
            max: max.unwrap_or(1000),
            last: last.unwrap_or_default(),
        })
    }

    pub(super) fn xml(self, db: &Connection) -> S3Result<String> {
        use time::format_description::well_known::Rfc3339;
        let mut stmt = db
            .prepare(
                "SELECT b.name,b.created FROM buckets b JOIN bucket_settings s ON b.name=s.bucket
            WHERE s.kind='directory' AND s.value='true' AND b.name>?1 ORDER BY b.name LIMIT ?2",
            )
            .map_err(internal)?;
        let mut rows = stmt
            .query(params![self.last, self.max + 1])
            .map_err(internal)?;
        let mut xml = String::from(
            r#"<ListDirectoryBucketsOutput xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>"#,
        );
        let mut last = String::new();
        let mut more = false;
        for n in 0..=self.max {
            let Some(row) = rows.next().map_err(internal)? else {
                break;
            };
            if n == self.max {
                more = true;
                break;
            }
            last = row.get(0).map_err(internal)?;
            let created = time::OffsetDateTime::from_unix_timestamp(row.get(1).map_err(internal)?)
                .map_err(internal)?
                .format(&Rfc3339)
                .map_err(internal)?;
            if !s3s::path::check_bucket_name(&last) {
                return Err(s3_error!(InternalError));
            }
            xml += &format!(
                "<Bucket><Name>{last}</Name><CreationDate>{created}</CreationDate><BucketRegion>us-east-1</BucketRegion></Bucket>"
            );
        }
        xml += "</Buckets>";
        if more {
            xml += &format!(
                "<ContinuationToken>{}</ContinuationToken>",
                URL_SAFE_NO_PAD.encode(format!("dir:{last}"))
            );
        }
        xml += "</ListDirectoryBucketsOutput>";
        Ok(xml)
    }
}
