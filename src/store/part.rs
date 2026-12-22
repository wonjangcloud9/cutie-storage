//! GetPart binds a signed upload ID to a staged or completed part. Never
//! fall back to a GET of the current object if that ID is no longer present.
use super::*;
pub(crate) mod control;
pub(crate) mod response;
use crate::security::{PartAccess, Policy, RouteTarget, authorize_route};
use hyper::{HeaderMap, Method, Uri, http::Extensions};
use s3s::{Body, route::S3Route};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS completed_parts(
 upload TEXT NOT NULL, number INTEGER NOT NULL, bucket TEXT NOT NULL,
 live TEXT, seq INTEGER, etag TEXT NOT NULL,
 PRIMARY KEY(upload,number), CHECK((live IS NULL)!=(seq IS NULL)),
 FOREIGN KEY(bucket,live,number) REFERENCES object_parts(bucket,key,number) ON DELETE CASCADE,
 FOREIGN KEY(seq,number) REFERENCES history_parts(seq,number) ON DELETE CASCADE);
CREATE UNIQUE INDEX IF NOT EXISTS completed_live ON completed_parts(bucket,live,number);
CREATE UNIQUE INDEX IF NOT EXISTS completed_history ON completed_parts(seq,number);";

enum Backend {
    Sql(Store),
    Stripe(stripe::Engine),
}
pub(crate) struct Route {
    db: Backend,
    policy: Option<Policy>,
}

impl Route {
    pub(crate) fn stripe(engine: stripe::Engine, policy: Option<&Policy>) -> Self {
        Self {
            db: Backend::Stripe(engine),
            policy: policy.cloned(),
        }
    }
    async fn existing(&self, name: String) -> S3Result<()> {
        match &self.db {
            Backend::Sql(db) => db.existing(name).await,
            Backend::Stripe(engine) => engine.existing(name).await,
        }
    }

    pub(crate) fn new(db: Store, policy: Option<&Policy>) -> Self {
        Self {
            db: Backend::Sql(db),
            policy: policy.cloned(),
        }
    }
}

#[derive(Clone)]
struct Input {
    bucket: String,
    key: String,
    upload: String,
    number: i32,
    range: Option<Range>,
    checksums: bool,
    access: PartAccess,
}

fn decode(raw: &str) -> S3Result<std::borrow::Cow<'_, str>> {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| s3_error!(InvalidArgument))
}

fn fields(uri: &Uri) -> impl Iterator<Item = (&str, &str)> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .map(|s| s.split_once('=').unwrap_or((s, "")))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> S3Result<Option<&'a str>> {
    if headers.get_all(name).iter().count() > 1 {
        return Err(s3_error!(InvalidRequest));
    }
    headers
        .get(name)
        .map(|h| h.to_str().map_err(|_| s3_error!(InvalidRequest)))
        .transpose()
}

// s3s 0.17 has no operation for this subresource. Intercept every method
// so unsupported writes cannot fall through to a bucket operation.
#[derive(Clone)]
struct DefaultStorageClass(String);
#[derive(Clone)]
struct Flush(String);
fn flush(method: &Method, uri: &Uri) -> bool {
    matches!(*method, Method::GET | Method::POST | Method::PUT)
        && matches!(uri.query(), Some("logging" | "logging="))
        && access_log::ceph::enabled()
}

fn storage_class_query(uri: &Uri) -> bool {
    fields(uri).any(|(k, _)| decode(k).is_ok_and(|key| key == "default-storage-class"))
}

#[async_trait::async_trait]
impl S3Route for Route {
    fn is_match(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        _: &mut Extensions,
    ) -> bool {
        flush(method, uri)
            || response::matches(method, uri, headers)
            || directory::listing(method, uri, headers)
            || control::matches(uri, headers)
            || storage_class_query(uri)
            || *method == Method::GET
                && fields(uri).any(|(k, _)| decode(k).is_ok_and(|key| key == "part"))
    }

    async fn check_access(&self, req: &mut S3Request<Body>) -> S3Result<()> {
        if response::matches(&req.method, &req.uri, &req.headers) {
            return response::authorize(req, self.policy.as_ref()).await;
        }
        if directory::listing(&req.method, &req.uri, &req.headers) {
            if req.extensions.get::<crate::addressing::Bucket>().is_some()
                || !req.headers.contains_key("authorization")
            {
                return Err(s3_error!(InvalidRequest));
            }
            authorize_route(self.policy.as_ref(), req, "", RouteTarget::Directories).await?;
            req.extensions.insert(directory::Page::parse(&req.uri)?);
            return Ok(());
        }
        if control::matches(&req.uri, &req.headers) {
            return control::authorize(req, self.policy.as_ref()).await;
        }
        let host_bucket = req
            .extensions
            .get::<crate::addressing::Bucket>()
            .map(|b| b.0.as_str());
        let path = s3s::path::parse_virtual_hosted_style(host_bucket, &decode(req.uri.path())?)
            .map_err(|_| s3_error!(InvalidArgument))?;
        if flush(&req.method, &req.uri) {
            if self.policy.is_some()
                || req.credentials.is_none()
                || req.service.as_deref() != Some("s3")
                || !req.headers.contains_key("authorization")
            {
                return Err(s3_error!(AccessDenied));
            }
            req.extensions.insert(Flush(
                path.as_bucket()
                    .ok_or_else(|| s3_error!(InvalidRequest))?
                    .to_string(),
            ));
            return Ok(());
        }
        if storage_class_query(&req.uri) {
            let bucket = path.as_bucket().ok_or_else(|| s3_error!(InvalidRequest))?;
            let mut seen = false;
            let operation = match req.method {
                Method::GET => "GetBucketDefaultStorageClass",
                Method::PUT => "PutBucketDefaultStorageClass",
                _ => return Err(s3_error!(MethodNotAllowed)),
            };
            for (k, v) in fields(&req.uri) {
                match decode(k)?.as_ref() {
                    "default-storage-class" if !seen && v.is_empty() => seen = true,
                    "x-id" if v == operation => {}
                    name if name.starts_with("X-Amz-") => {}
                    _ => return Err(s3_error!(InvalidRequest)),
                }
            }
            authorize_route(self.policy.as_ref(), req, bucket, RouteTarget::StorageClass).await?;
            if req.headers.contains_key("x-amz-request-payer") {
                return Err(s3_error!(NotImplemented));
            }
            req.extensions
                .insert(DefaultStorageClass(bucket.to_owned()));
            return Ok(());
        }
        let (bucket, key) = path.as_object().ok_or_else(|| s3_error!(InvalidRequest))?;
        let (mut marker, mut id, mut part) = (false, None, None);
        for (k, v) in fields(&req.uri) {
            match decode(k)?.as_ref() {
                "part" if !marker && v.is_empty() => marker = true,
                "uploadId" if id.is_none() && !v.is_empty() => id = Some(decode(v)?.into_owned()),
                "partNumber" if part.is_none() => {
                    part = Some(
                        decode(v)?
                            .parse::<i32>()
                            .map_err(|_| s3_error!(InvalidArgument))?,
                    )
                }
                "x-id" if v == "GetPart" => {}
                name if name.starts_with("X-Amz-") => {}
                _ => return Err(s3_error!(InvalidRequest)),
            }
        }
        let upload = id.ok_or_else(|| s3_error!(InvalidArgument))?;
        let number = part
            .filter(|n| (1..=10000).contains(n))
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let access = authorize_route(
            self.policy.as_ref(),
            req,
            bucket,
            RouteTarget::Part(key, &upload),
        )
        .await?;
        if req.headers.contains_key("x-amz-request-payer")
            || req.headers.keys().any(|k| k.as_str().starts_with("if-"))
        {
            return Err(s3_error!(NotImplemented));
        }
        let checksums = match header(&req.headers, "x-amz-checksum-mode")? {
            None => false,
            Some("ENABLED") => true,
            _ => return Err(s3_error!(InvalidArgument)),
        };
        let range = header(&req.headers, "range")?
            .map(|s| Range::parse(s).map_err(|_| s3_error!(InvalidRange)))
            .transpose()?;
        req.extensions.insert(Input {
            bucket: bucket.into(),
            key: key.into(),
            upload,
            number,
            range,
            checksums,
            access,
        });
        Ok(())
    }

    async fn call(&self, mut req: S3Request<Body>) -> S3Result<S3Response<Body>> {
        if let Some(Flush(b)) = req.extensions.remove::<Flush>() {
            let Backend::Sql(store) = &self.db else {
                return Err(s3_error!(NotImplemented));
            };
            if req.method == Method::PUT {
                return access_log::ceph::put(store, b, req).await;
            }
            if req.method == Method::GET {
                return access_log::ceph::configuration(store, b).await;
            }
            return access_log::ceph::commit(store, b).await;
        }
        if let Some(callback) = req.extensions.remove::<response::Callback>() {
            return response::deliver(callback);
        }
        if let Some(page) = req.extensions.remove::<directory::Page>() {
            let xml = match &self.db {
                Backend::Sql(store) => store.snapshot(move |db| page.xml(&db)).await?,
                Backend::Stripe(engine) => engine.directories(page).await?,
            };
            let mut out = S3Response::new(Body::from(xml));
            out.headers.insert(
                "content-type",
                hyper::header::HeaderValue::from_static("application/xml"),
            );
            return Ok(out);
        }
        if let Some(input) = req.extensions.remove::<control::Input>() {
            return match &self.db {
                Backend::Sql(db) => control::call(db, input).await,
                Backend::Stripe(engine) => control::stripe(engine, input).await,
            };
        }
        if let Some(DefaultStorageClass(name)) = req.extensions.remove() {
            if req.method == Method::PUT {
                config_xml::verify(&req, "DefaultStorageClassConfiguration")?;
                // The custom route has no generated DTO. Only the single leaf
                // accepted by the structural validator may supply its value.
                let xml = &req
                    .extensions
                    .get::<XmlBody>()
                    .ok_or_else(|| s3_error!(InvalidRequest))?
                    .0;
                let mut reader = quick_xml::Reader::from_reader(xml.as_ref());
                let mut standard = false;
                loop {
                    match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
                        quick_xml::events::Event::Text(t) if !t.as_ref().trim().is_empty() => {
                            match t.as_ref() {
                                "STANDARD" if !standard => standard = true,
                                "INTELLIGENT_TIERING" => return Err(s3_error!(NotImplemented)),
                                _ => return Err(s3_error!(InvalidArgument)),
                            }
                        }
                        quick_xml::events::Event::Eof if standard => break,
                        quick_xml::events::Event::Eof => return Err(s3_error!(MalformedXML)),
                        _ => (),
                    }
                }
                self.existing(name).await?;
                return Ok(S3Response::new(Body::empty()));
            }
            self.existing(name).await?;
            let mut out = S3Response::new(Body::from(concat!(
                    r#"<DefaultStorageClassConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
                    "<DefaultStorageClass>STANDARD</DefaultStorageClass>",
                    "</DefaultStorageClassConfiguration>"
                ).to_owned()));
            out.headers.insert(
                "content-type",
                hyper::header::HeaderValue::from_static("application/xml"),
            );
            return Ok(out);
        }
        let input = req
            .extensions
            .remove::<Input>()
            .ok_or_else(|| s3_error!(AccessDenied))?;
        let (mut out, payload) = match &self.db {
            Backend::Sql(db) => db.snapshot(move |db| read(db, input)).await?,
            Backend::Stripe(engine) => {
                if !matches!(input.access, PartAccess::Admin) {
                    return Err(s3_error!(AccessDenied));
                }
                return engine
                    .part(
                        input.bucket,
                        input.key,
                        input.upload,
                        input.number,
                        input.range,
                        input.checksums,
                    )
                    .await;
            }
        };
        out.output = payload.ready().await?.into();
        Ok(out)
    }
}

struct Part {
    table: &'static str,
    row: i64,
    start: usize,
    size: usize,
    etag: String,
    crc: Option<Crc>,
    sha: Option<String>,
}

fn find(db: &Connection, i: &Input) -> S3Result<(Part, Option<String>)> {
    bucket(db, &i.bucket)?;
    let versioned = versions::enabled(db, &i.bucket)?;
    if versioned && !matches!(i.access, PartAccess::Admin) {
        return Err(s3_error!(AccessDenied));
    }
    let key = params![i.upload, i.bucket, i.key];
    let staged = db
        .query_row(
            "SELECT principal FROM uploads u LEFT JOIN upload_owners o ON u.id=o.upload
        WHERE u.id=? AND u.bucket=? AND u.key=?",
            key,
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(internal)?;
    let (table, version, sql) = if let Some(owner) = staged {
        policy::check(db, &i.bucket, &i.key, "s3:GetIncompleteUpload")?;
        match &i.access {
            PartAccess::Admin => {}
            PartAccess::Writer(name) if owner.as_ref() == Some(name) => {}
            PartAccess::Writer(_) => return Err(s3_error!(NoSuchUpload)),
            PartAccess::Reader => return Err(s3_error!(AccessDenied)),
        }
        policy::staged_read(db, &i.bucket, &i.key, versioned, &i.upload)?;
        (
            "upload_parts",
            None,
            "SELECT rowid,0,length(data),etag,crc32,sha256 FROM upload_parts WHERE upload=?1 AND number=?2",
        )
    } else {
        if !db.table_exists(None, "completed_parts").map_err(internal)? {
            return Err(s3_error!(NoSuchUpload));
        }
        let version = db
            .query_row(
                "SELECT h.id FROM completed_parts c LEFT JOIN history h ON h.seq=c.seq
          WHERE c.upload=?1 AND c.bucket=?2 AND (c.live=?3 OR (h.bucket=?2 AND h.key=?3)) LIMIT 1",
                key,
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| s3_error!(NoSuchUpload))?;
        policy::read(db, &i.bucket, &i.key, version.as_deref())?;
        if version.is_some() != versioned {
            return Err(s3_error!(InternalError));
        }
        if versioned {
            ("history",version,"SELECT h.seq,p.start,p.size,c.etag,p.crc32,p.sha256 FROM completed_parts c
             JOIN history h ON h.seq=c.seq JOIN history_parts p ON p.seq=c.seq AND p.number=c.number
             WHERE c.upload=?1 AND c.number=?2 AND h.bucket=?3 AND h.key=?4 AND h.id=?5 AND c.bucket=?3")
        } else {
            ("objects",None,"SELECT o.rowid,p.start,p.size,c.etag,p.crc32,p.sha256 FROM completed_parts c
             JOIN objects o ON o.bucket=c.bucket AND o.key=c.live JOIN object_parts p ON p.bucket=c.bucket AND p.key=c.live AND p.number=c.number
             WHERE c.upload=?1 AND c.number=?2 AND c.bucket=?3 AND c.live=?4")
        }
    };
    let values = params![i.upload, i.number, i.bucket, i.key, version];
    let mut stmt = db.prepare(sql).map_err(internal)?;
    let part = stmt
        .query_row(&values[..stmt.parameter_count()], |r| {
            Ok(Part {
                table,
                row: r.get(0)?,
                start: r.get::<_, u32>(1)? as usize,
                size: r.get::<_, u32>(2)? as usize,
                etag: r.get(3)?,
                crc: r.get(4)?,
                sha: r.get(5)?,
            })
        })
        .optional()
        .map_err(internal)?
        .ok_or_else(|| {
            let mut error = S3Error::new(s3s::S3ErrorCode::Custom("NoSuchPart".into()));
            error.set_status_code(hyper::StatusCode::NOT_FOUND);
            error
        })?;
    Ok((part, version))
}

fn read(db: Reader, i: Input) -> S3Result<(S3Response<Body>, download::PendingBody)> {
    let (p, version) = find(&db, &i)?;
    if p.size > MAX_BODY {
        return Err(s3_error!(InternalError));
    }
    let blob = sealed_parts::Reader::open(&db, p.table, p.row).map_err(internal)?;
    if p.start > blob.len() || p.size > blob.len() - p.start {
        return Err(s3_error!(InternalError));
    }
    // Verify before releasing bytes, then stream from the same read transaction.
    let mut buf = vec![0; p.size.min(download::CHUNK)];
    let mut md5 = Md5::new();
    let mut sha = p.sha.as_ref().map(|_| sha2::Sha256::new());
    let mut crc = p
        .crc
        .as_ref()
        .map(|c| crc::Stream::new(c.algorithm()).ok_or_else(|| s3_error!(BadDigest)))
        .transpose()?;
    for offset in (0..p.size).step_by(download::CHUNK) {
        let chunk = &mut buf[..(p.size - offset).min(download::CHUNK)];
        blob.read_at_exact(chunk, p.start + offset)
            .map_err(internal)?;
        md5.update(&*chunk);
        if let Some(h) = &mut sha {
            h.update(&*chunk);
        }
        if let Some(h) = &mut crc {
            h.update(chunk);
        }
    }
    drop(blob);
    let etag = format!("{:x}", md5.finalize());
    if etag != p.etag
        || sha.map(|h| STANDARD.encode(h.finalize())) != p.sha
        || crc.map(|h| h.finish()) != p.crc
    {
        return Err(s3_error!(BadDigest));
    }
    let mut bounds = 0..p.size;
    let mut out = S3Response::new(Body::empty());
    let mut set = |name: &'static str, value: String| -> S3Result<()> {
        out.headers.insert(name, value.parse().map_err(internal)?);
        Ok(())
    };
    set("accept-ranges", "bytes".into())?;
    set("etag", format!("\"{etag}\""))?;
    set(
        "x-amz-multipart-upload-status",
        if p.table == "upload_parts" {
            "IN_PROGRESS"
        } else {
            "COMPLETED"
        }
        .into(),
    )?;
    if let Some(v) = version {
        set("x-amz-version-id", v)?;
    }
    if let Some(range) = i.range {
        let span = download::byte_span(&range, p.size as u64)?;
        set(
            "content-range",
            format!("bytes {}-{}/{}", span.start, span.end - 1, p.size),
        )?;
        out.status = Some(hyper::StatusCode::PARTIAL_CONTENT);
        bounds = span.start as usize..span.end as usize;
    } else if i.checksums {
        let (a, b, c) = Crc::fields(p.crc);
        for (name, value) in [
            ("x-amz-checksum-crc32", a),
            ("x-amz-checksum-crc32c", b),
            ("x-amz-checksum-crc64nvme", c),
            ("x-amz-checksum-sha256", p.sha),
        ] {
            if let Some(value) = value {
                set(name, value)?;
            }
        }
    }
    set("content-length", bounds.len().to_string())?;
    let payload = download::stream_blob(
        db,
        p.table,
        p.row,
        p.start + bounds.start,
        p.start + bounds.end,
        None,
    )?;
    Ok((out, payload))
}
