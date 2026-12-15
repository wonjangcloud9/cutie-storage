use crate::store::Store;
use hyper::{Request, Response, body::Incoming};
use s3s::Body;
use subtle::ConstantTimeEq;
pub async fn render(req: Request<Incoming>, db: Store, auth: &str) -> Response<Body> {
    const POLICY: &str = concat!(
        "default-src 'none'; style-src 'unsafe-inline'; ",
        "frame-ancestors 'none'; base-uri 'none'"
    );
    let builder = Response::builder()
        .header("cache-control", "no-store")
        .header("content-security-policy", POLICY)
        .header("content-type", "text/html; charset=utf-8");
    if !req
        .headers()
        .get("authorization")
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(auth.as_bytes())))
    {
        return builder
            .status(401)
            .header("www-authenticate", "Basic realm=\"Cutie Storage\"")
            .body(Body::empty())
            .unwrap();
    }
    let page = db
        .run(|db| {
            let mut buckets = String::new();
            let mut recent = String::new();
            let mut total = 0i64;
            let mut count = 0i64;
            let mut n = 0;
            let mut stmt = db
                .prepare(
                    "SELECT name,count(key),coalesce(sum(length(data)),0)
 FROM buckets LEFT JOIN objects ON name=bucket GROUP BY name
 ORDER BY name",
                )
                .map_err(s3s::S3Error::internal_error)?;
            let mut rows = stmt.query([]).map_err(s3s::S3Error::internal_error)?;
            while let Some(row) = rows.next().map_err(s3s::S3Error::internal_error)? {
                let name: String = row.get(0).map_err(s3s::S3Error::internal_error)?;
                let c: i64 = row.get(1).map_err(s3s::S3Error::internal_error)?;
                let size: i64 = row.get(2).map_err(s3s::S3Error::internal_error)?;
                total += size;
                count += c;
                n += 1;
                buckets += &format!(
                    "<tr><td>{}</td><td>{c}</td><td>{}</td></tr>",
                    escape(&name),
                    units(size)
                );
            }
            let mut stmt = db
                .prepare(
                    "SELECT bucket,key,length(data),datetime(updated,'unixepoch')
 FROM objects
 ORDER BY updated DESC,rowid DESC LIMIT 50",
                )
                .map_err(s3s::S3Error::internal_error)?;
            for row in stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(s3s::S3Error::internal_error)?
            {
                let (b, k, s, t) = row.map_err(s3s::S3Error::internal_error)?;
                recent += &format!(
                    "<tr><td><small>{}/</small>{}</td><td>{}</td><td>{t}</td></tr>",
                    escape(&b),
                    escape(&k),
                    units(s)
                );
            }
            if n == 0 {
                buckets =
                    "<tr><td colspan=3>Create your first bucket with the S3 API.</td></tr>".into()
            }
            if count == 0 {
                recent = "<tr><td colspan=3>No objects yet.</td></tr>".into()
            }
            let used = units(total);
            Ok(format!(
                include_str!("console.html"),
                n = n,
                count = count,
                used = used,
                buckets = buckets,
                recent = recent
            ))
        })
        .await;
    match page {
        Ok(html) => builder.body(html.into()).unwrap(),
        Err(_) => builder.status(500).body(Body::empty()).unwrap(),
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
fn units(n: i64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    for u in ["KiB", "MiB", "GiB", "TiB"] {
        v /= 1024.;
        if v < 1024. {
            return format!("{v:.1} {u}");
        }
    }
    format!("{n} B")
}
