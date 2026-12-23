use crate::store::{Store, capacity};
use crate::transport::Timed;
use hyper::{Request, Response};
use s3s::Body;
use subtle::ConstantTimeEq;
pub async fn render(
    req: Request<Timed>,
    db: Option<Store>,
    stripe: Option<crate::store::stripe::Engine>,
    auth: &str,
    metrics_token: Option<&crate::security::MetricsTokens>,
    read_only: bool,
) -> Response<Body> {
    const POLICY: &str = concat!(
        "default-src 'none'; style-src 'unsafe-inline'; ",
        "frame-ancestors 'none'; base-uri 'none'"
    );
    let builder = Response::builder()
        .header("cache-control", "no-store")
        .header("content-security-policy", POLICY)
        .header("content-type", "text/html; charset=utf-8");
    use sha2::{Digest, Sha256};
    // Public static shell. Object requests use SigV4, never cached Basic auth.
    if req.uri().path() == "/_cutie/files" {
        use base64::{Engine, engine::general_purpose::STANDARD};
        const JS: &str = include_str!("files.js");
        let hash = STANDARD.encode(Sha256::digest(JS.as_bytes()));
        let html = include_str!("files.html")
            .replace("@READ_ONLY@", if read_only { "yes" } else { "no" })
            .replace("@SCRIPT@", JS);
        return Response::builder()
            .header("cache-control", "no-store")
            .header("content-type", "text/html; charset=utf-8")
            .header("x-content-type-options", "nosniff")
            .header("referrer-policy", "no-referrer")
            .header("content-security-policy", format!(
                "{POLICY}; script-src 'sha256-{hash}'; connect-src 'self'; img-src blob:; media-src blob:; frame-src blob:; form-action 'none'; object-src 'none'"
            ))
            .body(Body::from(html)).unwrap();
    }
    let metrics = req.uri().path() == "/_cutie/metrics";
    let mut headers = req.headers().get_all("authorization").iter();
    let credential = headers
        .next()
        .filter(|_| headers.next().is_none())
        .map(|h| h.as_bytes());
    let admin = credential.is_some_and(|v| bool::from(v.ct_eq(auth.as_bytes())));
    let monitor = metrics
        && metrics_token.is_some_and(|expected| {
            credential
                .and_then(|v| v.strip_prefix(b"Bearer "))
                .is_some_and(|raw| {
                    let digest: [u8; 32] = Sha256::digest(raw).into();
                    expected.permits(&digest)
                })
        });
    if metrics {
        let actor = if admin {
            "admin"
        } else if monitor {
            "monitor"
        } else {
            "unauthenticated"
        };
        let _ = crate::audit::CURRENT.try_with(|context| context.metrics(actor));
    }
    if !admin && !monitor {
        return builder
            .status(401)
            .header("www-authenticate", "Basic realm=\"Cutie Storage\"")
            .body(Body::empty())
            .unwrap();
    }
    if metrics {
        return Response::builder()
            .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-content-type-options", "nosniff")
            .body(Body::from({
                let mut text = match (&db, &stripe) {
                    (Some(db), _) => db.request_metrics().await,
                    (_, Some(engine)) => engine.request_metrics(),
                    _ => String::new(),
                };
                crate::telemetry::render(&mut text);
                crate::trace::metrics(&mut text);
                crate::audit_export::metrics(&mut text);
                text
            }))
            .unwrap();
    }
    let Some(db) = db else {
        return builder.status(404).body(Body::empty()).unwrap();
    };
    let database_size = db
        .database_bytes()
        .map(|bytes| units(bytes as i64))
        .unwrap_or_else(|_| "Unavailable".into());
    let reserve = db.reserve.clone();
    let wal_path = db.wal_path();
    let page = db
        .snapshot(move |db| {
            let wal_size = match std::fs::metadata(wal_path) {
                Ok(file) => units(file.len() as i64),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => units(0),
                Err(_) => "Unavailable".to_owned(),
            };
            let mut buckets = String::new();
            let mut recent = String::new();
            let mut retention = Retention::default();
            let mut history = db.prepare(HISTORY).map_err(s3s::S3Error::internal_error)?;
            let now = (::time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
            let mut total = 0i64;
            let mut count = 0i64;
            let mut n = 0;
            let space = capacity::Space::read(&db).ok();
            let free = space
                .as_ref()
                .map(|s| units(s.available_bytes.min(i64::MAX as u64) as i64))
                .unwrap_or_else(|| "Unavailable".into());
            let mut stmt = db
                .prepare("SELECT name FROM buckets ORDER BY name")
                .map_err(s3s::S3Error::internal_error)?;
            let mut rows = stmt.query([]).map_err(s3s::S3Error::internal_error)?;
            while let Some(row) = rows.next().map_err(s3s::S3Error::internal_error)? {
                let name: String = row.get(0).map_err(s3s::S3Error::internal_error)?;
                let usage =
                    capacity::inventory(&db, &name).map_err(s3s::S3Error::internal_error)?;
                let (c, size) = (usage.objects, usage.body_bytes);
                let estimate = if usage.versioned {
                    if crate::store::versioning_suspended(&db, &name).unwrap_or(false) {
                        "Suspended".into()
                    } else {
                        "Enabled".into()
                    }
                } else if let Some(space) = &space {
                    let need = space.required(&usage, &reserve);
                    let label = if need > space.available_bytes {
                        "Low space"
                    } else {
                        "Estimate"
                    };
                    format!("{label} · {}", units(need.min(i64::MAX as u64) as i64))
                } else {
                    "Unavailable".into()
                };
                retention
                    .add(&mut history, &name, c, size, now)
                    .map_err(s3s::S3Error::internal_error)?;
                total += size;
                count += c;
                n += 1;
                buckets += &format!(
                    "<tr><td>{}</td><td>{c}</td><td>{}</td><td>{estimate}</td></tr>",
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
                    "<tr><td colspan=4>Create your first bucket with the S3 API.</td></tr>".into()
            }
            if count == 0 {
                recent = "<tr><td colspan=3>No objects yet.</td></tr>".into()
            }
            let used = units(total);
            let pending = incomplete_uploads(&db).map_err(s3s::S3Error::internal_error)?;
            Ok(format!(
                include_str!("console.html"),
                mode = if read_only {
                    "Read-only snapshot"
                } else {
                    "Single node"
                },
                database_size = database_size,
                free = free,
                reserve_mib = reserve.bytes / (1024 * 1024),
                retention = retention.html(),
                analytics = analytics(&db).map_err(s3s::S3Error::internal_error)?,
                wal_size = wal_size,
                n = n,
                count = count,
                used = used,
                buckets = buckets,
                pending_count = pending.count,
                pending_size = units(pending.bytes),
                pending_rows = pending.rows,
                recent = recent
            ))
        })
        .await;
    match page {
        Ok(html) => builder.body(html.into()).unwrap(),
        Err(_) => builder.status(500).body(Body::empty()).unwrap(),
    }
}
fn analytics(db: &rusqlite::Connection) -> rusqlite::Result<String> {
    if !db.table_exists(None, "analytics_jobs")? {
        return Ok(String::new());
    }
    let mut stmt = db.prepare(
        "SELECT source,id,objects,bytes,datetime(observed,'unixepoch')
         FROM analytics_jobs WHERE observed IS NOT NULL ORDER BY observed DESC,source,id LIMIT 50",
    )?;
    let mut rows = stmt.query([])?;
    let mut html = String::new();
    while let Some(row) = rows.next()? {
        if html.is_empty() {
            html.push_str("<h2>Storage class analysis</h2><p>Latest daily snapshots · Up to 50 configurations · Current STANDARD objects</p><div><table><tr><th>Bucket / Configuration</th><th>Objects</th><th>Size</th><th>Updated (UTC)</th></tr>");
        }
        html += &format!(
            "<tr><td>{}/{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape(&row.get::<_, String>(0)?),
            escape(&row.get::<_, String>(1)?),
            row.get::<_, i64>(2)?,
            units(row.get(3)?),
            escape(&row.get::<_, String>(4)?)
        );
    }
    if !html.is_empty() {
        html.push_str("</table></div>");
    }
    Ok(html)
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

// The history table includes the live version, including a migrated null version.
// Subtract only visible bodies. A latest delete marker leaves all bodies noncurrent.
const HISTORY: &str = "
 SELECT v.locked, count(h.etag), coalesce(sum(length(h.data)),0),
        count(h.seq) - count(h.etag),
        count(*) FILTER (WHERE h.hold=1),
        count(*) FILTER (WHERE h.until_ms>?2),
        count(*) FILTER (WHERE h.until_ms>?2 AND h.until_ms<=?2+2592000000),
        count(*) FILTER (WHERE h.until_ms<=?2)
 FROM versioning v LEFT JOIN history h ON h.bucket=v.bucket
 WHERE v.bucket=?1 GROUP BY v.bucket";

#[derive(Default)]
struct Retention {
    count: i64,
    bytes: i64,
    rows: String,
}
impl Retention {
    fn add(
        &mut self,
        stmt: &mut rusqlite::Statement<'_>,
        bucket: &str,
        live: i64,
        size: i64,
        now: i64,
    ) -> rusqlite::Result<()> {
        let mut rows = stmt.query(rusqlite::params![bucket, now])?;
        let Some(row) = rows.next()? else {
            return Ok(());
        };
        let state = if row.get::<_, bool>(0)? {
            "Lock enabled"
        } else {
            "Versioned"
        };
        let count = row.get::<_, i64>(1)? - live;
        let bytes = row.get::<_, i64>(2)? - size;
        let markers: i64 = row.get(3)?;
        let holds: i64 = row.get(4)?;
        let active: i64 = row.get(5)?;
        let soon: i64 = row.get(6)?;
        let expired: i64 = row.get(7)?;
        self.count += count;
        self.bytes += bytes;
        self.rows += &format!(
            "<tr><td><bdi>{}</bdi><small>{state}</small></td>\
             <td>{count}</td><td>{}</td><td>{markers}</td><td>{active}</td>\
             <td>{soon}</td><td>{expired}</td><td>{holds}</td></tr>",
            escape(bucket),
            units(bytes)
        );
        Ok(())
    }
    fn html(self) -> String {
        if self.rows.is_empty() {
            return String::new();
        }
        format!(
            "<h2>Version history</h2>\
             <p><b>Noncurrent versions · {} · {}</b><br>\
             Retention counts include current and older versions. Legal holds can outlast retention. Expiry does not delete data.</p>\
             <div><table class=pending><tr><th>Bucket</th><th>Older versions</th>\
             <th>Older data</th><th>Delete markers</th><th>Active retention</th>\
             <th>Due in 30 days</th><th>Expired retention</th><th>Legal holds</th></tr>{}</table></div>",
            self.count,
            units(self.bytes),
            self.rows
        )
    }
}

struct Pending {
    count: i64,
    bytes: i64,
    rows: String,
}

fn incomplete_uploads(db: &rusqlite::Connection) -> rusqlite::Result<Pending> {
    // Compute totals independently so SQLite can keep only the oldest 50 rows.
    let mut pending = db.query_row(
        "SELECT (SELECT count(*) FROM uploads), coalesce(sum(length(data)),0) FROM upload_parts",
        [],
        |row| {
            Ok(Pending {
                count: row.get(0)?,
                bytes: row.get(1)?,
                rows: String::new(),
            })
        },
    )?;
    let mut query = db.prepare(
        "WITH pending AS (
            SELECT u.id, u.bucket, u.key, u.created, count(p.number) AS parts,
                   coalesce(sum(length(p.data)),0) AS bytes, max(p.updated) AS latest
            FROM uploads u LEFT JOIN upload_parts p ON p.upload=u.id
            GROUP BY u.id
         )
         SELECT id,bucket,key,parts,bytes,unixepoch()-created,
                datetime(latest,'unixepoch')
         FROM pending ORDER BY coalesce(latest,created),id LIMIT 50",
    )?;
    let mut records = query.query([])?;
    while let Some(row) = records.next()? {
        let id = escape(&row.get::<_, String>(0)?);
        let bucket = escape(&row.get::<_, String>(1)?);
        let key = escape(&row.get::<_, String>(2)?);
        let parts: i64 = row.get(3)?;
        let size = units(row.get(4)?);
        let age = age_label(row.get(5)?);
        let last = row
            .get::<_, Option<String>>(6)?
            .unwrap_or_else(|| "No parts yet".into());
        pending.rows += &format!(
            "<tr><td><small>{bucket}</small><bdi>{key}</bdi>\
             <details><summary>Upload ID</summary><code>{id}</code></details></td>\
             <td>{parts}</td><td>{size}</td><td>{age}</td><td>{last}</td></tr>"
        );
    }
    if pending.count == 0 {
        pending.rows = "<tr><td colspan=5>No incomplete uploads.</td></tr>".into();
    }
    Ok(pending)
}

fn age_label(seconds: i64) -> String {
    match seconds {
        ..0 => "Clock skew".into(),
        0..60 => "&lt;1 min".into(),
        60..3600 => format!("{} min", seconds / 60),
        3600..86400 => format!("{} h {} min", seconds / 3600, seconds / 60 % 60),
        _ => format!("{} d {} h", seconds / 86400, seconds / 3600 % 24),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_age_boundaries_and_held_expired_versions() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE versioning(bucket TEXT PRIMARY KEY, locked INTEGER);
            CREATE TABLE history(seq INTEGER PRIMARY KEY,bucket TEXT,etag TEXT,data BLOB,hold INTEGER,until_ms INTEGER);
            INSERT INTO versioning VALUES ('<archive>',1),('empty',0);
            INSERT INTO history VALUES
              (1,'<archive>','old',zeroblob(13),1,1000),
              (2,'<archive>','recent',zeroblob(4),1,2592001000),
              (3,'<archive>','later',zeroblob(5),0,2592001001),
              (4,'<archive>',NULL,NULL,0,NULL);").unwrap();
        let mut query = db.prepare(HISTORY).unwrap();
        let mut report = Retention::default();
        report.add(&mut query, "<archive>", 0, 0, 1000).unwrap();
        report.add(&mut query, "empty", 0, 0, 1000).unwrap();
        report.add(&mut query, "plain", 2, 4, 1000).unwrap();
        let html = report.html();
        assert!(html.contains("&lt;archive&gt;"));
        assert!(!html.contains("plain"));
        assert!(
            html.contains(
                "<td>3</td><td>22 B</td><td>1</td><td>2</td><td>1</td><td>1</td><td>2</td>"
            )
        );
        assert!(html.contains("Versioned</small></td><td>0</td><td>0 B</td>"));
    }

    #[test]
    fn oldest_activity_first_with_totals_across_all_pages() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE uploads(id TEXT PRIMARY KEY,bucket TEXT,key TEXT,created INTEGER);
             CREATE TABLE upload_parts(upload TEXT,number INTEGER,data BLOB,updated INTEGER);
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<51)
             INSERT INTO uploads SELECT i,'test','key-'||i,i FROM n;
             INSERT INTO upload_parts VALUES('1',1,zeroblob(100),1000),('2',1,zeroblob(3),2);",
        )
        .unwrap();
        let result = incomplete_uploads(&db).unwrap();
        assert_eq!((result.count, result.bytes), (51, 103));
        assert_eq!(result.rows.matches("<tr>").count(), 50);
        assert!(!result.rows.contains(">key-1<"));
        assert!(result.rows.find(">key-2<").unwrap() < result.rows.find(">key-3<").unwrap());
        assert_eq!(age_label(90000), "1 d 1 h");
        assert_eq!(age_label(-1), "Clock skew");
    }
}
