use super::*;
use crate::audit::{Context, Sink};
use ::time::OffsetDateTime;
use flate2::{Compression, write::GzEncoder};
use sha2::Sha256;
use std::io::Write;

#[derive(Clone)]
struct Job {
    analytics: bool,
    source: String,
    id: String,
    target: String,
    config: String,
    ticket: String,
    due: i64,
}

pub(in crate::store) struct File {
    pub(in crate::store) key: String,
    pub(in crate::store) mime: &'static str,
    pub(in crate::store) data: Vec<u8>,
}
pub(in crate::store) struct Report {
    pub(in crate::store) summary: Option<(i64, i64)>,
    pub(in crate::store) files: Vec<File>,
    pub(in crate::store) interval: i64,
}

// Preserve path separators. Encode control characters, commas, quotes,
// literal '+' and '%' so a single URL decode yields the original UTF-8 key.
pub(in crate::store) fn encoded(key: &str) -> String {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'/');
    utf8_percent_encode(key, ESCAPE).to_string()
}

pub(in crate::store) fn stamp(t: OffsetDateTime) -> (String, String) {
    let (year, month, day) = t.to_calendar_date();
    let (hour, minute, second) = t.to_hms();
    let date = format!("{year:04}-{:02}-{day:02}", month as u8);
    (
        format!("{date}T{hour:02}-{minute:02}Z"),
        format!("{date}T{hour:02}:{minute:02}:{second:02}.000Z"),
    )
}

fn csv(db: &Connection, source: &str, plan: &Plan) -> S3Result<(Vec<u8>, String)> {
    let all = plan.versions == "All";
    let history = all && versions::enabled(db, source)?;
    let mut fields = vec!["Bucket", "Key"];
    if all {
        fields.extend(["VersionId", "IsLatest", "IsDeleteMarker"]);
    }
    let optional = FIELDS
        .into_iter()
        .filter(|name| {
            plan.fields
                .as_ref()
                .is_some_and(|list| list.iter().any(|v| v == name))
        })
        .collect::<Vec<_>>();
    fields.extend_from_slice(&optional);
    let sql = if history {
        "SELECT h.key,h.id,h.seq=(SELECT max(seq) FROM history WHERE bucket=h.bucket AND key=h.key),h.etag,length(h.data),h.updated
        FROM history h WHERE h.bucket=? AND instr(h.key,?)=1 ORDER BY h.key,h.seq DESC LIMIT 100001"
    } else {
        "SELECT key,'null',1,etag,length(data),updated FROM objects WHERE bucket=? AND instr(key,?)=1 ORDER BY key LIMIT 100001"
    };
    let mut stmt = db.prepare(sql).map_err(internal)?;
    let mut rows = stmt
        .query(params![source, plan.filter.as_deref().unwrap_or("")])
        .map_err(internal)?;
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    let mut size = 0;
    let mut count = 0;
    while let Some(r) = rows.next().map_err(internal)? {
        let etag: Option<String> = r.get(3).map_err(internal)?;
        let marker = etag.is_none();
        let mut values = vec![
            source.to_string(),
            encoded(&r.get::<_, String>(0).map_err(internal)?),
        ];
        if all {
            values.push(r.get(1).map_err(internal)?);
            values.push(r.get::<_, bool>(2).map_err(internal)?.to_string());
            values.push(marker.to_string());
        }
        for field in &optional {
            values.push(match *field {
                "LastModifiedDate" => {
                    stamp(
                        OffsetDateTime::from_unix_timestamp(r.get(5).map_err(internal)?)
                            .map_err(internal)?,
                    )
                    .1
                }
                _ if marker => String::new(),
                "Size" => r.get::<_, i64>(4).map_err(internal)?.to_string(),
                "StorageClass" => {
                    tiering::class(db, source, &r.get::<_, String>(0).map_err(internal)?)?.into()
                }
                "ETag" => etag.clone().unwrap_or_default(),
                _ => return Err(s3_error!(InternalError)),
            });
        }
        let line = values
            .into_iter()
            .map(|v| format!("\"{}\"", v.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",")
            + "\n";
        count += 1;
        size += line.len();
        if count > 100000 || size > LIMIT {
            return Err(s3_error!(EntityTooLarge));
        }
        gzip.write_all(line.as_bytes()).map_err(internal)?;
    }
    let data = gzip.finish().map_err(internal)?;
    if data.len() > LIMIT {
        return Err(s3_error!(EntityTooLarge));
    }
    Ok((data, fields.join(", ")))
}

fn analysis(db: &Connection, job: &Job) -> S3Result<Report> {
    let plan: analytics::Plan = serde_json::from_str(&job.config).map_err(internal)?;
    plan.validate((!job.target.is_empty()).then_some(job.target.as_str()))?;
    let now = OffsetDateTime::now_utc();
    let mut stmt = db
        .prepare("SELECT length(data),updated FROM objects WHERE bucket=? AND instr(key,?)=1 AND NOT EXISTS(SELECT 1 FROM object_tiers t WHERE t.bucket=objects.bucket AND t.key=objects.key)")
        .map_err(internal)?;
    let mut rows = stmt
        .query(params![job.source, plan.filter.as_deref().unwrap_or("")])
        .map_err(internal)?;
    let mut objects = 0i64;
    let mut bytes = 0i64;
    let upper = [15, 30, 45, 60, 75, 90, 120, 150, 180, 365, 730];
    let mut sizes = [0i64; 12];
    while let Some(row) = rows.next().map_err(internal)? {
        let size: i64 = row.get(0).map_err(internal)?;
        objects += 1;
        bytes += size;
        if size >= 128 * 1024 {
            let age = now
                .unix_timestamp()
                .saturating_sub(row.get(1).map_err(internal)?)
                / 86400;
            sizes[upper.partition_point(|&day| day <= age)] += size;
        }
    }
    let mut files = Vec::new();
    if !job.target.is_empty() {
        // Leave unmeasured transfer and recommendation columns empty.
        let mut csv = String::from(
            "Date,ConfigId,Filter,StorageClass,ObjectAge,ObjectCount,DataUploaded_MB,Storage_MB,DataRetrieved_MB,GetRequestCount,CumulativeAccessRatio,ObjectAgeForSIATransition,RecommendedObjectAgeForSIATransition\n",
        );
        let (year, month, day) = now.to_calendar_date();
        let row = format!("{:02}-{day:02}-{year:04},{},,STANDARD", month as u8, job.id);
        let labels = [
            "0-14", "15-29", "30-44", "45-59", "60-74", "75-89", "90-119", "120-149", "150-179",
            "180-364", "365-729", "730+",
        ];
        for (label, size) in labels.into_iter().zip(sizes) {
            csv += &format!("{row},{label},,,{:.9},,,,,\n", size as f64 / 1048576.);
        }
        csv += &format!("{row},ALL,{objects},,{:.9},,,,,\n", bytes as f64 / 1048576.);
        let mut prefix = plan.prefix.unwrap_or_default();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        let nonce: String = db
            .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
            .map_err(internal)?;
        files.push(File {
            key: format!("{prefix}{}/{}/analytics/{nonce}.csv", job.source, job.id),
            mime: "text/csv",
            data: csv.into_bytes(),
        });
    }
    Ok(Report {
        files,
        interval: 86400,
        summary: Some((objects, bytes)),
    })
}

fn build(db: &Connection, job: &Job) -> S3Result<Report> {
    if !controls::valid_config_id(&job.id)
        || job.source == job.target
        || !s3s::path::check_bucket_name(&job.source)
    {
        return Err(s3_error!(InvalidRequest));
    }
    if job.analytics {
        return analysis(db, job);
    }
    let plan: Plan = serde_json::from_str(&job.config).map_err(internal)?;
    plan.validate()?;
    if !plan.enabled {
        return Err(s3_error!(InvalidRequest));
    }
    let nonce: String = db
        .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
        .map_err(internal)?;
    let csv = csv(db, &job.source, &plan)?;
    render(
        &job.source,
        &job.target,
        &job.id,
        &plan,
        &nonce,
        csv,
        OffsetDateTime::now_utc(),
    )
}

pub(in crate::store) fn render(
    source: &str,
    target: &str,
    id: &str,
    plan: &Plan,
    nonce: &str,
    csv: (Vec<u8>, String),
    now: OffsetDateTime,
) -> S3Result<Report> {
    let date = stamp(now).0;
    let prefix = plan.prefix.clone().unwrap_or_default();
    let prefix = if prefix.is_empty() || prefix.ends_with('/') {
        prefix
    } else {
        prefix + "/"
    };
    let base = format!("{prefix}{}/{}/", source, id);
    let (data, schema) = csv;
    let key = format!("{base}data/{nonce}.csv.gz");
    let manifest=serde_json::to_vec(&serde_json::json!({
        "sourceBucket":source, "destinationBucket":format!("arn:aws:s3:::{}",target),
        "version":"2016-11-30","creationTimestamp":(now.unix_timestamp_nanos()/1_000_000).to_string(),
        "fileFormat":"CSV","fileSchema":schema,
        "files":[{"key":key,"size":data.len(),"MD5checksum":format!("{:x}",Md5::digest(&data))}]
    })).map_err(internal)?;
    let sum = format!("{:x}", Md5::digest(&manifest)).into_bytes();
    let link = format!("s3://{}/{key}\n", target).into_bytes();
    Ok(Report {
        summary: None,
        interval: if plan.frequency == "Daily" {
            86400
        } else {
            604800
        },
        files: vec![
            File {
                key,
                mime: "application/gzip",
                data,
            },
            File {
                key: format!("{base}{date}/manifest.json"),
                mime: "application/json",
                data: manifest,
            },
            File {
                key: format!("{base}{date}/manifest.checksum"),
                mime: "text/plain",
                data: sum,
            },
            File {
                key: format!(
                    "{base}hive/dt={}/symlink.txt",
                    &date.replace('T', "-")[..16]
                ),
                mime: "text/plain",
                data: link,
            },
        ],
    })
}

fn publish(tx: &Connection, target: &str, file: File) -> S3Result<()> {
    let File { key, mime, data } = file;
    policy::write(tx, target, &key, "s3:PutObject", &vec![])?;
    // In particular, do not replace a manifest after a same-minute change.
    let sql = "INSERT INTO objects(bucket,key,updated,etag,mime,metadata,data)
        VALUES(?,?,unixepoch(),?,?,?,?) ON CONFLICT(bucket,key) DO NOTHING";
    let tag = format!("{:x}", Md5::digest(&data));
    let metadata = encode_metadata(&None, &None, &None)?;
    if tx
        .execute(sql, params![target, key, tag, mime, metadata, data])
        .map_err(write_error)?
        != 1
    {
        return Err(s3_error!(PreconditionFailed));
    }
    tx.execute(
        "INSERT INTO object_checksums(bucket,key,sha256) VALUES(?,?,?)",
        params![target, key, STANDARD.encode(Sha256::digest(&data))],
    )
    .map_err(write_error)?;
    versions::record(tx, target, &key, None)?;
    Ok(())
}

fn finish(
    db: &mut Connection,
    job: &Job,
    report: Option<Report>,
    reserve: &capacity::Reserve,
) -> S3Result<bool> {
    let tx = versions::begin(db)?;
    let interval = report.as_ref().map_or(300, |r| r.interval);
    // Compare the exact generation before publishing. Deletes and replacements
    // during the scan invalidate the summary and every file together.
    let changed = if job.analytics {
        let totals = report.as_ref().and_then(|r| r.summary);
        tx.execute("UPDATE analytics_jobs SET due=unixepoch()+?1,
        observed=CASE WHEN ?8 IS NULL THEN observed ELSE unixepoch() END,
        objects=coalesce(?8,objects),bytes=coalesce(?9,bytes)
        WHERE source=?2 AND id=?3 AND coalesce(target,'')=?4 AND ticket=?5 AND config=?6 AND due=?7",
        params![
            interval, job.source, job.id, job.target, job.ticket, job.config, job.due,
            totals.map(|v| v.0), totals.map(|v| v.1)
        ])
    } else {
        tx.execute("UPDATE inventory_jobs SET due=unixepoch()+? WHERE source=? AND id=?
        AND target=? AND ticket=? AND config=? AND due=?",
        params![interval,job.source,job.id,job.target,job.ticket,job.config,job.due])
    }.map_err(write_error)?;
    if changed == 0 {
        return Ok(false);
    }
    if let Some(report) = report {
        let total = report
            .files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.data.len() as u64));
        if !report.files.is_empty() {
            reserve.body(&tx, Some(&job.target), total)?;
        }
        for file in report.files {
            publish(&tx, &job.target, file)?;
        }
    }
    tx.commit().map_err(write_error)?;
    Ok(true)
}

impl Store {
    pub(crate) async fn inventory_tick(&self, sink: &Sink) -> S3Result<()> {
        let target = self.inventory_target.clone();
        let next = self
            .snapshot(move |db| {
                let sql = "SELECT source,id,config,ticket,due,target,0 AS analytics FROM inventory_jobs WHERE target=?1 AND due<=unixepoch()
                UNION ALL SELECT source,id,config,ticket,due,coalesce(target,''),1 FROM analytics_jobs
                WHERE (target IS NULL OR target=?1) AND due<=unixepoch()
                ORDER BY due,source,id,analytics LIMIT 1";
                db.query_row(sql, [target.as_deref()], |r| {
                    Ok(Job {
                        source: r.get(0)?,
                        id: r.get(1)?,
                        config: r.get(2)?,
                        ticket: r.get(3)?,
                        due: r.get(4)?,
                        target: r.get(5)?,
                        analytics: r.get(6)?,
                    })
                })
                .optional()
                .map_err(internal)
            })
            .await?;
        let Some(job) = next else { return Ok(()) };
        let event = Context::new(sink.clone(), None, None);
        let (actor, operation) = if job.analytics {
            ("analytics", "AnalyticsDelivery")
        } else {
            ("inventory", "InventoryDelivery")
        };
        let request = serde_json::json!({
            "actor":actor,"operation":operation,"bucket":job.source,
            "target_bucket":job.target,
            "configuration_sha256":format!("{:x}",Sha256::digest(job.config.as_bytes())),
            "id_sha256":format!("{:x}",Sha256::digest(job.id.as_bytes()))
        });
        event.authenticated(request).await.map_err(internal)?;
        let result = async {
            let scan = job.clone();
            let report = self.snapshot(move |db| build(&db, &scan)).await?;
            let publish = job.clone();
            let reserve = self.reserve.clone();
            self.run(move |db| finish(db, &publish, Some(report), &reserve))
                .await
        }
        .await;
        event
            .response(
                false,
                match result {
                    Ok(true) => 200,
                    Ok(false) => 409,
                    Err(ref e) if e.code().as_str() == "ServiceUnavailable" => 503,
                    Err(_) => 500,
                },
            )
            .await;
        if result.is_err() {
            let reserve = self.reserve.clone();
            self.run(move |db| finish(db, &job, None, &reserve)).await?;
        }
        result.map(|_| ())
    }
}

#[test]
fn replacement_invalidates_in_flight_report() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE buckets(name TEXT PRIMARY KEY);
        INSERT INTO buckets VALUES ('archive'),('reports');",
    )
    .unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute(
        "INSERT INTO inventory_jobs VALUES('archive','daily','reports','{}','new',1)",
        [],
    )
    .unwrap();
    let job = Job {
        analytics: false,
        source: "archive".into(),
        target: "reports".into(),
        id: "daily".into(),
        config: "{}".into(),
        ticket: "old".into(),
        due: 1,
    };
    let report = Report {
        summary: None,
        interval: 86400,
        files: vec![File {
            key: "never".into(),
            mime: "text/plain",
            data: vec![],
        }],
    };
    assert!(!finish(&mut db, &job, Some(report), &capacity::Reserve::default()).unwrap());
    assert!(!finish(&mut db, &job, None, &capacity::Reserve::default()).unwrap());
    assert_eq!(
        db.query_row("SELECT due FROM inventory_jobs", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn analytics_replacement_rejects_stale_counts_and_retry() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE buckets(name TEXT PRIMARY KEY);
         INSERT INTO buckets VALUES ('archive');",
    )
    .unwrap();
    db.execute_batch(analytics::SCHEMA).unwrap();
    db.execute(
        "INSERT INTO analytics_jobs(source,id,config,ticket,due)
         VALUES('archive','daily','{}','replacement',1)",
        [],
    )
    .unwrap();
    let mut job = Job {
        analytics: true,
        source: "archive".into(),
        target: String::new(),
        id: "daily".into(),
        config: "{}".into(),
        ticket: "previous".into(),
        due: 1,
    };
    let snapshot = || {
        Some(Report {
            summary: Some((3, 4096)),
            interval: 86400,
            files: Vec::new(),
        })
    };
    let reserve = capacity::Reserve::default();
    assert!(!finish(&mut db, &job, snapshot(), &reserve).unwrap());
    assert!(!finish(&mut db, &job, None, &reserve).unwrap());
    let state = |db: &Connection| {
        db.query_row("SELECT objects,bytes FROM analytics_jobs", [], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
        })
        .unwrap()
    };
    assert_eq!(state(&db), (None, None));
    job.ticket = "replacement".into();
    assert!(finish(&mut db, &job, snapshot(), &reserve).unwrap());
    assert_eq!(state(&db), (Some(3), Some(4096)));
    assert!(!finish(&mut db, &job, snapshot(), &reserve).unwrap());
}
