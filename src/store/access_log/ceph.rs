//! Explicit local-only access log batches. A recipient must authorize every
//! source and prefix, including when an old batch is flushed after a restart.
use super::*;
use serde::{Deserialize, Serialize};

pub(crate) fn enabled() -> bool {
    compat::public_enabled() && std::env::var("CUTIE_CEPH_LOGS").as_deref() == Ok("1")
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Policy {
    version: String,
    statement: Vec<Grant>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Grant {
    #[serde(rename = "Sid")]
    _sid: Option<String>,
    effect: String,
    principal: Service,
    action: Vec<String>,
    resource: String,
    condition: Condition,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    #[serde(rename = "Service")]
    service: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Condition {
    arn_like: Source,
    string_equals: Account,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    #[serde(rename = "aws:SourceArn")]
    arn: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    #[serde(rename = "aws:SourceAccount")]
    owner: String,
}

pub(in crate::store) fn policy(b: &str, raw: &str) -> bool {
    if !enabled() {
        return false;
    }
    let Ok(doc) = serde_json::from_str::<Policy>(raw) else {
        return false;
    };
    doc.version == "2012-10-17"
        && !doc.statement.is_empty()
        && doc.statement.iter().all(|g| {
            g.effect == "Allow"
                && g.principal.service == "logging.s3.amazonaws.com"
                && g.action == ["s3:PutObject"]
                && g.resource.starts_with(&format!("arn:aws:s3:::{b}/"))
                && g.condition
                    .arn_like
                    .arn
                    .strip_prefix("arn:aws:s3:::")
                    .is_some_and(s3s::path::check_bucket_name)
        })
}
pub(super) fn authorize(db: &Connection, src: &str, target: &str, prefix: &str) -> S3Result<()> {
    let raw =
        controls::get::<String>(db, target, "policy")?.ok_or_else(|| s3_error!(AccessDenied))?;
    if !policy(target, &raw) {
        return Err(s3_error!(AccessDenied));
    }
    let owner = std::env::var("CUTIE_DEV_OWNER").map_err(|_| s3_error!(AccessDenied))?;
    let doc: Policy = serde_json::from_str(&raw).map_err(internal)?;
    if !doc.statement.iter().any(|g| {
        g.condition.string_equals.owner == owner
            && g.condition.arn_like.arn == format!("arn:aws:s3:::{src}")
            && g.resource == format!("arn:aws:s3:::{target}/{prefix}")
    }) {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Settings {
    journal: bool,
    #[serde(default)]
    partitioned: bool,
    roll: Option<i64>,
    prefix: Option<String>,
    suffix: Option<String>,
}
pub(super) fn settings(raw: &[u8]) -> S3Result<Settings> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(raw);
    let mut settings = Settings::default();
    let mut filter = None;
    let mut kind = None;
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(el) => {
                let name = el.name();
                match name.as_ref() {
                    "LoggingType" | "ObjectRollTime" | "RecordsBatchSize" | "Name" | "Value" => {
                        let text = reader
                            .read_text(name)
                            .map_err(|_| s3_error!(MalformedXML))?;
                        match name.as_ref() {
                            "LoggingType"
                                if kind.is_none()
                                    && matches!(text.as_ref(), "Standard" | "Journal") =>
                            {
                                kind = Some(text.as_ref() == "Journal")
                            }
                            "ObjectRollTime" if settings.roll.is_none() => {
                                let secs = text
                                    .parse::<i64>()
                                    .map_err(|_| s3_error!(InvalidArgument))?;
                                if !(1..=86400).contains(&secs) {
                                    return Err(s3_error!(InvalidArgument));
                                }
                                settings.roll = Some(secs);
                            }
                            "RecordsBatchSize" if text.as_ref() == "0" => (),
                            "Name" if filter.is_none() => filter = Some(text.to_string()),
                            "Value" => match filter.take().as_deref() {
                                Some("prefix") if settings.prefix.is_none() => {
                                    settings.prefix = Some(text.to_string())
                                }
                                Some("suffix") if settings.suffix.is_none() => {
                                    settings.suffix = Some(text.to_string())
                                }
                                _ => return Err(s3_error!(InvalidArgument)),
                            },
                            _ => return Err(s3_error!(InvalidArgument)),
                        }
                    }
                    _ => (),
                }
            }
            Event::Eof => break,
            _ => (),
        }
    }
    if filter.is_some() {
        return Err(s3_error!(MalformedXML));
    }
    settings.journal = kind.unwrap_or(false);
    Ok(settings)
}

pub(super) fn append(
    tx: &rusqlite::Transaction<'_>,
    r: &Record,
    status: u16,
    operation: &str,
    stamp: &str,
    line: &str,
) -> S3Result<()> {
    let Some(cfg) = controls::get::<Settings>(tx, &r.source, "ceph_log")? else {
        return Ok(());
    };
    if cfg.journal
        && (cfg.prefix.is_some_and(|p| !r.key.starts_with(&p))
            || cfg.suffix.is_some_and(|p| !r.key.ends_with(&p)))
    {
        return Ok(());
    }
    if let Some(route) = get(tx, &r.source)? {
        authorize(tx, &r.source, &route.target_bucket, &route.target_prefix)?;
    }
    let now = r.timestamp.unix_timestamp();
    let (count, first): (i64, Option<i64>) = tx
        .query_row(
            "SELECT count(*),min(created) FROM ceph_pending WHERE source=?",
            [&r.source],
            |v| Ok((v.get(0)?, v.get(1)?)),
        )
        .map_err(internal)?;
    if count >= 4096 || first.is_some_and(|t| now - t >= cfg.roll.unwrap_or(3600)) {
        flush(tx, &r.source)?;
    }
    let text = if cfg.journal {
        if status >= 300
            || !matches!(
                r.operation.as_str(),
                "PutObject" | "DeleteObject" | "CopyObject" | "CompleteMultipartUpload"
            )
        {
            return Ok(());
        }
        let owner = std::env::var("CUTIE_DEV_OWNER").map_err(internal)?;
        format!(
            "{owner} {} [{stamp}] {operation} {} - - -\n",
            r.source, r.key
        )
    } else {
        format!("{}\n", line.trim_end().strip_suffix(" -").unwrap_or(line))
    };
    tx.execute(
        "INSERT INTO ceph_pending VALUES(?,?,?)",
        params![r.source, now, text],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(in crate::store) fn flush(
    tx: &rusqlite::Transaction<'_>,
    src: &str,
) -> S3Result<Option<String>> {
    roll(tx, src, false, false)
}

pub(super) fn roll(
    tx: &rusqlite::Transaction<'_>,
    src: &str,
    explicit: bool,
    updating: bool,
) -> S3Result<Option<String>> {
    bucket(tx, src)?;
    let Some((target, prefix)) = tx
        .query_row(
            "SELECT target,prefix FROM bucket_logs WHERE source=?",
            [src],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(internal)?
    else {
        return Ok(None);
    };
    let mut data = String::new();
    // An explicit destination flush combines matching routes. Automatic
    // standard logs and route changes close only the affected source.
    let cfg = controls::get::<Settings>(tx, src, "ceph_log")?.unwrap_or_default();
    let shared = !updating && (explicit || cfg.journal) && !cfg.partitioned;
    let mut sources=tx.prepare("SELECT DISTINCT p.source FROM ceph_pending p JOIN bucket_logs l ON l.source=p.source WHERE l.target=? AND l.prefix=? AND (p.source=? OR (? AND EXISTS(SELECT 1 FROM bucket_settings s WHERE s.bucket=p.source AND s.kind='ceph_log' AND json_extract(s.value,'$.journal')=? AND coalesce(json_extract(s.value,'$.partitioned'),0)=0))) ORDER BY p.source").map_err(internal)?;
    let participants = sources
        .query_map(params![target, prefix, src, shared, cfg.journal], |r| {
            r.get::<_, String>(0)
        })
        .map_err(internal)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(internal)?;
    if participants.is_empty() && !explicit {
        return Ok(None);
    }
    if let Err(err) = authorize(tx, src, &target, &prefix) {
        if updating && participants.is_empty() && err.code().as_str() == "AccessDenied" {
            return Ok(None);
        }
        return Err(err);
    }
    for b in participants {
        authorize(tx, &b, &target, &prefix)?;
        let mut lines = tx
            .prepare("SELECT line FROM ceph_pending WHERE source=? ORDER BY rowid")
            .map_err(internal)?;
        for line in lines
            .query_map([&b], |r| r.get::<_, String>(0))
            .map_err(internal)?
        {
            data.push_str(&line.map_err(internal)?);
            if data.len() > LIMIT {
                return Err(s3_error!(EntityTooLarge));
            }
        }
        tx.execute("DELETE FROM ceph_pending WHERE source=?", [b])
            .map_err(write_error)?;
    }
    if !target_valid(tx, &target)? {
        return Err(s3_error!(InvalidTargetBucketForLogging));
    }
    let prefix = if cfg.partitioned {
        let id = std::env::var("CUTIE_DEV_OWNER").map_err(internal)?;
        format!("{prefix}{id}/default/{src}/")
    } else {
        prefix
    };
    let key: String = tx
        .query_row(
            "SELECT ?||CASE WHEN ? THEN strftime('%Y/%m/%d/','now') ELSE '' END||strftime('%Y-%m-%d-%H-%M-%S','now')||'-'||upper(hex(randomblob(16)))",
            params![prefix,cfg.partitioned],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if key.len() > 1024 {
        return Err(s3_error!(KeyTooLongError));
    }
    publish(tx, &target, &key, data.as_bytes())?;

    Ok(Some(key))
}

pub(in crate::store) async fn commit(store: &Store, b: String) -> S3Result<S3Response<s3s::Body>> {
    let key = store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let result = roll(&tx, &b, true, false)?;
            tx.commit().map_err(write_error)?;
            Ok(result)
        })
        .await?;
    let text = quick_xml::escape::escape(key.as_deref().unwrap_or_default());
    let xml = format!(
        "<PostBucketLoggingResult><FlushedLoggingObject>{text}</FlushedLoggingObject></PostBucketLoggingResult>"
    );
    Ok(S3Response::new(s3s::Body::from(xml)))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Status {
    #[serde(rename = "@xmlns")]
    _xmlns: Option<String>,
    logging_enabled: Option<Destination>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Destination {
    #[serde(rename = "TargetGrants")]
    grants: Option<OwnerGrants>,
    target_bucket: String,
    target_prefix: String,
    target_object_key_format: Option<KeyFormat>,
    #[serde(rename = "ObjectRollTime")]
    _roll: Option<i64>,
    #[serde(rename = "LoggingType")]
    _kind: Option<String>,
    #[serde(rename = "Filter")]
    _filter: Option<Filter>,
    #[serde(rename = "RecordsBatchSize")]
    _batch: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFormat {
    #[serde(rename = "SimplePrefix")]
    simple: Option<()>,
    #[serde(rename = "PartitionedPrefix")]
    partitioned: Option<Partition>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    #[serde(rename = "PartitionDateSource")]
    source: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerGrants {
    #[serde(rename = "Grant")]
    grant: OwnerGrant,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct OwnerGrant {
    grantee: Owner,
    permission: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    #[serde(rename = "@xmlns:xsi", alias = "@xsi")]
    _namespace: Option<String>,
    #[serde(rename = "@type")]
    kind: String,
    #[serde(rename = "DisplayName")]
    _name: Option<String>,
    #[serde(rename = "ID")]
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    #[serde(rename = "S3Key", alias = "Key")]
    _key: Rules,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    #[serde(rename = "FilterRule")]
    _rules: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "Name")]
    _name: String,
    #[serde(rename = "Value")]
    _value: String,
}

pub(in crate::store) async fn put(
    store: &Store,
    b: String,
    req: S3Request<s3s::Body>,
) -> S3Result<S3Response<s3s::Body>> {
    verify_configuration(&req, Some(false))?;
    let raw = &req
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let mut reader = quick_xml::Reader::from_reader(raw.as_ref());
    reader.config_mut().expand_empty_elements = true;
    loop {
        use quick_xml::events::Event;
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(el) if el.name().as_ref() == "BucketLoggingStatus" => break,
            Event::Decl(_) => (),
            Event::Text(t) if t.as_ref().trim().is_empty() => (),
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
    let status: Status =
        quick_xml::de::from_reader(raw.as_ref()).map_err(|_| s3_error!(MalformedXML))?;
    let mut cfg = settings(raw)?;
    if let Some(d) = &status.logging_enabled {
        if let Some(grants) = &d.grants {
            let g = &grants.grant;
            if g.permission != "FULL_CONTROL"
                || g.grantee.kind != "CanonicalUser"
                || g.grantee.id != std::env::var("CUTIE_DEV_OWNER").map_err(internal)?
            {
                return Err(s3_error!(NotImplemented));
            }
        }
        if let Some(format) = &d.target_object_key_format
            && format.simple.is_some() == format.partitioned.is_some()
        {
            return Err(s3_error!(MalformedXML));
        }
        if let Some(part) = d
            .target_object_key_format
            .as_ref()
            .and_then(|f| f.partitioned.as_ref())
        {
            if part.source != "DeliveryTime" || d.target_prefix.len() > 700 {
                return Err(s3_error!(InvalidArgument));
            }
            cfg.partitioned = true;
        }
    }
    let destination = status.logging_enabled.map(|d| LoggingEnabled {
        target_bucket: d.target_bucket,
        target_prefix: d.target_prefix,
        target_grants: None,
        target_object_key_format: d.target_object_key_format.map(|_| TargetObjectKeyFormat {
            simple_prefix: Some(SimplePrefix {}),
            partitioned_prefix: None,
        }),
    });
    let key = persist(store, b, destination, Some(cfg)).await?;
    let text = quick_xml::escape::escape(key.as_deref().unwrap_or_default());
    let xml = format!(
        "<PutBucketLoggingResult><FlushedLoggingObject>{text}</FlushedLoggingObject></PutBucketLoggingResult>"
    );
    Ok(S3Response::new(s3s::Body::from(xml)))
}

pub(in crate::store) async fn configuration(
    store: &Store,
    b: String,
) -> S3Result<S3Response<s3s::Body>> {
    store.snapshot(move |db| status_xml(&db, &b)).await
}
fn status_xml(db: &Connection, b: &str) -> S3Result<S3Response<s3s::Body>> {
    use quick_xml::escape::escape;

    let mut modified = None;
    let mut xml =
        String::from("<BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    if let Some(route) = get(db, b)? {
        let cfg = controls::get::<Settings>(db, b, "ceph_log")?.unwrap_or_default();
        let target = escape(&route.target_bucket);
        let prefix = escape(&route.target_prefix);
        let kind = if cfg.journal { "Journal" } else { "Standard" };
        let roll = cfg.roll.unwrap_or(3600);
        modified = controls::get::<i64>(db, b, "ceph_log_time")?;
        let format = if cfg.partitioned {
            "<PartitionedPrefix><PartitionDateSource>DeliveryTime</PartitionDateSource></PartitionedPrefix>"
        } else {
            "<SimplePrefix/>"
        };
        xml.push_str(&format!("<LoggingEnabled><TargetBucket>{target}</TargetBucket><TargetPrefix>{prefix}</TargetPrefix><LoggingType>{kind}</LoggingType><ObjectRollTime>{roll}</ObjectRollTime><RecordsBatchSize>0</RecordsBatchSize><TargetObjectKeyFormat>{format}</TargetObjectKeyFormat>"));
        if cfg.prefix.is_some() || cfg.suffix.is_some() {
            xml.push_str("<Filter><S3Key>");
            for (name, value) in [("prefix", cfg.prefix), ("suffix", cfg.suffix)] {
                if let Some(value) = value {
                    xml.push_str(&format!(
                        "<FilterRule><Name>{name}</Name><Value>{}</Value></FilterRule>",
                        escape(&value)
                    ));
                }
            }
            xml.push_str("</S3Key></Filter>");
        }
        xml.push_str("</LoggingEnabled>");
    }
    xml.push_str("</BucketLoggingStatus>");
    let mut response = S3Response::new(s3s::Body::from(xml));
    if let Some(stamp) = modified {
        let mut date = Vec::new();
        time(stamp)
            .format(TimestampFormat::HttpDate, &mut date)
            .map_err(internal)?;
        response.headers.insert(
            "last-modified",
            hyper::header::HeaderValue::from_bytes(&date).map_err(internal)?,
        );
    }
    Ok(response)
}

#[cfg(test)]
#[test]
fn logging_owner_grant() {
    let raw = r#"<BucketLoggingStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LoggingEnabled><TargetBucket>dest</TargetBucket><TargetPrefix>log/</TargetPrefix><TargetGrants><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><DisplayName>name</DisplayName><ID>id</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></TargetGrants></LoggingEnabled></BucketLoggingStatus>"#;
    let status: Status = quick_xml::de::from_str(raw).unwrap();
    let grant = status.logging_enabled.unwrap().grants.unwrap().grant;
    assert_eq!(grant.grantee.kind, "CanonicalUser");
    assert_eq!(grant.grantee.id, "id");
}
