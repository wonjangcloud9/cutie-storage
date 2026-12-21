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
    roll(tx, src, false)
}

fn roll(tx: &rusqlite::Transaction<'_>, src: &str, explicit: bool) -> S3Result<Option<String>> {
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
    let mut sources=tx.prepare("SELECT DISTINCT p.source FROM ceph_pending p JOIN bucket_logs l ON l.source=p.source WHERE l.target=? AND l.prefix=? ORDER BY p.source").map_err(internal)?;
    let participants = sources
        .query_map(params![target, prefix], |r| r.get::<_, String>(0))
        .map_err(internal)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(internal)?;
    if participants.is_empty() && !explicit {
        return Ok(None);
    }
    authorize(tx, src, &target, &prefix)?;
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
    let key: String = tx
        .query_row(
            "SELECT ?||strftime('%Y-%m-%d-%H-%M-%S','now')||'-'||upper(hex(randomblob(16)))",
            [prefix],
            |r| r.get(0),
        )
        .map_err(internal)?;
    publish(tx, &target, &key, data.as_bytes())?;

    Ok(Some(key))
}

pub(in crate::store) async fn commit(store: &Store, b: String) -> S3Result<S3Response<s3s::Body>> {
    let key = store
        .run(move |db| {
            let tx = versions::begin(db)?;
            let result = roll(&tx, &b, true)?;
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
    _simple: (),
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
    let destination = status.logging_enabled.map(|d| LoggingEnabled {
        target_bucket: d.target_bucket,
        target_prefix: d.target_prefix,
        target_grants: None,
        target_object_key_format: d.target_object_key_format.map(|_| TargetObjectKeyFormat {
            simple_prefix: Some(SimplePrefix {}),
            partitioned_prefix: None,
        }),
    });
    let key = persist(store, b, destination, Some(settings(raw)?)).await?;
    let text = quick_xml::escape::escape(key.as_deref().unwrap_or_default());
    let xml = format!(
        "<PutBucketLoggingResult><FlushedLoggingObject>{text}</FlushedLoggingObject></PutBucketLoggingResult>"
    );
    Ok(S3Response::new(s3s::Body::from(xml)))
}
