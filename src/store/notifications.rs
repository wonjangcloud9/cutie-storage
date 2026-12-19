//! An explicitly local queue backed by an independent bucket. Event publication
//! shares the object transaction. Internal queue writes never dispatch again.
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS notification_routes(
 source TEXT PRIMARY KEY REFERENCES buckets(name) ON DELETE CASCADE,
 target TEXT NOT NULL REFERENCES buckets(name), rule TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_messages(
 bucket TEXT NOT NULL,key TEXT NOT NULL,PRIMARY KEY(bucket,key),
 FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS notification_clock(singleton INTEGER PRIMARY KEY CHECK(singleton=1),seq INTEGER NOT NULL);
";
pub(super) const ARN: &str = "arn:cutie:sqs:local:000000000000:";
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Rule {
    id: String,
    events: Vec<String>,
    prefix: Option<String>,
    suffix: Option<String>,
}

fn decode(value: &str) -> S3Result<String> {
    let bytes = value.as_bytes();
    if value.is_empty()
        || value.len() > 1024
        || value.contains('*')
        || bytes.iter().enumerate().any(|(n, b)| {
            *b == b'%'
                && !bytes
                    .get(n + 1..n + 3)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(s3_error!(InvalidArgument));
    }
    let decoded = percent_encoding::percent_decode_str(&value.replace('+', " "))
        .decode_utf8()
        .map_err(|_| s3_error!(InvalidArgument))?
        .into_owned();
    if decoded.chars().any(char::is_control) {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(decoded)
}
impl Rule {
    pub(super) fn id(&self) -> &str {
        &self.id
    }
    pub(super) fn matches(&self, k: &str, name: &str) -> S3Result<bool> {
        Ok(self.events.iter().any(|e| {
            e.strip_prefix("s3:").is_some_and(|v| {
                v == name
                    || v.strip_suffix('*')
                        .is_some_and(|prefix| name.starts_with(prefix))
            })
        }) && k.starts_with(
            &self
                .prefix
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default(),
        ) && k.ends_with(
            &self
                .suffix
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default(),
        ))
    }

    pub(super) fn parse(q: QueueConfiguration) -> S3Result<Self> {
        let mut result = Self {
            id: q.id.unwrap_or_else(|| "local".into()),
            events: vec![],
            prefix: None,
            suffix: None,
        };
        if result.id.is_empty()
            || result.id.len() > 255
            || result.id.chars().any(char::is_control)
            || q.events.is_empty()
        {
            return Err(s3_error!(InvalidArgument));
        }
        for event in q.events {
            let name = event.as_ref();
            if !matches!(
                name,
                "s3:ObjectCreated:*"
                    | "s3:ObjectCreated:Put"
                    | "s3:ObjectCreated:Copy"
                    | "s3:ObjectCreated:CompleteMultipartUpload"
                    | "s3:ObjectRemoved:*"
                    | "s3:ObjectRemoved:Delete"
                    | "s3:ObjectRemoved:DeleteMarkerCreated"
            ) {
                return Err(s3_error!(NotImplemented));
            }
            if result.events.iter().any(|e| e == name) {
                return Err(s3_error!(InvalidArgument));
            }
            result.events.push(name.into());
        }
        if let Some(filter) = q.filter {
            let rules = filter
                .key
                .and_then(|k| k.filter_rules)
                .filter(|r| !r.is_empty())
                .ok_or_else(|| s3_error!(InvalidArgument))?;
            for rule in rules {
                let field = match rule.name.as_ref().map(|n| n.as_str()) {
                    Some("prefix") => &mut result.prefix,
                    Some("suffix") => &mut result.suffix,
                    _ => return Err(s3_error!(InvalidArgument)),
                };
                let value = rule.value.ok_or_else(|| s3_error!(InvalidArgument))?;
                decode(&value)?;
                if field.replace(value).is_some() {
                    return Err(s3_error!(InvalidArgument));
                }
            }
        }
        Ok(result)
    }
    pub(super) fn output(self, target: String) -> QueueConfiguration {
        let rules: Vec<_> = [("prefix", self.prefix), ("suffix", self.suffix)]
            .into_iter()
            .filter_map(|(name, value)| {
                Some(FilterRule {
                    name: Some(FilterRuleName::from_static(name)),
                    value: Some(value?),
                })
            })
            .collect();
        QueueConfiguration {
            id: Some(self.id),
            events: self.events.into_iter().map(Event::from).collect(),
            queue_arn: format!("{ARN}{target}"),
            filter: (!rules.is_empty()).then_some(NotificationConfigurationFilter {
                key: Some(S3KeyFilter {
                    filter_rules: Some(rules),
                }),
            }),
        }
    }
}

pub(super) fn get(db: &Connection, b: &str) -> S3Result<GetBucketNotificationConfigurationOutput> {
    bucket(db, b)?;
    let mut output = GetBucketNotificationConfigurationOutput::default();
    if db
        .table_exists(None, "notification_routes")
        .map_err(internal)?
        && let Some((target, rule)) = route(db, b)?
    {
        output.queue_configurations = Some(vec![rule.output(target)]);
    }
    Ok(output)
}
fn route(db: &Connection, b: &str) -> S3Result<Option<(String, Rule)>> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT target,rule FROM notification_routes WHERE source=?",
            [b],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    row.map(|(target, rule)| Ok((target, serde_json::from_str(&rule).map_err(internal)?)))
        .transpose()
}

pub(super) fn configure(
    db: &mut Connection,
    i: PutBucketNotificationConfigurationInput,
) -> S3Result<()> {
    let source = i.bucket;
    let tx = versions::begin(db)?;
    bucket(&tx, &source)?;
    let config = i.notification_configuration;
    if i.skip_destination_validation == Some(true)
        || config.event_bridge_configuration.is_some()
        || config.lambda_function_configurations.is_some()
        || config.topic_configurations.is_some()
    {
        return Err(s3_error!(NotImplemented));
    }
    if let Some(mut queues) = config.queue_configurations {
        if queues.len() != 1 {
            return Err(s3_error!(NotImplemented));
        }
        let q = queues.remove(0);
        let target = q
            .queue_arn
            .strip_prefix(ARN)
            .ok_or_else(|| s3_error!(NotImplemented))?
            .to_owned();
        let rule = Rule::parse(q)?;
        // Prevent consumer acknowledgements from generating a second queue
        // of messages, including indirect cycles between several buckets.
        let chained: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM notification_routes WHERE target=? OR source=?)",
                params![source, target],
                |row| row.get(0),
            )
            .map_err(internal)?;
        if chained || target == source || !access_log::target_valid(&tx, &target)? {
            return Err(s3_error!(InvalidArgument));
        }
        let (key, stamp, _) = next(&tx)?;
        publish(
            &tx,
            &target,
            &key,
            json!({"Service":"Amazon S3","Event":"s3:TestEvent","Time":stamp,"Bucket":source}),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO notification_routes VALUES(?,?,?)",
            params![
                source,
                target,
                serde_json::to_string(&rule).map_err(internal)?
            ],
        )
        .map_err(write_error)?;
    } else {
        tx.execute("DELETE FROM notification_routes WHERE source=?", [source])
            .map_err(write_error)?;
    }
    tx.commit().map_err(write_error)
}

fn next(tx: &Connection) -> S3Result<(String, String, String)> {
    let (n, id): (i64, String) = tx
        .query_row(
            "INSERT INTO notification_clock VALUES(1,1)
         ON CONFLICT(singleton) DO UPDATE SET seq=seq+1
         RETURNING seq,lower(hex(randomblob(16)))",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(write_error)?;
    let now = time::OffsetDateTime::now_utc();
    let (year, month, day) = now.to_calendar_date();
    let (hour, min, sec, ms) = now.to_hms_milli();
    let stamp = format!(
        "{year:04}-{:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z",
        month as u8
    );
    Ok((
        format!("events/{n:016X}-{id}.json"),
        stamp,
        format!("{n:016X}"),
    ))
}
fn publish(tx: &Connection, target: &str, key: &str, body: serde_json::Value) -> S3Result<()> {
    policy::write(tx, target, key, "s3:PutObject", &vec![])?;
    let data = serde_json::to_vec(&body).map_err(internal)?;
    tx.execute(
        "INSERT INTO objects(bucket,key,updated,etag,mime,metadata,data)
         VALUES(?,?,unixepoch(),?,'application/json',?,?)",
        params![
            target,
            key,
            format!("{:x}", Md5::digest(&data)),
            encode_metadata(&None, &None, &None)?,
            data
        ],
    )
    .map_err(write_error)?;
    tx.execute(
        "INSERT INTO object_checksums(bucket,key,sha256) VALUES(?,?,?)",
        params![target, key, STANDARD.encode(Sha256::digest(&data))],
    )
    .map_err(write_error)?;
    versions::record(tx, target, key, None)?;
    tx.execute(
        "INSERT INTO notification_messages VALUES(?,?)",
        params![target, key],
    )
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn emit(
    tx: &Connection,
    b: &str,
    k: &str,
    version: Option<&str>,
    name: &str,
) -> S3Result<()> {
    let Some((target, rule)) = route(tx, b)? else {
        return Ok(());
    };
    if !rule.matches(k, name)? {
        return Ok(());
    }
    if !access_log::target_valid(tx, &target)? {
        return Err(s3_error!(ServiceUnavailable));
    }
    let (key, stamp, seq) = next(tx)?;
    let mut encoded = String::new();
    for byte in k.bytes() {
        match byte {
            b' ' => encoded.push('+'),
            b'-' | b'_' | b'.' | b'~' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    let mut object = json!({"key":encoded,"sequencer":seq});
    if let Some(v) = version {
        object["versionId"] = json!(v)
    }
    if name.starts_with("ObjectCreated:") {
        let (size, tag): (i64, String) = tx
            .query_row(
                "SELECT length(data),etag FROM objects WHERE bucket=? AND key=?",
                params![b, k],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(internal)?;
        object["size"] = json!(size);
        object["eTag"] = json!(tag);
    }
    let body = json!({"Records":[{
        "eventVersion":"2.1", "eventSource":"aws:s3", "awsRegion":"local",
        "eventTime":stamp, "eventName":name,
        "s3":{
            "s3SchemaVersion":"1.0", "configurationId":rule.id,
            "bucket":{"name":b,"arn":format!("arn:aws:s3:::{b}")},
            "object":object
        }
    }]});
    // Batch deletion can commit per-key AccessDenied failures. A delivery
    // failure after mutation must instead abort the entire transaction.
    publish(tx, &target, &key, body).map_err(|_| s3_error!(ServiceUnavailable))
}

// Check the server-issued receipt in the same snapshot used to read or
// acknowledge the message. A lookalike key created by a writer has no receipt.
pub(super) fn require_message(db: &Connection, bucket: &str, key: &str) -> S3Result<()> {
    if !db
        .table_exists(None, "notification_messages")
        .map_err(internal)?
        || !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM notification_messages WHERE bucket=? AND key=?)",
                params![bucket, key],
                |r| r.get::<_, bool>(0),
            )
            .map_err(internal)?
    {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

// The SDK decoder skips unknown elements. Do not interpret an unsupported
// destination or a misspelled filter as a reset or an unfiltered route.
pub(super) fn validate_xml(xml: &[u8]) -> S3Result<()> {
    use quick_xml::events::Event as Token;
    let mut reader = quick_xml::Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<String> = Vec::new();
    let mut seen = false;
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Token::Start(node) => {
                let tag = node.name();
                let parent = stack.last().map(String::as_str).unwrap_or_default();
                let valid = match (parent, tag.as_ref()) {
                    ("", "NotificationConfiguration") if !seen => {
                        seen = true;
                        true
                    }
                    ("NotificationConfiguration", "QueueConfiguration")
                    | ("QueueConfiguration", "Id" | "Queue" | "Event" | "Filter")
                    | ("Filter", "S3Key")
                    | ("S3Key", "FilterRule")
                    | ("FilterRule", "Name" | "Value") => true,
                    _ => false,
                };
                if !valid {
                    return Err(s3_error!(NotImplemented));
                }
                stack.push(tag.as_ref().to_owned());
            }
            Token::End(_) => {
                stack.pop().ok_or_else(|| s3_error!(MalformedXML))?;
            }
            Token::Eof if seen && stack.is_empty() => return Ok(()),
            Token::Decl(_) | Token::Comment(_) => (),
            Token::Text(t) if t.as_ref().trim().is_empty() => (),
            Token::Text(_) | Token::GeneralRef(_) | Token::CData(_)
                if matches!(
                    stack.last().map(String::as_str),
                    Some("Id" | "Queue" | "Event" | "Name" | "Value")
                ) => {}
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
}

#[test]
fn unknown_configuration_cannot_disable_delivery() {
    assert!(validate_xml(b"<NotificationConfiguration/>").is_ok());
    for xml in [
        "<NotificationConfiguration><Unknown/></NotificationConfiguration>",
        "<NotificationConfiguration><QueueConfiguration><Filters/></QueueConfiguration></NotificationConfiguration>",
        "<NotificationConfiguration>not empty</NotificationConfiguration>",
        "<NotificationConfiguration/><NotificationConfiguration/>",
    ] {
        assert!(validate_xml(xml.as_bytes()).is_err());
    }
}

// A consistent body hash alone does not prove that an event is still bound
// to the correct receipt or that the next sequence will advance.
pub(super) fn valid(db: &Connection, bucket: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let tables = [
        "notification_routes",
        "notification_messages",
        "notification_clock",
    ];
    let mut present = 0;
    for table in tables {
        present += usize::from(db.table_exists(None, table)?);
    }
    if present == 0 {
        return Ok(true);
    }
    if present != tables.len() {
        return Ok(false);
    }
    let clock: i64 = db.query_row(
        "SELECT coalesce((SELECT seq FROM notification_clock WHERE singleton=1),0)",
        [],
        |r| r.get(0),
    )?;
    match route(db, bucket) {
        Err(_) => return Ok(false),
        Ok(Some((target, rule))) => {
            if clock <= 0
                || target == bucket
                || !access_log::target_valid(db, &target)?
                || route(db, &target)?.is_some()
                || Rule::parse(rule.output(target)).is_err()
            {
                return Ok(false);
            }
        }
        Ok(None) => (),
    }
    let mut stmt = db.prepare(
        "SELECT m.key,length(o.data),o.mime,c.sha256,o.rowid
         FROM notification_messages m LEFT JOIN objects o USING(bucket,key)
         LEFT JOIN object_checksums c USING(bucket,key) WHERE m.bucket=?",
    )?;
    let mut rows = stmt.query([bucket])?;
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let Some((seq, nonce)) = key
            .strip_prefix("events/")
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.split_once('-'))
        else {
            return Ok(false);
        };
        if seq.len() != 16
            || !i64::from_str_radix(seq, 16)
                .is_ok_and(|n| n > 0 && n <= clock && format!("{n:016X}") == seq)
            || nonce.len() != 32
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !matches!(row.get::<_, Option<i64>>(1)?, Some(1..=65536))
            || row.get::<_, Option<String>>(2)?.as_deref() != Some("application/json")
            || row.get::<_, Option<String>>(3)?.is_none()
        {
            return Ok(false);
        }
        let reader = sealed_parts::Reader::open(db, "objects", row.get(4)?)?;
        let mut bytes = vec![0; reader.len()];
        reader.read_at_exact(&mut bytes, 0)?;
        let Ok(message) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return Ok(false);
        };
        if message["Event"] != "s3:TestEvent"
            && message
                .pointer("/Records/0/s3/object/sequencer")
                .and_then(|x| x.as_str())
                != Some(seq)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Store {
    /// The oldest queued messages of a local queue bucket, in publication order.
    pub(crate) async fn queued(
        &self,
        queue: String,
        limit: usize,
    ) -> S3Result<Vec<(String, Vec<u8>)>> {
        self.snapshot(move |db| {
            if !db
                .table_exists(None, "notification_messages")
                .map_err(internal)?
            {
                return Ok(Vec::new());
            }
            let mut stmt = db
                .prepare(
                    "SELECT objects.rowid,key FROM notification_messages
                     JOIN objects USING(bucket,key) WHERE bucket=? ORDER BY key LIMIT ?",
                )
                .map_err(internal)?;
            let rows = stmt
                .query_map(params![queue, limit as i64], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(internal)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(internal)?;
            let mut out = Vec::with_capacity(rows.len());
            for (row, key) in rows {
                let body = sealed_parts::Reader::open(&db, "objects", row).map_err(internal)?;
                let mut data = vec![0; body.len()];
                body.read_at_exact(&mut data, 0).map_err(internal)?;
                out.push((key, data));
            }
            Ok(out)
        })
        .await
    }

    /// Acknowledge a delivered message the way an event consumer's DeleteObject does.
    /// Returns false when it was already gone or replaced.
    pub(crate) async fn acknowledge(&self, queue: String, key: String) -> S3Result<bool> {
        self.run(move |db| {
            let tx = versions::begin(db)?;
            if require_message(&tx, &queue, &key).is_err() {
                return Ok(false);
            }
            versions::remove(
                &tx,
                DeleteObjectInput {
                    bucket: queue,
                    key,
                    ..Default::default()
                },
            )?;
            tx.commit().map_err(write_error)?;
            Ok(true)
        })
        .await
    }
}
