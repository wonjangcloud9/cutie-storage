//! Versioned tags live with history, never on its replaceable live projection.
use super::*;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS object_tags(
 bucket TEXT NOT NULL,key TEXT NOT NULL,tags TEXT NOT NULL,PRIMARY KEY(bucket,key),
 FOREIGN KEY(bucket,key) REFERENCES objects(bucket,key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS history_tags(
 seq INTEGER PRIMARY KEY REFERENCES history(seq) ON DELETE CASCADE,tags TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS upload_tags(
 upload TEXT PRIMARY KEY REFERENCES uploads(id) ON DELETE CASCADE,tags TEXT NOT NULL);";

pub(super) fn validate(tags: &[Tag], limit: usize) -> S3Result<()> {
    if tags.len() > limit {
        return Err(s3_error!(InvalidTag));
    }
    let mut keys = std::collections::HashSet::new();
    for tag in tags {
        let (Some(k), Some(v)) = (&tag.key, &tag.value) else {
            return Err(s3_error!(InvalidTag));
        };
        if k.is_empty()
            || !keys.insert(k)
            || k.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("aws:"))
            || k.encode_utf16().count() > 128
            || v.encode_utf16().count() > 256
            || !k
                .chars()
                .chain(v.chars())
                .all(|c| c.is_alphanumeric() || " _.:/=+-@".contains(c))
        {
            return Err(s3_error!(InvalidTag));
        }
    }
    Ok(())
}

pub(super) fn parse(header: Option<&str>) -> S3Result<TagSet> {
    fn decode(s: &str) -> S3Result<String> {
        percent_encoding::percent_decode_str(&s.replace('+', " "))
            .decode_utf8()
            .map(|s| s.into_owned())
            .map_err(|_| s3_error!(InvalidTag))
    }
    let mut tags = vec![];
    if let Some(header) = header.filter(|h| !h.is_empty()) {
        for item in header.split('&') {
            let (k, v) = item.split_once('=').unwrap_or((item, ""));
            tags.push(Tag {
                key: Some(decode(k)?),
                value: Some(decode(v)?),
            });
        }
    }
    validate(&tags, 10)?;
    Ok(tags)
}

// Writers remove a row when its last tag is deleted. An empty stored set
// is not evidence of an untagged object. Never propagate it through COPY.
fn stored(raw: &str, limit: usize) -> S3Result<TagSet> {
    // Even with JSON escapes each accepted UTF-16 code unit takes at
    // most six bytes. Bound allocations before parsing a damaged row.
    if raw.len() > limit * (6 * (128 + 256) + 64) {
        return Err(s3_error!(InternalError));
    }
    let tags: TagSet = serde_json::from_str(raw).map_err(|_| s3_error!(InternalError))?;
    if tags.is_empty() || validate(&tags, limit).is_err() {
        return Err(s3_error!(InternalError));
    }
    Ok(tags)
}

// A valid foreign key does not exclude a tag attached to a delete marker,
// or one left on the live projection after enabling versioning.
pub(super) fn consistent(db: &Connection, bucket: Option<&str>) -> rusqlite::Result<bool> {
    for (table, query, scope, limit) in [
        (
            "object_tags",
            "SELECT t.tags, o.key IS NOT NULL AND v.bucket IS NULL FROM object_tags t
          LEFT JOIN objects o USING(bucket,key) LEFT JOIN versioning v ON v.bucket=t.bucket",
            "t.bucket",
            10,
        ),
        (
            "history_tags",
            "SELECT t.tags,h.etag IS NOT NULL FROM history_tags t LEFT JOIN history h ON t.seq=h.seq",
            "h.bucket",
            10,
        ),
        (
            "upload_tags",
            "SELECT t.tags,u.id IS NOT NULL FROM upload_tags t LEFT JOIN uploads u ON t.upload=u.id",
            "u.bucket",
            10,
        ),
        (
            "bucket_settings",
            "SELECT value,1 FROM bucket_settings WHERE kind='tags'",
            "bucket",
            50,
        ),
    ] {
        if !db.table_exists(Some("main"), table)? {
            continue;
        }
        let mut sql = query.to_owned();
        if bucket.is_some() {
            sql.push_str(if table == "bucket_settings" {
                " AND "
            } else {
                " WHERE "
            });
            sql.push_str(scope);
            sql.push_str("=?1");
        }
        let mut stmt = db.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(bucket))?;
        while let Some(row) = rows.next()? {
            if !row.get::<_, bool>(1)?
                || !row
                    .get_ref(0)?
                    .as_str()
                    .is_ok_and(|v| stored(v, limit).is_ok())
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn decode_row(row: rusqlite::Result<String>) -> S3Result<TagSet> {
    row.optional()
        .map_err(internal)?
        .map(|s| stored(&s, 10))
        .transpose()
        .map(Option::unwrap_or_default)
}
pub(super) fn staged(db: &Connection, id: &str) -> S3Result<TagSet> {
    decode_row(
        db.query_row("SELECT tags FROM upload_tags WHERE upload=?", [id], |r| {
            r.get(0)
        }),
    )
}
pub(super) fn load(db: &Connection, b: &str, k: &str, seq: Option<i64>) -> S3Result<TagSet> {
    decode_row(match seq {
        Some(seq) => db.query_row("SELECT tags FROM history_tags WHERE seq=?", [seq], |r| {
            r.get(0)
        }),
        None => db.query_row(
            "SELECT tags FROM object_tags WHERE bucket=? AND key=?",
            [b, k],
            |r| r.get(0),
        ),
    })
}
pub(super) fn save(
    db: &Connection,
    b: &str,
    k: &str,
    id: Option<&str>,
    tags: &TagSet,
) -> S3Result<()> {
    let data = serde_json::to_string(tags).map_err(internal)?;
    if let Some(id) = id {
        let seq: i64 = db
            .query_row(
                "SELECT seq FROM history WHERE bucket=? AND key=? AND id=?",
                [b, k, id],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if tags.is_empty() {
            db.execute("DELETE FROM history_tags WHERE seq=?", [seq])
        } else {
            db.execute(
                "INSERT OR REPLACE INTO history_tags VALUES(?,?)",
                params![seq, data],
            )
        }
    } else if tags.is_empty() {
        db.execute("DELETE FROM object_tags WHERE bucket=? AND key=?", [b, k])
    } else {
        db.execute(
            "INSERT OR REPLACE INTO object_tags VALUES(?,?,?)",
            params![b, k, data],
        )
    }
    .map_err(write_error)?;
    Ok(())
}

pub(super) fn target(
    db: &Connection,
    b: &str,
    k: &str,
    id: Option<&str>,
) -> S3Result<Option<versions::Version>> {
    bucket(db, b)?;
    let version = versions::resolve(db, b, k, id)?;
    if version.is_none()
        && !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE bucket=? AND key=?)",
                [b, k],
                |r| r.get::<_, bool>(0),
            )
            .map_err(internal)?
    {
        return Err(s3_error!(NoSuchKey));
    }
    Ok(version)
}
pub(super) fn read_action(version: Option<&str>) -> &'static str {
    if version.is_some() {
        "s3:GetObjectVersionTagging"
    } else {
        "s3:GetObjectTagging"
    }
}

// A newly published object has no explicit version selector, even when the
// destination bucket assigns it a new version ID.
pub(super) fn check_new(db: &Connection, b: &str, k: &str, tags: &TagSet) -> S3Result<()> {
    if !tags.is_empty() {
        policy::write(db, b, k, "s3:PutObjectTagging", tags)?;
    }
    Ok(())
}

impl Store {
    pub(super) async fn read_tags(
        &self,
        i: GetObjectTaggingInput,
        access: Option<String>,
    ) -> S3Result<GetObjectTaggingOutput> {
        self.snapshot(move |db| {
            let action = read_action(i.version_id.as_deref());
            compat::require_tagging(&db, &i.bucket, &i.key, access.as_deref(), action)?;
            policy::check(&db, &i.bucket, &i.key, read_action(i.version_id.as_deref()))?;
            let v = target(&db, &i.bucket, &i.key, i.version_id.as_deref())?;
            let mut tag_set = load(&db, &i.bucket, &i.key, v.as_ref().map(|v| v.seq))?;
            if minio_compat() {
                tag_set.sort_by(|a, b| a.key.cmp(&b.key));
            }
            Ok(GetObjectTaggingOutput {
                tag_set,
                version_id: v.map(|v| v.id).or(i.version_id),
            })
        })
        .await
    }
    pub(super) async fn set_tags(
        &self,
        b: String,
        k: String,
        id: Option<String>,
        replacement: Option<TagSet>,
        access: Option<String>,
    ) -> S3Result<Option<String>> {
        let replace = replacement.is_some();
        let tags = replacement.unwrap_or_default();
        validate(&tags, 10)?;
        self.run(move |db| {
            let tx = versions::begin(db)?;
            let action = match (replace, id.is_some()) {
                (true, false) => "s3:PutObjectTagging",
                (true, true) => "s3:PutObjectVersionTagging",
                (false, false) => "s3:DeleteObjectTagging",
                (false, true) => "s3:DeleteObjectVersionTagging",
            };
            compat::require_tagging(&tx, &b, &k, access.as_deref(), action)?;
            if replace {
                policy::write(
                    &tx,
                    &b,
                    &k,
                    if id.is_some() {
                        "s3:PutObjectVersionTagging"
                    } else {
                        "s3:PutObjectTagging"
                    },
                    &tags,
                )?;
            }
            // An empty PUT also removes every existing tag.
            if tags.is_empty() {
                policy::check(
                    &tx,
                    &b,
                    &k,
                    if id.is_some() {
                        "s3:DeleteObjectVersionTagging"
                    } else {
                        "s3:DeleteObjectTagging"
                    },
                )?;
            }
            let v = target(&tx, &b, &k, id.as_deref())?;
            if v.as_ref()
                .and_then(|v| v.lock.as_ref())
                .is_some_and(|l| l.hold || l.until.is_some_and(|t| t > versions::now()))
            {
                return Err(s3_error!(AccessDenied));
            }
            let version_id = v.map(|v| v.id);
            save(&tx, &b, &k, version_id.as_deref(), &tags)?;
            tx.commit().map_err(write_error)?;
            Ok(version_id.or(id))
        })
        .await
    }
}

#[cfg(test)]
#[test]
fn fuzz_tagging_header() {
    let seeds: &[&[u8]] = &[b"a=1&b=two%20words", b"key+name=%E2%9C%93", b""];
    let dictionary: &[&[u8]] = &[b"&", b"=", b"%", b"%FF", b"+", b"%00", b"aws:"];
    crate::fuzzing::run("tags", 3, 20_000, seeds, dictionary, |data| {
        if let Ok(tags) = parse(Some(&String::from_utf8_lossy(data))) {
            assert!(tags.len() <= 10);
        }
    });
}
