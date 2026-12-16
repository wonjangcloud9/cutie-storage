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

pub(super) fn validate(tags: &TagSet, limit: usize) -> S3Result<()> {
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
            let (k, v) = item.split_once('=').ok_or_else(|| s3_error!(InvalidTag))?;
            tags.push(Tag {
                key: Some(decode(k)?),
                value: Some(decode(v)?),
            });
        }
    }
    validate(&tags, 10)?;
    Ok(tags)
}

fn decode_row(row: rusqlite::Result<String>) -> S3Result<TagSet> {
    row.optional()
        .map_err(internal)?
        .map(|s| serde_json::from_str(&s).map_err(internal))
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
    ) -> S3Result<GetObjectTaggingOutput> {
        self.snapshot(move |db| {
            policy::check(&db, &i.bucket, &i.key, read_action(i.version_id.as_deref()))?;
            let v = target(&db, &i.bucket, &i.key, i.version_id.as_deref())?;
            let tag_set = load(&db, &i.bucket, &i.key, v.as_ref().map(|v| v.seq))?;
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
    ) -> S3Result<Option<String>> {
        let replace = replacement.is_some();
        let tags = replacement.unwrap_or_default();
        validate(&tags, 10)?;
        self.run(move |db| {
            let tx = versions::begin(db)?;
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
