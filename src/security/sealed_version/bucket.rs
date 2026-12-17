//! Compare the complete body inventory to an independently pinned snapshot.
//! A valid version-set digest alone cannot prove that a selection was complete.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    bucket: String,
}

pub(super) fn inventory(db: &Connection) -> Result<Vec<Selection>, Error> {
    let mut raw = Vec::new();
    std::io::stdin().lock().take(16385).read_to_end(&mut raw)?;
    if raw.len() > 16384 {
        return Err("bucket request too large".into());
    }
    let request: Request = serde_json::from_slice(&raw).map_err(|_| "expected bucket on stdin")?;
    let bucket = request.bucket;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM versioning WHERE bucket=?)",
        [&bucket],
        |r| r.get::<_, bool>(0),
    )? {
        return Err("expected a versioned bucket".into());
    }
    // Keep the same upper bound as the authenticated manifest reader.
    // An extra row must fail the job, never silently drop older bodies.
    let mut stmt = db.prepare(
        "SELECT key,id FROM history WHERE bucket=? AND etag IS NOT NULL
         ORDER BY key,seq DESC LIMIT 1001",
    )?;
    let entries = stmt
        .query_map([&bucket], |r| {
            Ok(Selection {
                bucket: bucket.clone(),
                key: r.get(0)?,
                version_id: r.get(1)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if !(1..=1000).contains(&entries.len()) {
        return Err("expected 1 to 1000 bucket body versions".into());
    }
    Ok(entries)
}

pub(super) fn compare(
    db: &Connection,
    entries: Vec<(i64, Record)>,
    folder: &Path,
    pin: &str,
    master: &DbKey,
) -> Result<(), Error> {
    let pins = batch::manifest(folder, pin, ".cv1")?;
    let count = entries.len();
    if pins.len() != count {
        return Err("bucket version count mismatch".into());
    }
    let mut required: std::collections::HashMap<_, _> = entries
        .into_iter()
        .map(|(seq, record)| (record.selection.clone(), (seq, record)))
        .collect();
    let mut bytes = 0;
    for file in pins {
        let (_, actual) = verified(&folder.join(file.file), &file.sealed_sha256, master)?;
        let (seq, mut expected) = required
            .remove(&actual.selection)
            .ok_or("unexpected or duplicate bucket version")?;
        let blob = db.blob_open("main", "history", "data", seq, true)?;
        expected.sha256 = transfer(blob, std::io::sink(), None)?;
        if actual != expected {
            return Err("bucket version evidence mismatch".into());
        }
        bytes += expected.bytes;
    }
    if !required.is_empty() {
        return Err("missing bucket version".into());
    }
    println!(
        "{}",
        serde_json::json!({"verified":true,"body_versions":count,"bytes":bytes,"manifest_sha256":pin})
    );
    Ok(())
}
