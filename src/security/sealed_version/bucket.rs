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
    collect(db, request.bucket)
}

fn collect(db: &Connection, bucket: String) -> Result<Vec<Selection>, Error> {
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
         ORDER BY key,seq DESC LIMIT ?",
    )?;
    let entries = stmt
        .query_map(params![bucket, batch::MAX_VERSIONS as i64 + 1], |r| {
            Ok(Selection {
                bucket: bucket.clone(),
                key: r.get(0)?,
                version_id: r.get(1)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if !(1..=batch::MAX_VERSIONS).contains(&entries.len()) {
        return Err("expected 1 to 10000 bucket body versions".into());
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
        let blob = crate::store::sealed_parts::Reader::open(db, "history", seq)?;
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

#[test]
fn inventory_never_truncates_hidden_versions() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE versioning(bucket TEXT);
        INSERT INTO versioning VALUES('test');
        CREATE TABLE history(bucket TEXT,key TEXT,seq INTEGER,id TEXT,etag TEXT);
        INSERT INTO history VALUES('test','same',10002,'marker',NULL);",
    )
    .unwrap();
    let inventory = || collect(&db, "test".into());
    assert!(inventory().is_err());
    db.execute_batch(
        "WITH RECURSIVE versions(n) AS (
        VALUES(1) UNION ALL SELECT n+1 FROM versions WHERE n<10000)
        INSERT INTO history SELECT 'test','same',n,n,'body' FROM versions;",
    )
    .unwrap();
    let versions = inventory().unwrap();
    assert_eq!(versions.len(), 10000);
    assert_eq!(versions[0].version_id, "10000");
    assert_eq!(versions[9999].version_id, "1");
    db.execute_batch("INSERT INTO history VALUES('test','same',10001,'extra','body')")
        .unwrap();
    assert!(inventory().is_err());
}
