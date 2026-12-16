//! Read-only reconciliation. Directory entries and a DB snapshot cannot be
//! observed atomically, so an unreferenced file never implies permission to unlink.
use super::*;

#[derive(Default, serde::Serialize)]
struct Inventory {
    referenced: u64,
    held: u64,
    missing: u64,
    unverifiable: u64,
    invalid_reference: u64,
    unreferenced: u64,
    partial: u64,
    unexpected: u64,
    pending_uploads: i64,
}

fn valid(id: &str) -> bool {
    id.len() == 48
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn report(db: &Connection, dir: &Path, key: &DbKey) -> Result<(), Error> {
    db.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
    let mut counts = Inventory {
        pending_uploads: db.query_row("SELECT count(*) FROM uploads", [], |r| r.get(0))?,
        ..Default::default()
    };
    // Include historical versions even if the live projection is a delete marker.
    let mut refs = db.prepare(
        "SELECT m.id,m.len,m.hash,h.etag,h.hold,length(h.data)
        FROM mirrors m LEFT JOIN history h USING(seq)",
    )?;
    let mut rows = refs.query([])?;
    while let Some(row) = rows.next()? {
        counts.referenced += 1;
        let id: String = row.get(0)?;
        let len: i64 = row.get(1)?;
        let hash: Vec<u8> = row.get(2)?;
        if row.get::<_, Option<bool>>(4)? == Some(true) {
            counts.held += 1;
        }
        if !valid(&id)
            || hash.len() != 32
            || row.get::<_, Option<String>>(3)?.is_none()
            || row.get::<_, Option<i64>>(5)? != Some(len)
        {
            counts.invalid_reference += 1;
            continue;
        }
        let path = dir.join(format!("{id}.body"));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => counts.missing += 1,
            Err(e) => return Err(e.into()),
            Ok(meta) if !meta.is_file() || verify(&path, key, len, &hash).is_err() => {
                counts.unverifiable += 1
            }
            Ok(_) => {}
        }
    }
    let mut lookup = db.prepare("SELECT 1 FROM mirrors WHERE id=?")?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name.strip_suffix(".body") {
            if !valid(id) || !entry.file_type()?.is_file() {
                counts.unexpected += 1;
            } else if !lookup.exists([id])? {
                counts.unreferenced += 1;
            }
        } else if let Some(id) = name.strip_suffix(".partial") {
            if valid(id) && entry.file_type()?.is_file() {
                counts.partial += 1;
            } else {
                counts.unexpected += 1;
            }
        }
    }
    let clean = counts.missing == 0
        && counts.invalid_reference == 0
        && counts.unverifiable == 0
        && counts.unreferenced == 0
        && counts.partial == 0
        && counts.unexpected == 0;
    println!("inventory {}", serde_json::to_string(&counts)?);
    if !clean {
        return Err("external file review required".into());
    }
    Ok(())
}
