//! Refresh a private copy of a prior encrypted snapshot. Never update the
//! archive or the live DB. Unchanged pages retain their prior ciphertext.
use super::{
    Error,
    compare::{ident, matching_tables},
};
use rusqlite::{Connection, OptionalExtension, functions::FunctionFlags};

pub(super) fn prepare(db: &Connection) -> Result<(), Error> {
    // Parent and child tables are refreshed separately. Validate every FK
    // against the completed staging DB in compare::attached before commit.
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=OFF; PRAGMA secure_delete=ON",
    )?;
    crate::store::sealed_parts::register(db)?;
    db.create_scalar_function(
        "cutie_history_writer",
        0,
        FunctionFlags::SQLITE_INNOCUOUS,
        |_| Ok(1),
    )?;
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err("expected a sealed rollback-journal snapshot".into());
    }
    Ok(())
}

pub(super) fn apply(db: &Connection) -> Result<(), Error> {
    let tables = matching_tables(db)?;
    let same: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.owner_identity m
        JOIN original.owner_identity s USING(singleton,id) WHERE singleton=1)",
        [],
        |r| r.get(0),
    )?;
    if !same {
        return Err("base belongs to another installation".into());
    }
    let mut buf = vec![0; 256 * 1024];
    let mut other = vec![0; buf.len()];
    // Usage triggers fire while rows are copied, so the two quota tables are
    // copied last and end equal to the source. A quota may also refuse an
    // intermediate state: only then, lift the quotas and copy again. An idle
    // snapshot writes nothing and stays byte-identical to its base.
    let quota_tables = ["bucket_quotas", "bucket_usage"];
    let ordered: Vec<&String> = tables
        .iter()
        .filter(|t| !quota_tables.contains(&t.as_str()))
        .chain(tables.iter().filter(|t| quota_tables.contains(&t.as_str())))
        .filter(|t| t.as_str() != "sqlite_sequence")
        .collect();
    let copy = |buf: &mut Vec<u8>, other: &mut Vec<u8>| -> Result<(), Error> {
        for table in &ordered {
            refresh(db, table, buf, other)?;
        }
        Ok(())
    };
    db.execute_batch("SAVEPOINT quota_copy")?;
    match copy(&mut buf, &mut other) {
        Err(e) if e.to_string().contains("bucket quota exceeded") => {
            db.execute_batch("ROLLBACK TO quota_copy")?;
            db.execute("DELETE FROM main.bucket_quotas", [])?;
            copy(&mut buf, &mut other)?;
        }
        result => result?,
    }
    db.execute_batch("RELEASE quota_copy")?;
    // Explicit history inserts can advance the high-water mark. Preserve
    // gaps left by deleted versions, including when the table is now empty.
    if tables.iter().any(|t| t == "sqlite_sequence") {
        let changed:bool=db.query_row("SELECT EXISTS(SELECT * FROM original.sqlite_sequence EXCEPT SELECT * FROM main.sqlite_sequence)
            OR EXISTS(SELECT * FROM main.sqlite_sequence EXCEPT SELECT * FROM original.sqlite_sequence)",[],|r|r.get(0))?;
        if changed {
            db.execute_batch(
                "DELETE FROM main.sqlite_sequence;
                INSERT INTO main.sqlite_sequence SELECT * FROM original.sqlite_sequence;",
            )?;
        }
    }
    Ok(())
}

pub(super) fn refresh(
    db: &Connection,
    table: &str,
    buf: &mut [u8],
    other: &mut [u8],
) -> Result<(), Error> {
    let name = ident(table)?;
    let mut info =
        db.prepare("SELECT name,pk,type FROM pragma_table_info(?,'main') ORDER BY cid")?;
    let mut rows = info.query([table])?;
    let mut keys = Vec::new();
    let mut same = Vec::new();
    let mut values = Vec::new();
    let mut blob = false;
    while let Some(row) = rows.next()? {
        let field = ident(&row.get::<_, String>(0)?)?;
        let predicate = format!("d.{field} IS s.{field}");
        if row.get::<_, i64>(1)? != 0 {
            keys.push(predicate.clone());
        }
        if row.get::<_, String>(2)?.eq_ignore_ascii_case("BLOB") {
            if blob || field != "\"data\"" {
                return Err("unsupported binary field".into());
            }
            blob = true;
            values.push(
                "CASE WHEN s.data IS NULL THEN NULL ELSE zeroblob(length(s.data)) END".to_owned(),
            );
            same.push("length(d.data) IS length(s.data)".to_owned());
        } else {
            values.push(format!("s.{field}"));
            same.push(predicate);
        }
    }
    if keys.is_empty() {
        return Err("missing snapshot primary key".into());
    }
    let keys = keys.join(" AND ");
    let equal = same.join(" AND ");
    db.execute(
        &format!(
            "DELETE FROM main.{name} AS d WHERE NOT EXISTS(
        SELECT 1 FROM original.{name} AS s WHERE {keys})"
        ),
        [],
    )?;
    if !blob {
        db.execute(
            &format!(
                "INSERT OR REPLACE INTO main.{name}
            SELECT s.* FROM original.{name} AS s WHERE NOT EXISTS(
            SELECT 1 FROM main.{name} AS d WHERE {equal})"
            ),
            [],
        )?;
        return Ok(());
    }
    // Iterate only the read-only source. A live cursor over staging would
    // have undefined visibility when its own table is changed.
    let mut source = db.prepare(&format!("SELECT rowid,length(data) FROM original.{name}"))?;
    let mut lookup = db.prepare(&format!(
        "SELECT d.rowid FROM original.{name} s
        JOIN main.{name} d ON {keys} WHERE s.rowid=? AND {equal}"
    ))?;
    let mut replace = db.prepare(&format!(
        "INSERT OR REPLACE INTO main.{name}
        SELECT {} FROM original.{name} s WHERE s.rowid=? RETURNING rowid",
        values.join(",")
    ))?;
    let mut rows = source.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let len = row
            .get::<_, Option<i64>>(1)?
            .map(usize::try_from)
            .transpose()?;
        let existing: Option<i64> = lookup.query_row([id], |r| r.get(0)).optional()?;
        if let Some(old) = existing {
            if len.is_none() {
                continue;
            }
            let src = db.blob_open("original", table, "data", id, true)?;
            let dst = db.blob_open("main", table, "data", old, true)?;
            let mut matched = true;
            for offset in (0..src.len()).step_by(buf.len()) {
                let n = buf.len().min(src.len() - offset);
                src.read_at_exact(&mut buf[..n], offset)?;
                dst.read_at_exact(&mut other[..n], offset)?;
                if buf[..n] != other[..n] {
                    matched = false;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        let target: i64 = replace.query_row([id], |r| r.get(0))?;
        if let Some(len) = len {
            let src = db.blob_open("original", table, "data", id, true)?;
            let mut dst = db.blob_open("main", table, "data", target, false)?;
            for offset in (0..len).step_by(buf.len()) {
                let n = buf.len().min(len - offset);
                src.read_at_exact(&mut buf[..n], offset)?;
                dst.write_at(&buf[..n], offset)?;
                #[cfg(test)]
                if table == "history" && offset == 0 && n < len {
                    crate::recovery::interrupt("repack-history");
                }
            }
            dst.close()?;
        }
    }
    Ok(())
}
