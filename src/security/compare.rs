//! Compare two stopped databases by logical content. SQLCipher export can
//! renumber implicit rowids, so order by declared keys and stream each BLOB
//! using the rowid in its own database.
use super::{DbKey, Error, unlock};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use std::path::Path;

fn open(path: &Path, key: Option<&DbKey>) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    unlock(&db, key)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; BEGIN DEFERRED;")?;
    Ok(db)
}

fn schema(db: &Connection) -> Result<Vec<(String, String, String)>, Error> {
    let mut stmt = db.prepare(
        "SELECT type,name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name",
    )?;
    Ok(stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?)
}

fn ident(name: &str) -> Result<String, Error> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("unsupported database identifier".into());
    }
    Ok(format!("\"{name}\""))
}

fn compare_table(
    a: &Connection,
    b: &Connection,
    table: &str,
    buffers: &mut [Vec<u8>; 2],
) -> Result<(), Error> {
    let mut columns = Vec::new();
    let mut order = Vec::new();
    let mut body = None;
    let mut info = a.prepare("SELECT name,pk,type FROM pragma_table_info(?) ORDER BY cid")?;
    let mut rows = info.query([table])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let pk: i64 = row.get(1)?;
        let ty: String = row.get(2)?;
        if pk != 0 {
            order.push((pk, ident(&name)?));
        }
        if ty.eq_ignore_ascii_case("BLOB") {
            if name != "data" || body.is_some() {
                return Err("unsupported binary column".into());
            }
            body = Some(columns.len() + 1);
            columns.push("typeof(data)".to_owned());
            columns.push("length(data)".to_owned());
        } else {
            columns.push(ident(&name)?);
        }
    }
    if table == "sqlite_sequence" {
        order.push((1, "name".to_owned()));
    }
    if order.is_empty() {
        return Err("missing primary key".into());
    }
    order.sort();
    let order = order
        .into_iter()
        .map(|(_, name)| name)
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT rowid,{} FROM {} ORDER BY {order}",
        columns.join(","),
        ident(table)?
    );
    let mut left = a.prepare(&sql)?;
    let mut right = b.prepare(&sql)?;
    let mut source = left.query([])?;
    let mut target = right.query([])?;
    loop {
        let (x, y) = match (source.next()?, target.next()?) {
            (None, None) => break,
            (Some(x), Some(y)) => (x, y),
            _ => return Err("copy row count mismatch".into()),
        };
        for index in 1..=columns.len() {
            if x.get_ref(index)? != y.get_ref(index)? {
                return Err("copy metadata mismatch".into());
            }
        }
        let Some(index) = body else { continue };
        match x.get_ref(index)? {
            ValueRef::Text(b"null") => continue,
            ValueRef::Text(b"blob") => (),
            _ => return Err("invalid body type".into()),
        }
        let first = a.blob_open("main", table, "data", x.get(0)?, true)?;
        let second = b.blob_open("main", table, "data", y.get(0)?, true)?;
        let [l, r] = buffers;
        for offset in (0..first.len()).step_by(l.len()) {
            let n = l.len().min(first.len() - offset);
            first.read_at_exact(&mut l[..n], offset)?;
            second.read_at_exact(&mut r[..n], offset)?;
            if l[..n] != r[..n] {
                return Err("copy body mismatch".into());
            }
        }
    }
    Ok(())
}

pub(super) fn verify(
    source: &Path,
    source_key: Option<&DbKey>,
    dest: &Path,
    key: Option<&DbKey>,
) -> Result<(), Error> {
    let a = open(source, source_key)?;
    let b = open(dest, key)?;
    let tables = schema(&a)?;
    if tables != schema(&b)?
        || !tables
            .iter()
            .any(|(kind, name, _)| kind == "table" && name == "objects")
    {
        return Err("copy schema mismatch".into());
    }
    for db in [&a, &b] {
        let ok: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if ok != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err("database failed integrity check".into());
        }
    }
    let mut buffers = [vec![0; 256 * 1024], vec![0; 256 * 1024]];
    for (kind, name, _) in tables {
        if kind == "table" {
            compare_table(&a, &b, &name, &mut buffers)?;
        }
    }
    Ok(())
}
