//! Compare two pinned database views by logical content. SQLCipher export can
//! renumber implicit rowids, so order by declared keys and stream each BLOB
//! using the rowid in its own database.
use super::{DbKey, Error, unlock};
use crate::store::sealed_parts;
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Exact,
    AllowHistoryRepack,
    PartKeys,
    BodyKeys,
}
fn open(path: &Path, key: Option<&DbKey>) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    unlock(&db, key)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; BEGIN DEFERRED;")?;
    Ok(db)
}

#[derive(Clone, Copy)]
struct View<'a> {
    db: &'a Connection,
    // Only fixed internal schema identifiers, never file names.
    name: &'static str,
}

fn schema(view: View<'_>) -> Result<Vec<(String, String, String)>, Error> {
    let mut stmt = view.db.prepare(&format!(
        "SELECT type,name,sql FROM {}.sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name",
        view.name
    ))?;
    Ok(stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?)
}

pub(super) fn matching_tables(db: &Connection) -> Result<Vec<String>, Error> {
    let original = schema(View {
        db,
        name: "original",
    })?;
    if original != schema(View { db, name: "main" })? {
        return Err("base schema changed, create a full snapshot".into());
    }
    Ok(original
        .into_iter()
        .filter_map(|(kind, name, _)| (kind == "table").then_some(name))
        .collect())
}

pub(super) fn ident(name: &str) -> Result<String, Error> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("unsupported database identifier".into());
    }
    Ok(format!("\"{name}\""))
}

mod gap;
pub(crate) use gap::snapshot_gap;

struct Projection {
    columns: Vec<String>,
    order: Vec<String>,
    body: Option<usize>,
}

impl Projection {
    fn sql(&self, view: View, table: &str) -> Result<String, Error> {
        Ok(format!(
            "SELECT rowid,{} FROM {}.{} ORDER BY {}",
            self.columns.join(","),
            view.name,
            ident(table)?,
            self.order.join(",")
        ))
    }
}

fn projection(a: View, table: &str) -> Result<Projection, Error> {
    let mut columns = Vec::new();
    let mut order = Vec::new();
    let mut body = None;
    let mut info =
        a.db.prepare("SELECT name,pk,type FROM pragma_table_info(?,?) ORDER BY cid")?;
    let mut rows = info.query([table, a.name])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let pk: i64 = row.get(1)?;
        let ty: String = row.get(2)?;
        if pk != 0 {
            order.push((pk, ident(&name)?));
        }
        // The recovery harness stores a fixed-size SHA256 as metadata.
        // Release exports still reject external catalogs without their files.
        #[cfg(test)]
        if (table == "mirrors" && name == "hash")
            || (table == "external_ranges" && name == "digest")
        {
            columns.push(ident(&name)?);
            continue;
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
        order.push((1, ident("name")?));
    }
    if order.is_empty() {
        return Err("missing primary key".into());
    }
    order.sort();
    Ok(Projection {
        columns,
        order: order.into_iter().map(|(_, name)| name).collect(),
        body,
    })
}

fn compare_table(
    a: View<'_>,
    b: View<'_>,
    table: &str,
    buffers: &mut [Vec<u8>; 2],
    mode: Mode,
) -> Result<(), Error> {
    let plan = projection(a, table)?;
    let mut left = a.db.prepare(&plan.sql(a, table)?)?;
    let mut right = b.db.prepare(&plan.sql(b, table)?)?;
    let Projection { columns, body, .. } = plan;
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
        let (first, second) = if (matches!(mode, Mode::PartKeys | Mode::BodyKeys)
            && table == "upload_parts")
            || (mode == Mode::BodyKeys && matches!(table, "objects" | "history"))
        {
            let first = sealed_parts::Reader::open(a.db, table, x.get(0)?)?;
            let second = sealed_parts::Reader::open(b.db, table, y.get(0)?)?;
            if !second.key_changed(&first) {
                return Err("body key was not rotated".into());
            }
            (first, second)
        } else {
            (
                sealed_parts::Reader::raw(a.db, a.name, table, x.get(0)?)?,
                sealed_parts::Reader::raw(b.db, b.name, table, y.get(0)?)?,
            )
        };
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
    mode: Mode,
) -> Result<(), Error> {
    let a = open(source, source_key)?;
    let b = open(dest, key)?;
    sealed_parts::kms::validate(&a)?;
    sealed_parts::kms::validate(&b)?;
    views(
        View {
            db: &a,
            name: "main",
        },
        View {
            db: &b,
            name: "main",
        },
        mode,
    )
}

pub(super) fn attached(db: &Connection) -> Result<(), Error> {
    views(
        View {
            db,
            name: "original",
        },
        View { db, name: "main" },
        Mode::Exact,
    )
}

fn views(a: View<'_>, b: View<'_>, mode: Mode) -> Result<(), Error> {
    let mut tables = schema(a)?;
    let mut target = schema(b)?;
    if matches!(mode, Mode::PartKeys | Mode::BodyKeys) {
        // Compare rotated bodies through their authenticated plaintext.
        // Only the relevant v1 metadata tables and guards may differ.
        sealed_parts::check(a.db, true)?;
        sealed_parts::check(b.db, true)?;
        if !sealed_parts::enabled(b.db)? {
            return Err("target has no sealed part support".into());
        }
        if mode == Mode::BodyKeys {
            if !sealed_parts::bodies::enabled(b.db)? {
                return Err("target has no sealed bodies".into());
            }
            tables.retain(|(_, _, sql)| !sealed_parts::bodies::is_definition(sql));
            target.retain(|(_, _, sql)| !sealed_parts::bodies::is_definition(sql));
        }
        tables.retain(|(_, _, sql)| !sealed_parts::is_definition(sql));
        target.retain(|(_, _, sql)| !sealed_parts::is_definition(sql));
    }
    if tables.len() != target.len()
        || tables.iter().zip(&target).any(|(left, right)| {
            left != right
                && !(mode == Mode::AllowHistoryRepack
                    && left.0 == "table"
                    && right.0 == "table"
                    && left.1 == "history"
                    && right.1 == "history"
                    && super::repack::equivalent(&left.2, &right.2))
        })
        || !tables
            .iter()
            .any(|(kind, name, _)| kind == "table" && name == "objects")
    {
        return Err("copy schema mismatch".into());
    }
    for View { db, name } in [a, b] {
        let ok: String =
            db.query_row(&format!("PRAGMA {name}.integrity_check"), [], |r| r.get(0))?;
        if ok != "ok"
            || db
                .prepare(&format!("PRAGMA {name}.foreign_key_check"))?
                .exists([])?
        {
            return Err("database failed integrity check".into());
        }
    }
    // Pre-versioning databases have no
    // retention records. Validate the destination before publishing it.
    if b.db.table_exists(Some("main"), "versioning")?
        && !crate::store::bodies::locks_valid(b.db, None)?
    {
        return Err("inconsistent object lock metadata".into());
    }
    if !crate::store::bodies::policies_valid(b.db, None)? {
        return Err("inconsistent bucket policy metadata".into());
    }
    if !crate::store::bodies::bindings_valid(b.db, None)? {
        return Err("inconsistent multipart binding metadata".into());
    }
    let mut buffers = [vec![0; 256 * 1024], vec![0; 256 * 1024]];
    for (kind, name, _) in tables {
        if kind == "table" {
            compare_table(a, b, &name, &mut buffers, mode)?;
        }
    }
    Ok(())
}
