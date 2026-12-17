//! Merge two independently scrubbed archives without materializing an object inventory.
use super::{DbKey, Error, View, open, projection, schema, sealed_parts};
use crate::security::snapshot;
use rusqlite::{Connection, Row, types::ValueRef};
use serde::Serialize;
use std::{cmp::Ordering, collections::BTreeMap, path::Path};

#[derive(Default, Serialize)]
struct Delta {
    added: u64,
    removed: u64,
    modified: u64,
    content_changed: u64,
    protection_changed: u64,
    added_with_protection: u64,
    removed_with_protection: u64,
    new_body_bytes: u64,
    old_body_bytes: u64,
}

fn key_order(a: &Row, b: &Row, keys: &[usize]) -> Result<Ordering, Error> {
    for &k in keys {
        let order = match (a.get_ref(k)?, b.get_ref(k)?) {
            (ValueRef::Text(x), ValueRef::Text(y)) => x.cmp(y),
            (ValueRef::Integer(x), ValueRef::Integer(y)) => x.cmp(&y),
            _ => return Err("unsupported snapshot key".into()),
        };
        if !order.is_eq() {
            return Ok(order);
        }
    }
    Ok(Ordering::Equal)
}

fn same_content(
    a: View,
    b: View,
    table: &str,
    x: &Row,
    y: &Row,
    buffers: &mut [Vec<u8>; 2],
) -> Result<bool, Error> {
    let old = sealed_parts::Reader::open(a.db, table, x.get(0)?)?;
    let new = sealed_parts::Reader::open(b.db, table, y.get(0)?)?;
    if old.len() != new.len() {
        return Ok(false);
    }
    let [l, r] = buffers;
    for offset in (0..old.len()).step_by(l.len()) {
        let n = l.len().min(old.len() - offset);
        old.read_at_exact(&mut l[..n], offset)?;
        new.read_at_exact(&mut r[..n], offset)?;
        if l[..n] != r[..n] {
            return Ok(false);
        }
    }
    Ok(true)
}

fn merge(
    a: View,
    b: View,
    table: &str,
    stats: &mut BTreeMap<String, Delta>,
    buffers: &mut [Vec<u8>; 2],
) -> Result<(), Error> {
    let plan = projection(a, table)?;
    let index = |key: &str| {
        plan.columns
            .iter()
            .position(|c| c == key)
            .map(|i| i + 1)
            .ok_or("missing column")
    };
    let keys = plan
        .order
        .iter()
        .map(|name| index(name))
        .collect::<Result<Vec<_>, _>>()?;
    let history = if table == "history" {
        Some((
            index("\"id\"")?,
            [
                index("\"hold\"")?,
                index("\"mode\"")?,
                index("\"until_ms\"")?,
            ],
        ))
    } else {
        None
    };
    let protected = |row: &Row| -> rusqlite::Result<bool> {
        let Some((_, [hold, mode, _])) = history else {
            return Ok(false);
        };
        Ok(row.get::<_, i64>(hold)? != 0 || row.get_ref(mode)? != ValueRef::Null)
    };
    let mut left = a.db.prepare(&plan.sql(a, table)?)?;
    let mut right = b.db.prepare(&plan.sql(b, table)?)?;
    let mut source = left.query([])?;
    let mut target = right.query([])?;
    let mut x = source.next()?;
    let mut y = target.next()?;
    let size = |row: &Row| -> rusqlite::Result<Option<u64>> {
        match plan.body {
            Some(i) => Ok(row.get::<_, Option<u32>>(i + 1)?.map(u64::from)),
            None => Ok(None),
        }
    };
    loop {
        let (order, row) = match (x, y) {
            (None, None) => break,
            (Some(old), None) => (Ordering::Less, old),
            (None, Some(new)) => (Ordering::Greater, new),
            (Some(old), Some(new)) => {
                let cmp = key_order(old, new, &keys)?;
                (cmp, if cmp.is_gt() { new } else { old })
            }
        };
        let bytes = size(row)?;
        let name = if table == "history" && bytes.is_none() {
            "delete_markers"
        } else {
            table
        };
        let delta = stats.entry(name.to_owned()).or_default();
        match order {
            Ordering::Less => {
                delta.removed += 1;
                delta.removed_with_protection += u64::from(protected(row)?);
                delta.old_body_bytes += bytes.unwrap_or(0);
            }
            Ordering::Greater => {
                delta.added += 1;
                delta.added_with_protection += u64::from(protected(row)?);
                delta.new_body_bytes += bytes.unwrap_or(0);
            }
            Ordering::Equal => {
                let (old, new) = (x.unwrap(), y.unwrap());
                let mut metadata = false;
                let mut protection = false;
                for i in 1..=plan.columns.len() {
                    if old.get_ref(i)? != new.get_ref(i)? {
                        metadata = true;
                        protection |= history.is_some_and(|(_, locks)| locks.contains(&i));
                    }
                }
                let after = size(new)?;
                if let Some((id, _)) = history
                    && (bytes.is_some() != after.is_some()
                        || old.get_ref(id)? != new.get_ref(id)?)
                {
                    return Err("divergent version history".into());
                }
                let changed = bytes != after
                    || (bytes.is_some() && !same_content(a, b, table, old, new, buffers)?);
                if changed {
                    delta.content_changed += 1;
                    delta.old_body_bytes += bytes.unwrap_or(0);
                    delta.new_body_bytes += after.unwrap_or(0);
                }
                delta.modified += u64::from(metadata || changed);
                delta.protection_changed += u64::from(protection);
            }
        }
        if !order.is_gt() {
            x = source.next()?;
        }
        if !order.is_lt() {
            y = target.next()?;
        }
    }
    Ok(())
}

fn checked(path: &Path, sha: &str, key: &DbKey) -> Result<Connection, Error> {
    snapshot::validate_archive(path, key, sha)?;
    open(path, Some(key))
}

pub(crate) fn snapshot_gap(
    base: &Path,
    old: &str,
    path: &Path,
    new: &str,
    key: &DbKey,
) -> Result<(), Error> {
    let before = checked(base, old, key)?;
    let after = checked(path, new, key)?;
    let a = View {
        db: &before,
        name: "main",
    };
    let b = View {
        db: &after,
        name: "main",
    };
    let owner = |db: &Connection| {
        db.query_row("SELECT id FROM owner_identity WHERE singleton=1", [], |r| {
            r.get::<_, String>(0)
        })
    };
    let identity = owner(&before)?;
    if identity.is_empty() || identity != owner(&after)? {
        return Err("snapshot store identity mismatch".into());
    }
    let tables = schema(a)?;
    if tables != schema(b)? {
        return Err("snapshot schema mismatch".into());
    }
    let mut stats = BTreeMap::new();
    let mut buffers = [vec![0; 256 * 1024], vec![0; 256 * 1024]];
    for (kind, name, _) in tables {
        if kind == "table" {
            merge(a, b, &name, &mut stats, &mut buffers)?;
        }
    }
    stats.retain(|_, d| d.added + d.removed + d.modified > 0);
    for (file, digest) in [(base, old), (path, new)] {
        if !snapshot::fingerprint(file)?.0.eq_ignore_ascii_case(digest) {
            return Err("archive changed during scan".into());
        }
    }
    println!(
        "{}",
        serde_json::json!({"base_sha256":old,"snapshot_sha256":new,"changes":stats})
    );
    Ok(())
}
