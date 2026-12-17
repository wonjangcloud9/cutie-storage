//! Local recovery capacity estimates use file sizes only. They never open the
//! source as a database, run a key provider, or make the destination directory.
use super::Error;
use crate::store::capacity::available;
use std::{env, io, path::Path};

const MIB: u64 = 1024 * 1024;

fn reserve() -> io::Result<Option<u64>> {
    env::var_os("CUTIE_RECOVERY_RESERVE_MIB")
        .map(|v| {
            v.to_str()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .and_then(|n| n.checked_mul(MIB))
                .ok_or_else(|| io::Error::other("invalid CUTIE_RECOVERY_RESERVE_MIB"))
        })
        .transpose()
}

fn free(path: &Path) -> io::Result<u64> {
    available(
        path.to_str()
            .ok_or_else(|| io::Error::other("invalid recovery path"))?,
    )
}

fn volume(dest: &Path) -> Result<u64, Error> {
    let dir = dest.parent().ok_or("missing destination directory")?;
    let existing = match dir.symlink_metadata() {
        Ok(m) if m.is_dir() => dir,
        Ok(_) => return Err("expected private destination directory".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        Err(e) => return Err(e.into()),
    };
    if !existing.is_dir() {
        return Err("create the recovery parent directory first".into());
    }
    Ok(free(existing)?)
}

fn size(path: &Path) -> io::Result<u64> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("expected regular recovery input"));
    }
    Ok(meta.len())
}

#[derive(serde::Serialize)]
struct Plan {
    operation: &'static str,
    source_bytes: u64,
    wal_bytes: u64,
    base_bytes: u64,
    reserve_bytes: u64,
    available_bytes: u64,
    estimated_required_bytes: u64,
    shortfall_bytes: u64,
    sufficient: bool,
}

fn estimate(operation: &str, source: u64, wal: u64, base: u64, floor: u64) -> Result<u64, Error> {
    let input = u128::from(source) + u128::from(wal);
    let export = input + input.div_ceil(4);
    let base = u128::from(base);
    let work = match operation {
        "restore" => input,
        "snapshot" | "encrypt" => export,
        // A complete seeded copy and rollback journal can coexist.
        "incremental" => export.max(base) + base,
        // The old layout, replacement table and journal can coexist.
        "repack" => 3 * export,
        _ => return Err("unknown recovery operation".into()),
    };
    Ok((work + u128::from(4 * MIB) + u128::from(floor)).try_into()?)
}

pub(super) fn version_set(dest: &Path, bytes: u64, count: u64, report: bool) -> Result<(), Error> {
    let floor = reserve()?;
    if report || floor.is_some() {
        let have = volume(dest)?;
        // SQLCipher header, schema and manifest allowance per version.
        let need = estimate("encrypt", bytes, 0, 0, floor.unwrap_or(0))?
            .checked_add(count * 128 * 1024)
            .ok_or("version set too large")?;
        if report {
            println!(
                "{}",
                serde_json::json!({"versions":count,"bytes":bytes,"reserve_bytes":floor.unwrap_or(0),"available_bytes":have,"estimated_required_bytes":need,"shortfall_bytes":need.saturating_sub(have),"sufficient":have>=need})
            );
        }
        if have < need {
            return Err("insufficient recovery space".into());
        }
    }
    Ok(())
}

pub(super) fn check_version(dest: &Path, bytes: u64, plaintext: bool) -> Result<(), Error> {
    if let Some(floor) = reserve()? {
        let op = if plaintext { "restore" } else { "encrypt" };
        if estimate(op, bytes, 0, 0, floor)? > volume(dest)? {
            return Err("insufficient recovery space".into());
        }
    }
    Ok(())
}

fn plan(
    dest: &Path,
    operation: &'static str,
    source: &Path,
    base: Option<&Path>,
    floor: u64,
) -> Result<Plan, Error> {
    let source_bytes = size(source)?;
    let base_bytes = base.map(size).transpose()?.unwrap_or(0);
    let wal_bytes = if operation == "restore" {
        0
    } else {
        let mut wal = source.as_os_str().to_owned();
        wal.push("-wal");
        match size(Path::new(&wal)) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        }
    };
    let estimated_required_bytes = estimate(operation, source_bytes, wal_bytes, base_bytes, floor)?;
    let available_bytes = volume(dest)?;
    Ok(Plan {
        operation,
        source_bytes,
        wal_bytes,
        base_bytes,
        reserve_bytes: floor,
        available_bytes,
        estimated_required_bytes,
        shortfall_bytes: estimated_required_bytes.saturating_sub(available_bytes),
        sufficient: estimated_required_bytes <= available_bytes,
    })
}

pub(crate) fn report(dest: &Path, args: &[std::ffi::OsString]) -> Result<(), Error> {
    let usage = "expected --check-recovery snapshot|restore|encrypt|repack SOURCE_DB or --check-recovery incremental SOURCE_DB BASE_DB";
    let (operation, base) = match (args.first().and_then(|s| s.to_str()), args.len()) {
        (Some("snapshot"), 2) => ("snapshot", None),
        (Some("restore"), 2) => ("restore", None),
        (Some("encrypt"), 2) => ("encrypt", None),
        (Some("repack"), 2) => ("repack", None),
        (Some("incremental"), 3) => ("incremental", Some(Path::new(&args[2]))),
        _ => return Err(usage.into()),
    };
    let result = plan(
        dest,
        operation,
        Path::new(&args[1]),
        base,
        reserve()?.unwrap_or(0),
    )?;
    println!("{}", serde_json::to_string(&result)?);
    if !result.sufficient {
        return Err("insufficient recovery space".into());
    }
    Ok(())
}

pub(crate) fn check(
    dest: &Path,
    operation: &'static str,
    source: &Path,
    base: Option<&Path>,
) -> Result<(), Error> {
    if let Some(floor) = reserve()? {
        let result = plan(dest, operation, source, base, floor)?;
        if !result.sufficient {
            return Err(format!(
                "insufficient recovery space: shortfall_bytes={}",
                result.shortfall_bytes
            )
            .into());
        }
    }
    Ok(())
}

// The estimate is advisory. Check the actual filesystem again during long
// transfers and after verification, before the irreversible publication link.
pub(super) fn remaining(path: &Path) -> io::Result<()> {
    if let Some(floor) = reserve()?
        && free(path)? < floor
    {
        return Err(io::Error::other("recovery reserve exhausted"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bound_journal_rebuild_and_overflow() {
        assert_eq!(estimate("restore", 7, 0, 0, 1).unwrap(), 4 * MIB + 8);
        assert_eq!(estimate("incremental", 4, 4, 20, 1).unwrap(), 4 * MIB + 41);
        assert_eq!(estimate("incremental", 9, 0, 2, 1).unwrap(), 4 * MIB + 15);
        assert_eq!(estimate("repack", 3, 1, 0, 0).unwrap(), 4 * MIB + 15);
        assert!(estimate("encrypt", u64::MAX, 1, 0, 0).is_err());
    }
}
