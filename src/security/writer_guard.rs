//! Cooperative, single-host write exclusion across distinct data directories.
//! The operator owns the lock directory and publishes the next authorization
//! only after taking the same exclusive lock. No network lease or election.
mod promotion;
use super::Error;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Guard {
    directory: PathBuf,
    data_directory: PathBuf,
    writer: String,
    generation: u64,
    #[serde(default, deserialize_with = "promotion::configured")]
    promotion: Option<promotion::Promotion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    writer: String,
    generation: u64,
}

// An omitted option preserves existing deployments. Explicit null must not
// silently disable a configured guard.
pub(super) fn configured<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Guard>, D::Error> {
    Guard::deserialize(d).map(Some)
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

impl Guard {
    #[cfg(unix)]
    pub(super) fn acquire(&self, database: &Path) -> Result<(), Error> {
        use std::{
            fs::{File, OpenOptions},
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
            sync::OnceLock,
        };

        // Keep the descriptor through runtime teardown, including blocking
        // writes that can outlive the HTTP shutdown deadline.
        static HELD: OnceLock<File> = OnceLock::new();
        if !self.directory.is_absolute()
            || !self.data_directory.is_absolute()
            || self.generation == 0
            || !valid_name(&self.writer)
        {
            return Err("invalid writer guard configuration".into());
        }
        let guard = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.directory)?;
        guard
            .try_lock()
            .map_err(|_| "writer guard busy or unavailable")?;
        let grant = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join("writer.json"))?;
        let meta = grant.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.len() > 256 {
            return Err("invalid writer grant".into());
        }
        let mut bytes = Vec::new();
        grant.take(257).read_to_end(&mut bytes)?;
        let grant: Grant = serde_json::from_slice(&bytes).map_err(|_| "invalid writer grant")?;
        if grant.writer != self.writer || grant.generation != self.generation {
            return Err("writer not authorized for this generation".into());
        }
        if !database
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            return Err("writer guard requires an existing database".into());
        }
        let actual = database
            .parent()
            .ok_or("missing data directory")?
            .canonicalize()?;
        if actual != self.data_directory.canonicalize()?
            || self.directory.canonicalize()?.starts_with(actual)
        {
            return Err("writer guard data directory mismatch".into());
        }
        HELD.set(guard)
            .map_err(|_| "writer guard already acquired")?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub(super) fn acquire(&self, _: &Path) -> Result<(), Error> {
        Err("writer guard requires Unix directory locking".into())
    }
}
