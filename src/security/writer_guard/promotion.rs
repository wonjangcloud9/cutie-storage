//! Optional external authority for a cold handoff. The authority must verify
//! physical fencing; this one-shot proof is neither a lease nor an election.
use super::{Error, Guard};
use crate::security::{DbKey, snapshot};
use aws_lc_rs::{rand, signature};
use serde::{Deserialize, Serialize};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Promotion {
    stream: String,
    previous_writer: String,
    snapshot_generation: u64,
    snapshot_sha256: String,
    public_key_hex: String,
    command: Vec<String>,
    timeout_seconds: u64,
}

// Field order is part of the wire protocol, independent of serde_json features.
#[derive(Serialize)]
struct Challenge<'a> {
    nonce: String,
    previous_writer: &'a str,
    protocol: &'static str,
    snapshot_generation: u64,
    snapshot_sha256: &'a str,
    stream: &'a str,
    writer: &'a str,
    writer_generation: u64,
}

pub(super) fn configured<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Promotion>, D::Error> {
    Promotion::deserialize(d).map(Some)
}

fn hex(value: &str) -> Result<[u8; 32], Error> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
    {
        return Err("expected lowercase 32-byte hexadecimal value".into());
    }
    let mut out = [0; 32];
    for (n, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * n..2 * n + 2], 16)?;
    }
    if out == [0; 32] {
        return Err("invalid all-zero value".into());
    }
    Ok(out)
}

fn pinned(path: &Path, expected: &str) -> Result<(), Error> {
    let meta = path.symlink_metadata()?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
        return Err("promotion requires a private database".into());
    }
    for ext in ["db-wal", "db-shm", "db-journal"] {
        match path.with_extension(ext).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("promotion requires a clean cold restore".into()),
        }
    }
    if !meta.is_file() || snapshot::fingerprint(path)?.0 != expected {
        return Err("promotion snapshot mismatch".into());
    }
    Ok(())
}

impl Guard {
    pub(crate) async fn promote(&self, database: &Path, key: &DbKey) -> Result<(), Error> {
        let Some(p) = &self.promotion else {
            return Ok(());
        };
        if self.generation < 2
            || p.snapshot_generation == 0
            || p.previous_writer == self.writer
            || !super::valid_name(&p.previous_writer)
            || !super::valid_name(&p.stream)
            || !p
                .command
                .first()
                .is_some_and(|v| Path::new(v).is_absolute())
            || !(1..=300).contains(&p.timeout_seconds)
        {
            return Err("invalid promotion configuration".into());
        }
        let public = hex(&p.public_key_hex)?;
        hex(&p.snapshot_sha256)?;
        pinned(database, &p.snapshot_sha256)?;
        crate::store::bodies::validate_all(database, Some(key), false)?;
        let mut nonce = [0u8; 32];
        rand::fill(&mut nonce).map_err(|_| "promotion randomness unavailable")?;
        let mut request = serde_json::to_vec(&Challenge {
            nonce: nonce.iter().map(|b| format!("{b:02x}")).collect(),
            previous_writer: &p.previous_writer,
            protocol: "cutie-promotion-v1",
            snapshot_generation: p.snapshot_generation,
            snapshot_sha256: &p.snapshot_sha256,
            stream: &p.stream,
            writer: &self.writer,
            writer_generation: self.generation,
        })?;
        request.push(b'\n');
        let mut child = Command::new(&p.command[0])
            .args(&p.command[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut input = child.stdin.take().ok_or("missing promotion input")?;
        let mut output = child.stdout.take().ok_or("missing promotion output")?;
        let mut proof = [0; 64];
        let reply = tokio::time::timeout(Duration::from_secs(p.timeout_seconds), async {
            input.write_all(&request).await?;
            drop(input);
            output.read_exact(&mut proof).await?;
            Ok::<_, std::io::Error>(
                output.read(&mut [0]).await? == 0 && child.wait().await?.success(),
            )
        })
        .await;
        if !matches!(reply, Ok(Ok(true))) {
            let _ = child.kill().await;
            return Err("promotion authority refused or unavailable".into());
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, public)
            .verify(&request, &proof)
            .map_err(|_| "invalid promotion signature")?;
        // Never authorize a different restore substituted during the exchange.
        pinned(database, &p.snapshot_sha256)?;
        eprintln!(
            "External promotion verified for writer generation {} snapshot generation {}",
            self.generation, p.snapshot_generation
        );
        Ok(())
    }
}
