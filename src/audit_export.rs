//! Optional delivery of audit records to an HTTP collector, apart from stderr.
//!
//! With `CUTIE_AUDIT_WEBHOOK` set, every final audit record (the `s3` and
//! `console` events) is also POSTed as newline-delimited JSON. Delivery runs
//! beside request handling: a slow or failed collector never delays or fails
//! a request. Failed batches are retried with backoff while records keep
//! queueing; when the bounded queue is full, records are dropped and counted.
//! Stderr and `audit_socket` keep their own guarantees: a deployment that must
//! refuse requests it cannot audit uses `audit_socket` with acknowledgements.
use crate::webhooks::Endpoint;
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::sync::mpsc;

type Error = Box<dyn std::error::Error + Send + Sync>;

const QUEUE: usize = 16384;
const BATCH: usize = 256;
const MAX_BACKOFF: Duration = Duration::from_secs(30);

static QUEUE_TX: OnceLock<mpsc::Sender<Vec<u8>>> = OnceLock::new();
static DELIVERED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);

fn env_flag(name: &str) -> Result<bool, Error> {
    match std::env::var(name).as_deref() {
        Err(_) => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) => Err(format!("{name} must be 1 or unset").into()),
    }
}

/// Reads `CUTIE_AUDIT_WEBHOOK`, `CUTIE_AUDIT_WEBHOOK_CA_FILE`,
/// `CUTIE_AUDIT_WEBHOOK_TOKEN_FILE` and `CUTIE_AUDIT_WEBHOOK_INSECURE_HTTP=1`.
pub fn configure() -> Result<bool, Error> {
    let Some(url) = std::env::var_os("CUTIE_AUDIT_WEBHOOK") else {
        return Ok(false);
    };
    let url = url
        .into_string()
        .map_err(|_| "CUTIE_AUDIT_WEBHOOK is not UTF-8")?;
    let ca = std::env::var_os("CUTIE_AUDIT_WEBHOOK_CA_FILE").map(PathBuf::from);
    let insecure = env_flag("CUTIE_AUDIT_WEBHOOK_INSECURE_HTTP")?;
    let endpoint = Endpoint::parse("CUTIE_AUDIT_WEBHOOK", &url, ca.as_ref(), insecure)?;
    let token = std::env::var_os("CUTIE_AUDIT_WEBHOOK_TOKEN_FILE")
        .map(|p| crate::webhooks::secret(&PathBuf::from(p)))
        .transpose()?;
    let (tx, rx) = mpsc::channel(QUEUE);
    QUEUE_TX
        .set(tx)
        .map_err(|_| "audit webhook already configured")?;
    tokio::spawn(deliver(endpoint, token, rx));
    Ok(true)
}

/// Queues one record. Never blocks.
pub fn record(record: &Value) {
    let Some(tx) = QUEUE_TX.get() else { return };
    let Ok(line) = serde_json::to_vec(record) else {
        return;
    };
    if tx.try_send(line).is_err() {
        DROPPED.fetch_add(1, Relaxed);
    }
}

async fn deliver(endpoint: Endpoint, token: Option<String>, mut rx: mpsc::Receiver<Vec<u8>>) {
    let headers = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let mut reported = false;
    let mut backoff = Duration::from_millis(250);
    let mut pending: Vec<Vec<u8>> = Vec::new();
    loop {
        if pending.is_empty() {
            let Some(first) = rx.recv().await else { return };
            pending.push(first);
        }
        while pending.len() < BATCH {
            match rx.try_recv() {
                Ok(line) => pending.push(line),
                Err(_) => break,
            }
        }
        let mut body = Vec::new();
        for line in &pending {
            body.extend_from_slice(line);
            body.push(b'\n');
        }
        match endpoint.post("application/x-ndjson", &headers, &body).await {
            Ok(code) if (200..300).contains(&code) => {
                DELIVERED.fetch_add(pending.len() as u64, Relaxed);
                pending.clear();
                backoff = Duration::from_millis(250);
                if reported {
                    eprintln!("audit webhook: delivering again");
                    reported = false;
                }
            }
            result => {
                FAILURES.fetch_add(1, Relaxed);
                if !reported {
                    let why = match result {
                        Ok(code) => format!("HTTP {code}"),
                        Err(e) => e.to_string(),
                    };
                    eprintln!("audit webhook delivery failed, retrying: {why}");
                    reported = true;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

/// Prometheus lines for the metrics endpoint.
pub fn metrics(out: &mut String) {
    if QUEUE_TX.get().is_none() {
        return;
    }
    out.push_str(&format!(
        "# HELP cutie_audit_webhook_delivered_total Audit records a collector accepted.\n# TYPE cutie_audit_webhook_delivered_total counter\ncutie_audit_webhook_delivered_total {}\n# HELP cutie_audit_webhook_dropped_total Audit records dropped because the delivery queue was full.\n# TYPE cutie_audit_webhook_dropped_total counter\ncutie_audit_webhook_dropped_total {}\n# HELP cutie_audit_webhook_failures_total Failed delivery attempts; each batch is retried.\n# TYPE cutie_audit_webhook_failures_total counter\ncutie_audit_webhook_failures_total {}\n",
        DELIVERED.load(Relaxed),
        DROPPED.load(Relaxed),
        FAILURES.load(Relaxed)
    ));
}
