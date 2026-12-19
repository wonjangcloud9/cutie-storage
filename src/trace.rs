//! W3C trace context for S3 requests, and optional span export over OTLP/HTTP JSON.
//!
//! Every response carries `traceparent`: the caller's trace id when it sent a
//! valid one, else a new one, with this server's span id. Audit records carry
//! the same ids. With `CUTIE_OTLP_ENDPOINT` set, one SERVER span per S3
//! request is sent to a collector (for example Jaeger, Tempo or the
//! OpenTelemetry Collector at `http://127.0.0.1:4318/v1/traces`). Spans hold
//! the operation name, method, status and timing, never bucket names, object
//! keys, credentials or peers.
use crate::webhooks::Endpoint;
use std::{
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

type Error = Box<dyn std::error::Error + Send + Sync>;

const QUEUE: usize = 8192;
const BATCH: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Context {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    pub sampled: bool,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    // An all-zero id is invalid in W3C trace context.
    while out.iter().all(|b| *b == 0) {
        if aws_lc_rs::rand::fill(&mut out).is_err() {
            out[0] = 1;
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    (!out.iter().all(|b| *b == 0)).then_some(out)
}

impl Context {
    /// Continues the caller's trace from a valid `traceparent`, or starts one.
    pub fn from_headers(headers: &hyper::HeaderMap) -> Self {
        let mut values = headers.get_all("traceparent").iter();
        let parsed = match (values.next(), values.next()) {
            (Some(v), None) => v.to_str().ok().and_then(Self::parse),
            _ => None,
        };
        parsed.unwrap_or_else(|| Self {
            trace_id: random(),
            span_id: random(),
            parent: None,
            sampled: true,
        })
    }

    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.trim().split('-');
        let (version, trace, parent, flags) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        // Version 00 has exactly four fields; later versions may append more.
        if version.len() != 2 || version == "ff" || (version == "00" && parts.next().is_some()) {
            return None;
        }
        unhex::<1>(version).or((version == "00").then_some([0]))?;
        let flags = u8::from_str_radix(flags, 16)
            .ok()
            .filter(|_| flags.len() == 2)?;
        Some(Self {
            trace_id: unhex(trace)?,
            span_id: random(),
            parent: Some(unhex(parent)?),
            sampled: flags & 1 == 1,
        })
    }

    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            hex(&self.trace_id),
            hex(&self.span_id),
            u8::from(self.sampled)
        )
    }

    pub fn trace_hex(&self) -> String {
        hex(&self.trace_id)
    }

    pub fn span_hex(&self) -> String {
        hex(&self.span_id)
    }
}

struct Span {
    context: Context,
    name: &'static str,
    method: String,
    status: u16,
    start: SystemTime,
    end: SystemTime,
}

struct Exporter {
    queue: mpsc::Sender<Span>,
}

static EXPORTER: OnceLock<Exporter> = OnceLock::new();
static EXPORTED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);

/// Reads `CUTIE_OTLP_ENDPOINT`, `CUTIE_OTLP_CA_FILE`, `CUTIE_OTLP_TOKEN_FILE`
/// and `CUTIE_OTLP_INSECURE_HTTP=1` at startup and spawns the exporter.
pub fn configure() -> Result<bool, Error> {
    let Some(url) = std::env::var_os("CUTIE_OTLP_ENDPOINT") else {
        return Ok(false);
    };
    let url = url
        .into_string()
        .map_err(|_| "CUTIE_OTLP_ENDPOINT is not UTF-8")?;
    let ca = std::env::var_os("CUTIE_OTLP_CA_FILE").map(PathBuf::from);
    let insecure = match std::env::var("CUTIE_OTLP_INSECURE_HTTP").as_deref() {
        Err(_) => false,
        Ok("1") => true,
        Ok(_) => return Err("CUTIE_OTLP_INSECURE_HTTP must be 1 or unset".into()),
    };
    let endpoint = Endpoint::parse("CUTIE_OTLP_ENDPOINT", &url, ca.as_ref(), insecure)?;
    let token = std::env::var_os("CUTIE_OTLP_TOKEN_FILE")
        .map(|p| crate::webhooks::secret(&PathBuf::from(p)))
        .transpose()?;
    let (queue, rx) = mpsc::channel(QUEUE);
    EXPORTER
        .set(Exporter { queue })
        .map_err(|_| "trace export already configured")?;
    tokio::spawn(export(endpoint, token, rx));
    Ok(true)
}

/// Records one finished S3 request. Never blocks: a full queue drops the span.
pub fn record(context: &Context, name: &'static str, method: &str, status: u16, start: SystemTime) {
    let Some(exporter) = EXPORTER.get() else {
        return;
    };
    if !context.sampled {
        return;
    }
    let span = Span {
        context: *context,
        name,
        method: method.to_owned(),
        status,
        start,
        end: SystemTime::now(),
    };
    if exporter.queue.try_send(span).is_err() {
        DROPPED.fetch_add(1, Relaxed);
    }
}

fn nanos(t: SystemTime) -> String {
    t.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string()
}

fn body(spans: &[Span]) -> Vec<u8> {
    let spans: Vec<_> = spans
        .iter()
        .map(|s| {
            let mut span = serde_json::json!({
                "traceId": hex(&s.context.trace_id),
                "spanId": hex(&s.context.span_id),
                "name": s.name,
                "kind": 2,
                "startTimeUnixNano": nanos(s.start),
                "endTimeUnixNano": nanos(s.end),
                "attributes": [
                    {"key": "rpc.system", "value": {"stringValue": "aws-api"}},
                    {"key": "rpc.service", "value": {"stringValue": "S3"}},
                    {"key": "rpc.method", "value": {"stringValue": s.name}},
                    {"key": "http.request.method", "value": {"stringValue": s.method}},
                    {"key": "http.response.status_code", "value": {"intValue": s.status.to_string()}},
                ],
                // 2 is ERROR: server faults only, as client errors are the caller's.
                "status": {"code": if s.status >= 500 { 2 } else { 0 }},
            });
            if let Some(parent) = s.context.parent {
                span["parentSpanId"] = hex(&parent).into();
            }
            span
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "cutie-storage"}},
                {"key": "service.version", "value": {"stringValue": env!("CARGO_PKG_VERSION")}},
            ]},
            "scopeSpans": [{"scope": {"name": "cutie-storage"}, "spans": spans}],
        }]
    }))
    .unwrap_or_default()
}

async fn export(endpoint: Endpoint, token: Option<String>, mut rx: mpsc::Receiver<Span>) {
    let headers = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let mut reported = false;
    loop {
        let Some(first) = rx.recv().await else { return };
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while batch.len() < BATCH {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(span)) => batch.push(span),
                _ => break,
            }
        }
        // One attempt per batch: tracing must never slow or block requests.
        match endpoint
            .post("application/json", &headers, &body(&batch))
            .await
        {
            Ok(code) if (200..300).contains(&code) => {
                EXPORTED.fetch_add(batch.len() as u64, Relaxed);
                if reported {
                    eprintln!("trace export: delivering again");
                    reported = false;
                }
            }
            result => {
                FAILED.fetch_add(batch.len() as u64, Relaxed);
                if !reported {
                    let why = match result {
                        Ok(code) => format!("HTTP {code}"),
                        Err(e) => e.to_string(),
                    };
                    eprintln!("trace export failed, dropping spans: {why}");
                    reported = true;
                }
            }
        }
    }
}

/// Prometheus lines for the metrics endpoint.
pub fn metrics(out: &mut String) {
    if EXPORTER.get().is_none() {
        return;
    }
    out.push_str(&format!(
        "# HELP cutie_trace_spans_exported_total Spans a collector accepted.\n# TYPE cutie_trace_spans_exported_total counter\ncutie_trace_spans_exported_total {}\n# HELP cutie_trace_spans_dropped_total Spans dropped because the export queue was full.\n# TYPE cutie_trace_spans_dropped_total counter\ncutie_trace_spans_dropped_total {}\n# HELP cutie_trace_spans_failed_total Spans lost to a failed export.\n# TYPE cutie_trace_spans_failed_total counter\ncutie_trace_spans_failed_total {}\n",
        EXPORTED.load(Relaxed),
        DROPPED.load(Relaxed),
        FAILED.load(Relaxed)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_is_continued_or_replaced() {
        let caller = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let c = Context::parse(caller).unwrap();
        assert_eq!(c.trace_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(c.parent, Some(unhex("00f067aa0ba902b7").unwrap()));
        assert!(c.sampled);
        let out = c.traceparent();
        assert!(out.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-") && out.ends_with("-01"));
        assert!(
            !out.contains("00f067aa0ba902b7"),
            "the server answers with its own span id"
        );
        assert!(
            !Context::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
                .unwrap()
                .sampled
        );
        for bad in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f-00f067aa0ba902b7-01",
            "garbage",
        ] {
            assert!(Context::parse(bad).is_none(), "{bad}");
        }
        assert!(
            Context::parse("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-future")
                .is_some()
        );
        let fresh = Context::from_headers(&hyper::HeaderMap::new());
        assert!(fresh.parent.is_none() && fresh.trace_id.iter().any(|b| *b != 0));
    }

    #[test]
    fn spans_carry_no_request_data() {
        let c = Context::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        let now = SystemTime::now();
        let text = String::from_utf8(body(&[Span {
            context: c,
            name: "GetObject",
            method: "GET".into(),
            status: 503,
            start: now,
            end: now,
        }]))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let span = &v["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
        assert_eq!(span["status"]["code"], 2);
        assert_eq!(span["kind"], 2);
    }
}

#[cfg(test)]
#[test]
fn fuzz_traceparent() {
    let seeds: &[&[u8]] = &[b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"];
    let dictionary: &[&[u8]] = &[b"-", b"0", b"f", b"ff", "\u{00e9}".as_bytes(), b" "];
    crate::fuzzing::run("traceparent", 5, 20_000, seeds, dictionary, |data| {
        if let Some(c) = Context::parse(&String::from_utf8_lossy(data)) {
            assert!(Context::parse(&c.traceparent()).is_some());
        }
    });
}
