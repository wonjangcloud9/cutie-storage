//! Push delivery of a local notification queue to an HTTP endpoint.
//!
//! Events are first written to the queue bucket in the same transaction as the
//! object change. A relay per configured queue POSTs each message in order and
//! acknowledges it after a 2xx answer, so delivery is at least once: receivers
//! deduplicate on the `X-Cutie-Event-Key` header. Only the operator can name an
//! endpoint, in `CUTIE_WEBHOOKS_FILE`; S3 clients cannot.
use crate::store::Store;
use aws_lc_rs::hmac;
use serde::Deserialize;
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs as provider,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

type Error = Box<dyn std::error::Error + Send + Sync>;

const TIMEOUT: Duration = Duration::from_secs(10);
const BATCH: usize = 64;
const MAX_BACKOFF: Duration = Duration::from_secs(60);
// System CA bundles, tried in order when a target names no ca_file.
const BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    queue: String,
    url: String,
    ca_file: Option<PathBuf>,
    /// Sent as `Authorization: Bearer <token>`.
    auth_token_file: Option<PathBuf>,
    /// Signs each body: `X-Cutie-Signature: sha256=<hex HMAC-SHA256>`.
    signing_key_file: Option<PathBuf>,
    /// Plain http to a host that is not loopback.
    #[serde(default)]
    insecure_http: bool,
}

/// An operator-configured HTTP(S) destination, shared by webhooks and trace export.
pub struct Endpoint {
    tls: Option<TlsConnector>,
    server: Option<ServerName<'static>>,
    host: String,
    port: u16,
    path: String,
    authority: String,
}

pub struct Target {
    queue: String,
    endpoint: Endpoint,
    token: Option<String>,
    signing: Option<hmac::Key>,
    delivered: AtomicU64,
    failures: AtomicU64,
}

static TARGETS: OnceLock<Vec<Arc<Target>>> = OnceLock::new();

pub(crate) fn secret(path: &PathBuf) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = text.trim();
    if text.is_empty() || text.contains(['\r', '\n']) {
        return Err(format!("{} must hold one non-empty line", path.display()).into());
    }
    Ok(text.to_owned())
}

pub(crate) fn roots(ca_file: Option<&PathBuf>) -> Result<RootCertStore, Error> {
    let files: Vec<PathBuf> = match ca_file {
        Some(f) => vec![f.clone()],
        None => BUNDLES
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .take(1)
            .collect(),
    };
    let mut store = RootCertStore::empty();
    for file in &files {
        for cert in CertificateDer::pem_file_iter(file)? {
            // A bundle may carry certificates rustls rejects; skip those.
            let _ = store.add(cert?);
        }
    }
    if store.is_empty() {
        return Err("no CA certificates found: set ca_file".into());
    }
    Ok(store)
}

impl Endpoint {
    /// Plain http is allowed to loopback, or elsewhere only with `insecure_http`.
    pub fn parse(
        label: &str,
        url: &str,
        ca_file: Option<&PathBuf>,
        insecure_http: bool,
    ) -> Result<Self, Error> {
        let uri: hyper::Uri = url.parse().map_err(|_| format!("invalid url {url}"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(format!("{label}: url must start with http:// or https://").into()),
        };
        let authority = uri.authority().ok_or("url has no host")?;
        if authority.as_str().contains('@') {
            return Err("url must not carry credentials: use a token file".into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let loopback =
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !https && !loopback && !insecure_http {
            return Err(format!(
                "{label}: plain http to a remote host sends data in clear; use https or set insecure_http"
            )
            .into());
        }
        let tls = https
            .then(|| -> Result<_, Error> {
                let config =
                    ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
                        .with_safe_default_protocol_versions()?
                        .with_root_certificates(roots(ca_file)?)
                        .with_no_client_auth();
                Ok(TlsConnector::from(Arc::new(config)))
            })
            .transpose()?;
        let server = https
            .then(|| ServerName::try_from(host.clone()))
            .transpose()
            .map_err(|_| format!("invalid host {host}"))?;
        Ok(Self {
            tls,
            server,
            port: authority.port_u16().unwrap_or(if https { 443 } else { 80 }),
            host,
            path: uri.path_and_query().map_or("/", |p| p.as_str()).to_owned(),
            authority: authority.as_str().to_owned(),
        })
    }

    /// POSTs `body` with extra header lines (each ending in CRLF). Returns the status.
    pub async fn post(&self, content_type: &str, headers: &str, body: &[u8]) -> Result<u16, Error> {
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cutie-storage\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
            self.path,
            self.authority,
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        tokio::time::timeout(TIMEOUT, async {
            let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port)).await?;
            tcp.set_nodelay(true)?;
            match (&self.tls, &self.server) {
                (Some(tls), Some(name)) => {
                    exchange(tls.connect(name.clone(), tcp).await?, &request).await
                }
                _ => exchange(tcp, &request).await,
            }
        })
        .await
        .map_err(|_| "timed out")?
    }
}

fn target(c: Config) -> Result<Target, Error> {
    Ok(Target {
        endpoint: Endpoint::parse(&c.queue, &c.url, c.ca_file.as_ref(), c.insecure_http)?,
        queue: c.queue,
        token: c.auth_token_file.as_ref().map(secret).transpose()?,
        signing: c
            .signing_key_file
            .as_ref()
            .map(secret)
            .transpose()?
            .map(|k| hmac::Key::new(hmac::HMAC_SHA256, k.as_bytes())),
        delivered: AtomicU64::new(0),
        failures: AtomicU64::new(0),
    })
}

/// Reads `CUTIE_WEBHOOKS_FILE` at startup. Fails on any invalid target.
pub fn configured() -> Result<Vec<Arc<Target>>, Error> {
    let Some(path) = std::env::var_os("CUTIE_WEBHOOKS_FILE") else {
        return Ok(Vec::new());
    };
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "CUTIE_WEBHOOKS_FILE {}: {e}",
            PathBuf::from(&path).display()
        )
    })?;
    let configs: Vec<Config> =
        serde_json::from_str(&text).map_err(|e| format!("CUTIE_WEBHOOKS_FILE: {e}"))?;
    let mut seen = std::collections::HashSet::new();
    let mut targets = Vec::new();
    for c in configs {
        if !seen.insert(c.queue.clone()) {
            return Err(format!("CUTIE_WEBHOOKS_FILE names queue {} twice", c.queue).into());
        }
        targets.push(Arc::new(target(c)?));
    }
    let _ = TARGETS.set(targets.clone());
    Ok(targets)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    request: &[u8],
) -> Result<u16, Error> {
    s.write_all(request).await?;
    s.flush().await?;
    let mut head = Vec::new();
    let mut buf = [0; 1024];
    while !head.windows(2).any(|w| w == b"\r\n") {
        let n = s.read(&mut buf).await?;
        if n == 0 || head.len() > 16 * 1024 {
            return Err("no HTTP status line".into());
        }
        head.extend_from_slice(&buf[..n]);
    }
    let line = String::from_utf8_lossy(&head);
    let mut parts = line.split_whitespace();
    match (parts.next(), parts.next().and_then(|c| c.parse().ok())) {
        (Some(v), Some(code)) if v.starts_with("HTTP/1.") => Ok(code),
        _ => Err("malformed HTTP status line".into()),
    }
}

impl Target {
    async fn post(&self, key: &str, body: &[u8]) -> Result<(), Error> {
        let mut head = format!("X-Cutie-Event-Key: {key}\r\n");
        if let Some(token) = &self.token {
            head.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(k) = &self.signing {
            let tag = hmac::sign(k, body);
            let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            head.push_str(&format!("X-Cutie-Signature: sha256={hex}\r\n"));
        }
        let code = self.endpoint.post("application/json", &head, body).await?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("HTTP {code}").into())
        }
    }

    /// Delivers the queue until the task is stopped.
    pub async fn relay(self: Arc<Self>, store: Store) {
        let mut backoff = Duration::from_secs(1);
        let mut reported = false;
        loop {
            let batch = match store.queued(self.queue.clone(), BATCH).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "webhook {}: reading the queue failed: {}",
                        self.queue,
                        e.code().as_str()
                    );
                    tokio::time::sleep(MAX_BACKOFF).await;
                    continue;
                }
            };
            if batch.is_empty() {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            let mut failed = false;
            for (key, body) in batch {
                // In order: a failed message blocks the ones after it.
                match self.post(&key, &body).await {
                    Ok(()) => {
                        if let Err(e) = store.acknowledge(self.queue.clone(), key).await {
                            eprintln!(
                                "webhook {}: acknowledging failed: {}",
                                self.queue,
                                e.code().as_str()
                            );
                            failed = true;
                            break;
                        }
                        self.delivered.fetch_add(1, Relaxed);
                        if reported {
                            eprintln!("webhook {}: delivering again", self.queue);
                            reported = false;
                        }
                        backoff = Duration::from_secs(1);
                    }
                    Err(e) => {
                        self.failures.fetch_add(1, Relaxed);
                        if !reported {
                            eprintln!("webhook {}: delivery failed, retrying: {e}", self.queue);
                            reported = true;
                        }
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

/// Prometheus lines for the metrics endpoint.
pub fn metrics(out: &mut String) {
    let Some(targets) = TARGETS.get().filter(|t| !t.is_empty()) else {
        return;
    };
    out.push_str("# HELP cutie_webhook_delivered_total Events a webhook accepted with a 2xx answer.\n# TYPE cutie_webhook_delivered_total counter\n");
    for t in targets {
        out.push_str(&format!(
            "cutie_webhook_delivered_total{{queue=\"{}\"}} {}\n",
            t.queue,
            t.delivered.load(Relaxed)
        ));
    }
    out.push_str("# HELP cutie_webhook_failures_total Failed delivery attempts; each is retried.\n# TYPE cutie_webhook_failures_total counter\n");
    for t in targets {
        out.push_str(&format!(
            "cutie_webhook_failures_total{{queue=\"{}\"}} {}\n",
            t.queue,
            t.failures.load(Relaxed)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(url: &str) -> Config {
        Config {
            queue: "events".into(),
            url: url.into(),
            ca_file: None,
            auth_token_file: None,
            signing_key_file: None,
            insecure_http: false,
        }
    }

    #[test]
    fn remote_plain_http_and_credentials_are_refused() {
        assert!(target(config("http://127.0.0.1:9000/hook")).is_ok());
        assert!(target(config("http://[::1]/hook")).is_ok());
        assert!(target(config("http://hooks.example/x")).is_err());
        assert!(target(config("http://user:pw@127.0.0.1/x")).is_err());
        assert!(target(config("ftp://127.0.0.1/x")).is_err());
        let mut c = config("http://10.0.0.5/x");
        c.insecure_http = true;
        let t = target(c).unwrap();
        assert_eq!((t.endpoint.port, t.endpoint.path.as_str()), (80, "/x"));
    }
}
