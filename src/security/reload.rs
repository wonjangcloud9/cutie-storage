//! TLS certificate rotation without a restart.
//!
//! The server keeps one rustls configuration and resolves its certificate
//! through this type. A periodic check reloads the certificate and key when
//! either file changes; a pair that fails to parse or does not match keeps
//! the current certificate, so a rotation written one file at a time is
//! picked up once both halves are in place. Open connections are unaffected.
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::SystemTime,
};
use tokio_rustls::rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Stamp = Option<(SystemTime, u64, SystemTime, u64)>;

#[derive(Debug)]
pub struct Certificates {
    current: RwLock<Arc<CertifiedKey>>,
    certificate: PathBuf,
    private_key: PathBuf,
    provider: Arc<CryptoProvider>,
    // The file state last loaded, and the last one that failed.
    loaded: Mutex<Stamp>,
    failed: Mutex<Stamp>,
}

fn stamp(certificate: &Path, private_key: &Path) -> Stamp {
    let a = std::fs::metadata(certificate).ok()?;
    let b = std::fs::metadata(private_key).ok()?;
    Some((a.modified().ok()?, a.len(), b.modified().ok()?, b.len()))
}

fn load(
    certificate: &Path,
    private_key: &Path,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, Error> {
    let certs = CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err("no certificate in the file".into());
    }
    let key = PrivateKeyDer::from_pem_file(private_key)?;
    let pair = CertifiedKey::from_der(certs, key, provider)?;
    // from_der accepts a key whose match it cannot check; a rotation must prove it.
    pair.keys_match()?;
    Ok(pair)
}

impl Certificates {
    pub fn new(
        certificate: PathBuf,
        private_key: PathBuf,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let loaded = stamp(&certificate, &private_key);
        let pair = load(&certificate, &private_key, &provider)?;
        Ok(Self {
            current: RwLock::new(Arc::new(pair)),
            certificate,
            private_key,
            provider,
            loaded: Mutex::new(loaded),
            failed: Mutex::new(None),
        })
    }

    /// Reloads when either file changed. Returns whether a new certificate is in use.
    pub fn refresh(&self) -> bool {
        let now = stamp(&self.certificate, &self.private_key);
        if now.is_none() || *self.loaded.lock().unwrap_or_else(|e| e.into_inner()) == now {
            return false;
        }
        match load(&self.certificate, &self.private_key, &self.provider) {
            Ok(pair) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(pair);
                *self.loaded.lock().unwrap_or_else(|e| e.into_inner()) = now;
                eprintln!(
                    "TLS certificate reloaded from {}",
                    self.certificate.display()
                );
                true
            }
            Err(e) => {
                let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
                if *failed != now {
                    eprintln!("TLS certificate reload failed, keeping the current one: {e}");
                    *failed = now;
                }
                false
            }
        }
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|c| c.clone())
    }
}

/// Seconds between checks, `CUTIE_TLS_RELOAD_SECONDS` (default 60, 0 turns it off).
pub fn period() -> Result<u64, String> {
    match std::env::var("CUTIE_TLS_RELOAD_SECONDS") {
        Err(_) => Ok(60),
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= 86400)
            .ok_or_else(|| "CUTIE_TLS_RELOAD_SECONDS must be an integer from 0 to 86400".into()),
    }
}
