//! Optional local totals for handshakes that never reach HTTP or S3 audit.
//! Keep fixed categories only. Peer alerts are untrusted and may be misleading.
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_rustls::rustls::{AlertDescription, Error, PeerIncompatible as Peer};

#[derive(Default)]
pub(crate) struct Totals {
    version: AtomicU64,
    groups: AtomicU64,
    cipher: AtomicU64,
    peer_certificate_alert: AtomicU64,
    other: AtomicU64,
    timeout: AtomicU64,
}

impl Totals {
    pub fn reject(&self, error: &std::io::Error) {
        let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
        let counter = match cause {
            Some(Error::PeerIncompatible(
                Peer::Tls12NotOfferedOrEnabled
                | Peer::SupportedVersionsExtensionRequired
                | Peer::Tls12NotOffered,
            )) => &self.version,
            Some(Error::PeerIncompatible(
                Peer::NoKxGroupsInCommon
                | Peer::NamedGroupsExtensionRequired
                | Peer::KeyShareExtensionRequired,
            )) => &self.groups,
            Some(Error::PeerIncompatible(Peer::NoCipherSuitesInCommon)) => &self.cipher,
            Some(Error::AlertReceived(
                AlertDescription::UnknownCA
                | AlertDescription::BadCertificate
                | AlertDescription::CertificateExpired
                | AlertDescription::CertificateUnknown
                | AlertDescription::CertificateRevoked
                | AlertDescription::UnsupportedCertificate,
            )) => &self.peer_certificate_alert,
            _ => &self.other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn timeout(&self) {
        self.timeout.fetch_add(1, Ordering::Relaxed);
    }

    pub fn report(&self) {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counts = serde_json::json!({
            "version": read(&self.version),
            "groups": read(&self.groups),
            "cipher": read(&self.cipher),
            "peer_certificate_alert": read(&self.peer_certificate_alert),
            "other": read(&self.other),
            "timeout": read(&self.timeout),
        });
        eprintln!("TLS handshake failures {counts}");
    }
}
