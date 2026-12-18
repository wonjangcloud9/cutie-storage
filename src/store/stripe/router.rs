//! Optional TLS pass-through for active/standby gateways. A connection is
//! never replayed after its first byte might have reached an S3 endpoint.
use super::*;
use std::{env, net::SocketAddr};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    },
};

// Probe on a separate authenticated connection. Client bytes stay untouched
// until an upstream has been selected, even when TCP accepts but TLS stalls.
async fn alive(tls: &TlsConnector, peer: SocketAddr) -> io::Result<()> {
    let tcp = TcpStream::connect(peer).await?;
    let mut conn = tls.connect(peer.ip().into(), tcp).await?;
    conn.write_all(
        format!("GET /_health HTTP/1.1\r\nHost: {peer}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    conn.flush().await?;
    let mut status = [0; 13];
    conn.read_exact(&mut status).await?;
    if &status != b"HTTP/1.1 200 " {
        return Err(io::Error::other("gateway probe refused"));
    }
    Ok(())
}

fn health_connector() -> Result<Option<TlsConnector>, Failure> {
    let Some(path) = env::var_os("CUTIE_ROUTER_CA") else {
        return Ok(None);
    };
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path)? {
        roots.add(cert?)?;
    }
    if roots.is_empty() {
        return Err("empty router CA file".into());
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Some(Arc::new(config).into()))
}

pub(crate) async fn serve() -> Result<(), Failure> {
    let bind: SocketAddr = env::var("CUTIE_ROUTER_BIND")?.parse()?;
    let peers: Vec<SocketAddr> = serde_json::from_str(&env::var("CUTIE_GATEWAYS")?)?;
    if !(2..=8).contains(&peers.len())
        || peers.iter().collect::<BTreeSet<_>>().len() != peers.len()
        || peers.iter().any(|p| {
            p.ip().is_unspecified()
                || p.port() == 0
                || p == &bind
                || bind.ip().is_unspecified() && p.port() == bind.port()
        })
    {
        return Err("expected two to eight distinct gateway addresses".into());
    }
    let probe = health_connector()?;
    let listener = TcpListener::bind(bind).await?;
    let slots = Arc::new(Semaphore::new(256));
    let stop = crate::shutdown();
    tokio::pin!(stop);
    println!("Stripe router listening {}", listener.local_addr()?);
    loop {
        let (mut client, _) =
            tokio::select! {biased; _=&mut stop=>break,accepted=listener.accept()=>accepted?};
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let peers = peers.clone();
        let probe = probe.clone();
        tokio::spawn(async move {
            let _permit = permit;
            for peer in peers {
                if let Some(tls) = &probe
                    && !matches!(
                        timeout(Duration::from_secs(1), alive(tls, peer)).await,
                        Ok(Ok(()))
                    )
                {
                    continue;
                }
                if let Ok(Ok(mut upstream)) =
                    timeout(Duration::from_millis(500), TcpStream::connect(peer)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    break;
                }
            }
        });
    }
    drop(listener);
    let _all = timeout(Duration::from_secs(125), slots.acquire_many(256)).await??;
    Ok(())
}
