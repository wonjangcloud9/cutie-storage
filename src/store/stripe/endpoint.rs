//! Peer addresses that survive a pod or host being replaced. A DNS name is
//! part of the cluster binding, its current IP address is not. Names never
//! authenticate a peer: shards verify a shared key and etcd verifies mTLS.
use super::*;
use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::LazyLock,
    time::Instant,
};
use tokio_rustls::rustls::pki_types::ServerName;

const FRESH: Duration = Duration::from_secs(5);
type Resolved = HashMap<(String, u16), (Instant, Vec<SocketAddr>)>;
static CACHE: LazyLock<Mutex<Resolved>> = LazyLock::new(Mutex::default);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub(super) enum Endpoint {
    Ip(SocketAddr),
    Name(String, u16),
}
impl TryFrom<String> for Endpoint {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        const ERROR: &str = "expected IP:port or DNS-name:port";
        if let Ok(address) = value.parse::<SocketAddr>() {
            return if address.ip().is_unspecified() || address.port() == 0 {
                Err(ERROR)
            } else {
                Ok(Self::Ip(address))
            };
        }
        let (host, port) = value.rsplit_once(':').ok_or(ERROR)?;
        let host = host.to_ascii_lowercase();
        let label = |s: &str| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        // A numeric last label is a mistyped IPv4 address, not a host name.
        if host.len() > 253
            || !host.split('.').all(label)
            || host
                .rsplit('.')
                .next()
                .is_none_or(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ERROR);
        }
        let port = port.parse().ok().filter(|p| *p != 0).ok_or(ERROR)?;
        Ok(Self::Name(host, port))
    }
}
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Name(host, port) => write!(f, "{host}:{port}"),
        }
    }
}
impl Endpoint {
    pub(super) fn is_loopback(&self) -> bool {
        matches!(self, Self::Ip(address) if address.ip().is_loopback())
    }
    pub(super) fn server_name(&self) -> io::Result<ServerName<'static>> {
        match self {
            Self::Ip(address) => Ok(ServerName::IpAddress(address.ip().into())),
            Self::Name(host, _) => ServerName::try_from(host.clone()).map_err(io::Error::other),
        }
    }
    fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        let (host, port) = match self {
            Self::Ip(address) => return Ok(vec![*address]),
            Self::Name(host, port) => (host, *port),
        };
        let key = (host.clone(), port);
        if let Ok(cache) = CACHE.lock()
            && let Some((at, found)) = cache.get(&key)
            && at.elapsed() < FRESH
        {
            return Ok(found.clone());
        }
        // Resolve outside the lock. A slow name must not delay the others.
        let found: Vec<_> = (host.as_str(), port)
            .to_socket_addrs()?
            .filter(|a| !matches!(a.ip(), IpAddr::V4(v) if v.is_unspecified()))
            .collect();
        if found.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        if let Ok(mut cache) = CACHE.lock() {
            cache.insert(key, (Instant::now(), found.clone()));
        }
        Ok(found)
    }
    pub(super) fn connect(&self, timeout: Duration) -> io::Result<TcpStream> {
        let mut error = io::ErrorKind::NotFound.into();
        for address in self.resolve()? {
            match TcpStream::connect_timeout(&address, timeout) {
                Ok(stream) => return Ok(stream),
                Err(e) => error = e,
            }
        }
        // The peer may have moved. Look the name up again on the next request.
        if let Self::Name(host, port) = self
            && let Ok(mut cache) = CACHE.lock()
        {
            cache.remove(&(host.clone(), *port));
        }
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Result<Endpoint, &'static str> {
        s.to_owned().try_into()
    }
    #[test]
    fn addresses_keep_their_binding_text() {
        // Existing clusters are bound to this exact text.
        for s in ["10.42.0.10:9400", "[::1]:9400"] {
            let expected = s.parse::<SocketAddr>().unwrap().to_string();
            assert_eq!(parse(s).unwrap().to_string(), expected);
        }
        let name = parse("Cutie-Shard-0.cutie-shard.prod.svc:9400").unwrap();
        assert_eq!(name.to_string(), "cutie-shard-0.cutie-shard.prod.svc:9400");
        assert!(!name.is_loopback() && parse("127.0.0.1:1").unwrap().is_loopback());
    }
    #[test]
    fn malformed_peers_are_refused() {
        for s in [
            "",
            "host",
            "host:0",
            "host:70000",
            "0.0.0.0:9400",
            "10.0.0:9400",
            "10.0.0.256:9400",
            "-a:1",
            "a-:1",
            "a..b:1",
            "a_b:1",
            "a/b:1",
            "user@host:1",
            "a b:1",
            ":9400",
        ] {
            assert!(parse(s).is_err(), "{s}");
        }
        assert!(parse(&format!("{}:1", "a".repeat(64))).is_err());
    }
    #[test]
    fn a_name_connects_to_its_current_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = parse(&format!("localhost:{port}")).unwrap();
        assert!(peer.connect(Duration::from_secs(1)).is_ok());
        drop(listener);
        assert!(peer.connect(Duration::from_secs(1)).is_err());
        let cache = CACHE.lock().unwrap();
        assert!(!cache.contains_key(&("localhost".into(), port)));
    }
}
