//! Resolve only the configured endpoint and its bucket subdomains. Never
//! infer a bucket from an unrelated CNAME or a forwarded header.
use hyper::Request;
use s3s::{
    S3Result,
    host::{S3Host, VirtualHost},
    s3_error,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct Domain(Arc<str>);

#[derive(Clone)]
pub struct Bucket(pub String);

fn dns(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

impl Domain {
    pub fn configured() -> Result<Option<Self>, &'static str> {
        let Some(domain) = std::env::var_os("CUTIE_S3_DOMAIN") else {
            return Ok(None);
        };
        let name = domain.to_str().ok_or("invalid S3 domain")?;
        if !dns(name)
            || !name.contains('.')
            || !name
                .rsplit('.')
                .next()
                .unwrap_or("")
                .bytes()
                .any(|c| c.is_ascii_lowercase())
        {
            return Err("expected a lowercase S3 DNS domain without protocol or port");
        }
        Ok(Some(Self(Arc::from(name))))
    }

    fn resolve(&self, host: &str) -> Result<Option<String>, ()> {
        let name = match host.split_once(':') {
            Some((n, port))
                if !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && port.parse::<u16>().is_ok_and(|v| v != 0) =>
            {
                n
            }
            Some(_) => return Err(()),
            None => host,
        }
        .to_ascii_lowercase();
        if name == *self.0 {
            return Ok(None);
        }
        if !dns(&name) {
            return Err(());
        }
        let bucket = name
            .strip_suffix(&*self.0)
            .and_then(|s| s.strip_suffix('.'))
            .filter(|s| s3s::path::check_bucket_name(s))
            .ok_or(())?;
        Ok(Some(bucket.to_owned()))
    }

    // HTTP/1.1 origin-form only. Resolve before local health, console or
    // preflight handlers and retain the original Host for signature checks.
    pub fn classify<T>(&self, req: &mut Request<T>) -> Result<bool, ()> {
        let mut hosts = req.headers().get_all("host").iter();
        let raw = hosts.next().ok_or(())?.to_str().map_err(|_| ())?;
        if hosts.next().is_some() || req.uri().authority().is_some() {
            return Err(());
        }
        if let Some(bucket) = self.resolve(raw)? {
            req.extensions_mut().insert(Bucket(bucket));
            return Ok(true);
        }
        Ok(false)
    }
}

impl S3Host for Domain {
    fn parse_host_header<'a>(&'a self, host: &'a str) -> S3Result<VirtualHost<'a>> {
        let base = VirtualHost::new(&*self.0);
        Ok(
            match self.resolve(host).map_err(|_| s3_error!(InvalidRequest))? {
                Some(bucket) => base.with_bucket(bucket),
                None => base,
            },
        )
    }
}
