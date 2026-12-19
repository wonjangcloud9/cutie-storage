//! STS federation with an LDAP directory: AssumeRoleWithLDAPIdentity.
//!
//! The server performs one LDAPv3 simple bind over LDAPS as the user, with a
//! DN built from an operator template, and issues role credentials only when
//! the bind succeeds and the user is on the trust's list. Passwords are never
//! stored or logged. Group lookup is not implemented: list users explicitly.
use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::aws_lc_rs as provider, pki_types::ServerName},
};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security) struct LdapTrust {
    name: String,
    role: Role,
    buckets: HashSet<String>,
    url: String,
    ca_file: Option<PathBuf>,
    user_dn_template: String,
    users: HashSet<String>,
}

pub(in crate::security) struct LdapDirectory {
    trust: LdapTrust,
    host: String,
    port: u16,
    tls: TlsConnector,
    server: ServerName<'static>,
}

/// Usernames are limited to characters that need no DN escaping.
fn username(value: &str) -> bool {
    (2..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

pub(in crate::security) fn compile(
    trusts: Vec<LdapTrust>,
    account: Option<&str>,
    roles: &mut roles::Bindings,
) -> Result<HashMap<String, LdapDirectory>, Error> {
    let mut out = HashMap::new();
    for trust in trusts {
        let uri: hyper::Uri = trust.url.parse().map_err(|_| "invalid LDAP url")?;
        let authority = uri.authority().ok_or("LDAP url has no host")?;
        if uri.scheme_str() != Some("ldaps")
            || authority.as_str().contains('@')
            || !matches!(uri.path(), "" | "/")
            || uri.query().is_some()
        {
            return Err("LDAP url must be ldaps://host[:port]".into());
        }
        if trust.user_dn_template.matches("{username}").count() != 1
            || trust.user_dn_template.len() > 512
            || trust.user_dn_template.chars().any(char::is_control)
            || trust.users.is_empty()
            || trust.users.iter().any(|u| !username(u))
            || trust.ca_file.as_ref().is_some_and(|p| !p.is_absolute())
        {
            return Err("invalid LDAP trust".into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let config = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(
                crate::webhooks::roots(trust.ca_file.as_ref()).map_err(|e| e.to_string())?,
            )
            .with_no_client_auth();
        let server = ServerName::try_from(host.clone()).map_err(|_| "invalid LDAP host")?;
        let arn = roles::web_role(
            &trust.name,
            "ldap",
            account.ok_or("LDAP requires bucket_owner_id")?,
            trust.role.clone(),
            trust.buckets.clone(),
            roles,
        )?;
        out.insert(
            arn,
            LdapDirectory {
                port: authority.port_u16().unwrap_or(636),
                host,
                tls: TlsConnector::from(Arc::new(config)),
                server,
                trust,
            },
        );
    }
    Ok(out)
}

fn length(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
}

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    length(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// LDAPMessage { messageID 1, BindRequest { version 3, name, simple password } }.
fn bind_request(dn: &str, password: &str) -> Vec<u8> {
    let mut bind = element(0x02, &[3]);
    bind.extend(element(0x04, dn.as_bytes()));
    bind.extend(element(0x80, password.as_bytes()));
    let mut message = element(0x02, &[1]);
    message.extend(element(0x60, &bind));
    element(0x30, &message)
}

/// Reads one element header; returns (tag, content length, header length).
fn header(bytes: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *bytes.first()?;
    let first = *bytes.get(1)?;
    if first < 0x80 {
        return Some((tag, first as usize, 2));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 2 {
        return None;
    }
    let mut n = 0usize;
    for i in 0..count {
        n = (n << 8) | *bytes.get(2 + i)? as usize;
    }
    Some((tag, n, 2 + count))
}

/// The resultCode of a BindResponse for message 1, or None if malformed.
fn bind_result(message: &[u8]) -> Option<u8> {
    let (tag, len, at) = header(message)?;
    let body = message.get(at..at + len).filter(|_| tag == 0x30)?;
    let (tag, len, at) = header(body)?;
    if tag != 0x02 || body.get(at..at + len)? != [1] {
        return None;
    }
    let rest = &body[at + len..];
    let (tag, len, at) = header(rest)?;
    let response = rest.get(at..at + len).filter(|_| tag == 0x61)?;
    let (tag, len, at) = header(response)?;
    (tag == 0x0a && len == 1).then_some(())?;
    response.get(at).copied()
}

impl LdapDirectory {
    async fn bind(&self, user: &str, password: &str) -> S3Result<bool> {
        let dn = self.trust.user_dn_template.replace("{username}", user);
        let request = bind_request(&dn, password);
        let result = tokio::time::timeout(TIMEOUT, async {
            let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port)).await?;
            tcp.set_nodelay(true)?;
            let mut tls = self.tls.connect(self.server.clone(), tcp).await?;
            tls.write_all(&request).await?;
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                if let Some((_, len, at)) = header(&buffer)
                    && buffer.len() >= at + len
                {
                    break;
                }
                let n = tls.read(&mut chunk).await?;
                if n == 0 || buffer.len() > 16384 {
                    return Err(std::io::Error::other("truncated LDAP response"));
                }
                buffer.extend_from_slice(&chunk[..n]);
            }
            // UnbindRequest, then close; the answer is already known.
            let _ = tls
                .write_all(&[0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00])
                .await;
            let _ = tls.shutdown().await;
            Ok::<_, std::io::Error>(bind_result(&buffer))
        })
        .await;
        match result {
            Ok(Ok(Some(0))) => Ok(true),
            // 49 invalidCredentials, 32 noSuchObject, 53 unwillingToPerform, and others.
            Ok(Ok(Some(_))) => Ok(false),
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
                eprintln!(
                    "LDAP {}: directory unavailable or answered malformed data",
                    self.trust.name
                );
                Err(s3_error!(ServiceUnavailable))
            }
        }
    }
}

fn decode(value: &str) -> S3Result<String> {
    percent_encoding::percent_decode_str(&value.replace('+', " "))
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| s3_error!(AccessDenied))
}

impl Service {
    pub(super) async fn ldap_exchange(&self, mut fields: HashMap<&str, &str>) -> S3Result<String> {
        let denied = || s3_error!(AccessDenied);
        let user = decode(fields.remove("LDAPUsername").ok_or_else(denied)?)?;
        let password = decode(fields.remove("LDAPPassword").ok_or_else(denied)?)?;
        let arn = fields.remove("RoleArn").map(decode).transpose()?;
        let duration = fields
            .remove("DurationSeconds")
            .unwrap_or("3600")
            .parse::<u64>()
            .map_err(|_| denied())?;
        if !fields.is_empty() || !(900..=3600).contains(&duration) {
            return Err(denied());
        }
        let directories = &self.policy.ldap;
        let (arn, directory) = match arn {
            Some(arn) => directories.get_key_value(&arn).ok_or_else(denied)?,
            None if directories.len() == 1 => directories.iter().next().ok_or_else(denied)?,
            None => return Err(denied()),
        };
        // An empty password is an unauthenticated bind, which many directories accept.
        if !username(&user) || password.is_empty() || password.len() > 1024 {
            return Err(denied());
        }
        let parent = format!("ldap/{}", directory.trust.name);
        let audit = serde_json::json!({
            "actor": parent,
            "operation": "AssumeRoleWithLDAPIdentity",
            "ldap_user_sha256": format!("{:x}", Sha256::digest(user.as_bytes())),
        });
        crate::audit::CURRENT
            .with(|event| event.authenticated(audit))
            .await
            .map_err(|_| s3_error!(ServiceUnavailable))?;
        // Bind even for unlisted users, so timing does not reveal the list.
        let bound = directory.bind(&user, &password).await?;
        if !bound || !directory.trust.users.contains(&user) {
            return Err(denied());
        }
        let binding = self.policy.roles.get(arn).ok_or_else(denied)?;
        let request = roles::Request::federated(arn, &user);
        let identity = binding.assume(&request, &parent, duration)?;
        let user = binding.subject(&parent).ok_or_else(denied)?.clone();
        user.check_deadline()?;
        let descriptor = format!(
            "<AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>",
            identity.user_id, identity.arn
        );
        let creds = self
            .policy
            .issue_saved(&user, duration, Some(identity))
            .await?;
        Ok(format!(
            r#"<AssumeRoleWithLDAPIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithLDAPIdentityResult>{creds}{descriptor}</AssumeRoleWithLDAPIdentityResult></AssumeRoleWithLDAPIdentityResponse>"#
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_messages_round_trip() {
        let request = bind_request("uid=alice,ou=people,dc=example", "pw");
        assert_eq!(request[0], 0x30);
        assert_eq!(&request[2..5], &[0x02, 0x01, 0x01]);
        let long = bind_request(&"x".repeat(300), "pw");
        assert_eq!(&long[..2], &[0x30, 0x82]);
        // BindResponse { resultCode success, matchedDN "", diagnosticMessage "" }
        let ok = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(bind_result(&ok), Some(0));
        let mut bad = ok;
        bad[9] = 49;
        assert_eq!(bind_result(&bad), Some(49));
        let mut other_id = ok;
        other_id[4] = 2;
        assert_eq!(bind_result(&other_id), None);
        assert_eq!(bind_result(&ok[..8]), None);
        assert!(!username("a,b") && !username("a=b") && !username("") && username("alice.k@x"));
    }

    #[test]
    fn fuzz_bind_responses() {
        let seeds: &[&[u8]] = &[&[
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ]];
        let dictionary: &[&[u8]] = &[
            &[0x30],
            &[0x81],
            &[0x82, 0xff, 0xff],
            &[0x84],
            &[0x61],
            &[0x0a, 0x01],
        ];
        crate::fuzzing::run("ldap-bind", 9, 20_000, seeds, dictionary, |data| {
            let _ = bind_result(data);
            let _ = header(data);
        });
    }
}
