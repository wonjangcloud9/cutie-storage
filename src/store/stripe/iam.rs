//! The encrypted catalog lives in one fenced Raft record. Every issued-key
//! authentication performs a linearizable read; cached roles alone never authenticate.
use super::*;
use crate::store::compat::users::{self, vault};
use s3s::auth::SecretKey;

pub(super) const NAME: &str = "iam-account-v1";
#[derive(Serialize, Deserialize)]
struct Directory {
    account: String,
    seal: String,
    users: BTreeMap<String, Member>,
}
#[derive(Serialize, Deserialize)]
struct Member {
    uid: String,
    path: String,
    created: String,
    keys: BTreeMap<String, Issued>,
}
#[derive(Serialize, Deserialize)]
struct Issued {
    created: String,
    envelope: String,
}
fn now() -> S3Result<String> {
    ::time::OffsetDateTime::now_utc()
        .format(&::time::format_description::well_known::Rfc3339)
        .map_err(internal)
}
fn missing() -> S3Error {
    controls::config_error("NoSuchEntity", hyper::StatusCode::NOT_FOUND)
}
impl Layout {
    fn directory(&self, init: bool) -> S3Result<(i64, Directory)> {
        let account = users::account()?;
        let digest = vault::binding_digest()?;
        match self.revision::<Directory>(NAME) {
            Ok((rev, d)) => {
                if d.account != account
                    || vault::open(&account, "directory", NAME, &d.seal)? != digest
                {
                    return Err(s3_error!(AccessDenied));
                }
                let live = d
                    .users
                    .values()
                    .flat_map(|u| u.keys.keys().map(String::as_str))
                    .collect();
                vault::retain_iam(&live)?;
                Ok((rev, d))
            }
            Err(e) if init && e.kind() == io::ErrorKind::NotFound => {
                let d = Directory {
                    seal: vault::seal(&account, "directory", NAME, &digest)?,
                    account,
                    users: BTreeMap::new(),
                };
                // Another gateway may win the first-start race. Authenticate
                // its committed record before accepting any requests.
                if let Err(err) = self.commit_directory(0, &d) {
                    return self.directory(false).map_err(|_| err);
                }
                self.directory(false)
            }
            Err(_) => Err(s3_error!(ServiceUnavailable)),
        }
    }
    fn commit_directory(&self, rev: i64, d: &Directory) -> S3Result<()> {
        let _pin = self.pin_gc().map_err(|_| s3_error!(ServiceUnavailable))?;
        let bytes = self.encode(NAME, d).map_err(internal)?;
        if bytes.len() > 384 * 1024 {
            return Err(s3_error!(SlowDown));
        }
        self.raft
            .as_ref()
            .ok_or_else(|| s3_error!(ServiceUnavailable))?
            .commit(&[(NAME, rev)], &[(NAME, Some(&bytes))])
            .map_err(consensus::conflict)
    }
}
impl Engine {
    pub(crate) async fn iam_check(&self) -> S3Result<()> {
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            let (_, d) = l.directory(true)?;
            for (name, u) in d.users {
                for (id, k) in u.keys {
                    let secret = vault::open(&d.account, &u.uid, &id, &k.envelope)?;
                    vault::authorization(&name, &id, &secret)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(internal)?
    }
    pub(crate) async fn iam_secret(&self, id: String) -> S3Result<SecretKey> {
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = l.gate.lock().map_err(internal)?;
            let (_, d) = l.directory(false)?;
            for (name, u) in d.users {
                if let Some(k) = u.keys.get(&id) {
                    let secret = vault::open(&d.account, &u.uid, &id, &k.envelope)?;
                    vault::register(&name, &id, &secret)?;
                    return Ok(SecretKey::from(secret));
                }
            }
            vault::revoke(&id);
            Err(s3_error!(InvalidAccessKeyId))
        })
        .await
        .map_err(internal)?
    }
    pub(crate) async fn iam_query(
        &self,
        action: String,
        name: String,
        path: String,
        access: String,
    ) -> S3Result<String> {
        let l = self.layout.clone();
        tokio::task::spawn_blocking(move || l.update_iam(action, name, path, access))
            .await
            .map_err(internal)?
    }
}
impl Layout {
    fn update_iam(
        &self,
        action: String,
        name: String,
        path: String,
        access: String,
    ) -> S3Result<String> {
        let l = self;
        let _guard = l.gate.lock().map_err(internal)?;
        let (rev, mut d) = l.directory(false)?;
        let user =
            |name: &str, u: &Member| users::user(&u.path, &d.account, name, &u.uid, &u.created);
        let output = match action.as_str() {
            "ListUsers" => {
                let list = d
                    .users
                    .iter()
                    .filter(|(_, u)| u.path.starts_with(&path))
                    .map(|(n, u)| format!("<member>{}</member>", user(n, u)))
                    .collect::<String>();
                return Ok(format!(
                    "<Users>{list}</Users><IsTruncated>false</IsTruncated>"
                ));
            }
            "CreateUser" => {
                if d.users.contains_key(&name) {
                    return Err(controls::config_error(
                        "EntityAlreadyExists",
                        hyper::StatusCode::CONFLICT,
                    ));
                }
                if d.users.len() >= 100 {
                    return Err(s3_error!(InvalidRequest));
                }
                let u = Member {
                    uid: format!("CTU{}", users::random::<16>()?),
                    created: now()?,
                    path,
                    keys: BTreeMap::new(),
                };
                let result = format!("<User>{}</User>", user(&name, &u));
                d.users.insert(name, u);
                result
            }
            _ => {
                let u = d.users.get_mut(&name).ok_or_else(missing)?;
                match action.as_str() {
                    "GetUser" => return Ok(format!("<User>{}</User>", user(&name, u))),
                    "DeleteUser" => {
                        if !u.keys.is_empty() {
                            return Err(controls::config_error(
                                "DeleteConflict",
                                hyper::StatusCode::CONFLICT,
                            ));
                        }
                        d.users.remove(&name);
                        String::new()
                    }
                    "ListAccessKeys" => {
                        let list=u.keys.iter().map(|(id,k)|format!("<member><UserName>{name}</UserName><AccessKeyId>{id}</AccessKeyId><Status>Active</Status><CreateDate>{}</CreateDate></member>",k.created)).collect::<String>();
                        return Ok(format!(
                            "<AccessKeyMetadata>{list}</AccessKeyMetadata><IsTruncated>false</IsTruncated>"
                        ));
                    }
                    "CreateAccessKey" => {
                        if u.keys.len() >= 2 {
                            return Err(s3_error!(InvalidRequest));
                        }
                        let id = format!("CTIAM{}", users::random::<15>()?);
                        let secret = users::random::<30>()?;
                        vault::authorization(&name, &id, &secret)?;
                        let created = now()?;
                        u.keys.insert(
                            id.clone(),
                            Issued {
                                created: created.clone(),
                                envelope: vault::seal(&d.account, &u.uid, &id, &secret)?,
                            },
                        );
                        format!(
                            "<AccessKey><UserName>{name}</UserName><AccessKeyId>{id}</AccessKeyId><SecretAccessKey>{secret}</SecretAccessKey><Status>Active</Status><CreateDate>{created}</CreateDate></AccessKey>"
                        )
                    }
                    "DeleteAccessKey" => {
                        u.keys.remove(&access).ok_or_else(missing)?;
                        String::new()
                    }
                    _ => return Err(s3_error!(NotImplemented)),
                }
            }
        };
        l.commit_directory(rev, &d)?;
        if action == "DeleteAccessKey" {
            vault::revoke(&access);
        }
        Ok(output)
    }
}
