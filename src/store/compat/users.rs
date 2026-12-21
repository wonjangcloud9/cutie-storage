//! Single-account IAM. An issued key never enters the admin
//! verifier. User IDs survive key rotation but not user deletion/recreation.
use super::*;
pub(crate) mod vault;
use s3s::auth::{S3Auth, SecretKey};

pub const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS dev_users(account TEXT NOT NULL, name TEXT NOT NULL, uid TEXT NOT NULL UNIQUE, created TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY(account,name));
CREATE TABLE IF NOT EXISTS dev_keys(access TEXT PRIMARY KEY, uid TEXT NOT NULL REFERENCES dev_users(uid) ON DELETE CASCADE, secret TEXT NOT NULL, created TEXT NOT NULL);";

pub fn enabled() -> bool {
    vault::production()
        || public_enabled() && std::env::var("CUTIE_DEV_IAM_USERS").as_deref() == Ok("1")
}
pub struct Verifier(pub Store, pub String, pub String);
#[async_trait::async_trait]
impl S3Auth for Verifier {
    async fn get_secret_key(&self, key: &str) -> S3Result<SecretKey> {
        if key == self.1 {
            return Ok(SecretKey::from(self.2.clone()));
        }
        if !enabled() || !key.starts_with("CTIAM") {
            return Err(s3_error!(InvalidAccessKeyId));
        }
        let account = account()?;
        let key = key.to_owned();
        self.0.snapshot(move|db|{
            let (uid,value):(String,String)=db.query_row("SELECT uid,secret FROM dev_keys JOIN dev_users USING(uid) WHERE access=? AND account=?",params![key,account],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|s3_error!(InvalidAccessKeyId))?;
            Ok(SecretKey::from(vault::open(&account,&uid,&key,&value)?))
        }).await
    }
}
pub(crate) fn account() -> S3Result<String> {
    std::env::var(if vault::production() {
        "CUTIE_IAM_ACCOUNT_ID"
    } else {
        "CUTIE_DEV_ACCOUNT_ID"
    })
    .map_err(|_| s3_error!(AccessDenied))
}

pub fn identity(db: &Connection, access: &str) -> S3Result<String> {
    if std::env::var("CUTIE_DEV_GUEST_KEY").as_deref() == Ok(access) {
        return Ok(access.to_owned());
    }
    if !enabled() {
        return Err(s3_error!(AccessDenied));
    }
    db.query_row(
        "SELECT uid FROM dev_keys JOIN dev_users USING(uid) WHERE access=? AND account=?",
        params![access, account()?],
        |r| r.get(0),
    )
    .map_err(|_| s3_error!(AccessDenied))
}
pub fn name(db: &Connection, uid: &str) -> S3Result<String> {
    if std::env::var("CUTIE_DEV_GUEST_KEY").as_deref() == Ok(uid) {
        return Ok(uid.to_owned());
    }
    if !enabled() {
        return Err(s3_error!(InvalidArgument));
    }
    db.query_row(
        "SELECT name FROM dev_users WHERE uid=? AND account=?",
        params![uid, account()?],
        |r| r.get(0),
    )
    .map_err(|_| s3_error!(InvalidArgument))
}

pub(crate) fn user(path: &str, account: &str, name: &str, id: &str, created: &str) -> String {
    format!(
        "<Path>{path}</Path><UserName>{name}</UserName><UserId>{id}</UserId><Arn>arn:aws:iam::{account}:user{path}{name}</Arn><CreateDate>{created}</CreateDate>"
    )
}
pub(crate) fn random<const N: usize>() -> S3Result<String> {
    use aws_lc_rs::rand::{SystemRandom, generate};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    Ok(URL_SAFE_NO_PAD.encode(
        generate::<[u8; N]>(&SystemRandom::new())
            .map_err(|_| s3_error!(InternalError))?
            .expose(),
    ))
}
pub async fn query(
    store: Option<&Store>,
    action: &str,
    fields: &std::collections::HashMap<&str, &str>,
) -> S3Result<String> {
    let account = account()?;
    let action = action.to_owned();
    let name = fields
        .get("UserName")
        .copied()
        .unwrap_or_default()
        .to_owned();
    let access = fields
        .get("AccessKeyId")
        .copied()
        .unwrap_or_default()
        .to_owned();
    let param = if action == "ListUsers" {
        "PathPrefix"
    } else {
        "Path"
    };
    let path = percent_encoding::percent_decode_str(fields.get(param).copied().unwrap_or("/"))
        .decode_utf8()
        .map_err(|_| s3_error!(InvalidArgument))?
        .into_owned();
    if path.len() > 512
        || !path.starts_with('/')
        || !path.ends_with('/')
        || !path
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"/._-".contains(&v))
    {
        return Err(s3_error!(InvalidArgument));
    }
    if action == "ListUsers" {
        if fields.keys().any(|v| *v != "PathPrefix") {
            return Err(s3_error!(InvalidArgument));
        }
        if let Some(engine) = vault::cluster() {
            return engine.iam_query(action, name, path, access).await;
        }
        return store.ok_or_else(||s3_error!(AccessDenied))?
            .snapshot(move |db| {
                let mut stmt = db
                    .prepare("SELECT name,uid,created,path FROM dev_users WHERE account=?1 AND substr(path,1,length(?2))=?2 ORDER BY name")
                    .map_err(internal)?;
                let list = stmt
                    .query_map(params![account,path], |r| {
                        Ok(format!(
                            "<member>{}</member>",
                            user(
                                &r.get::<_,String>(3)?,&account,
                                &r.get::<_, String>(0)?,
                                &r.get::<_, String>(1)?,
                                &r.get::<_, String>(2)?
                            )
                        ))
                    })
                    .map_err(internal)?
                    .collect::<rusqlite::Result<String>>()
                    .map_err(internal)?;
                Ok(format!(
                    "<Users>{list}</Users><IsTruncated>false</IsTruncated>"
                ))
            })
            .await;
    }
    if name.is_empty()
        || name == "root"
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || fields.len()
            != if action == "DeleteAccessKey"
                || (action == "CreateUser" && fields.contains_key("Path"))
            {
                2
            } else {
                1
            }
    {
        return Err(s3_error!(InvalidArgument));
    }
    if let Some(engine) = vault::cluster() {
        return engine.iam_query(action, name, path, access).await;
    }
    store.ok_or_else(||s3_error!(AccessDenied))?.run(move|db|{
        let tx=versions::begin(db)?;
        let now:String=tx.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')",[],|r|r.get(0)).map_err(internal)?;
        let found=tx.query_row("SELECT uid,created,path FROM dev_users WHERE account=? AND name=?",params![account,name],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).optional().map_err(internal)?;
        let mut issue=None;
        let result=if action=="CreateUser" {
            if found.is_some(){return Err(controls::config_error("EntityAlreadyExists",hyper::StatusCode::CONFLICT));}
            if tx.query_row("SELECT count(*) FROM dev_users WHERE account=?",[&account],|r|r.get::<_,i64>(0)).map_err(internal)? >=100{return Err(s3_error!(InvalidRequest));}
            let uid=format!("CTU{}",random::<16>()?);
            tx.execute("INSERT INTO dev_users VALUES(?,?,?,?,?)",params![account,name,uid,now,path]).map_err(write_error)?;
            format!("<User>{}</User>",user(&path,&account,&name,&uid,&now))
        }else{
            let (uid,created,path)=found.ok_or_else(||controls::config_error("NoSuchEntity",hyper::StatusCode::NOT_FOUND))?;
            match action.as_str(){
                "GetUser"=>format!("<User>{}</User>",user(&path,&account,&name,&uid,&created)),
                "ListAccessKeys"=>{
                    let list=tx.prepare("SELECT access,created FROM dev_keys WHERE uid=? ORDER BY access").map_err(internal)?
                        .query_map([&uid],|r|Ok(format!("<member><UserName>{name}</UserName><AccessKeyId>{}</AccessKeyId><Status>Active</Status><CreateDate>{}</CreateDate></member>",r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(internal)?
                        .collect::<rusqlite::Result<String>>().map_err(internal)?;
                    format!("<AccessKeyMetadata>{list}</AccessKeyMetadata><IsTruncated>false</IsTruncated>")
                }
                "CreateAccessKey"=>{
                    if tx.query_row("SELECT count(*) FROM dev_keys WHERE uid=?",[&uid],|r|r.get::<_,i64>(0)).map_err(internal)? >=2{return Err(s3_error!(InvalidRequest));}
                    let id=format!("CTIAM{}",random::<15>()?);
                    let secret=random::<30>()?;
                    issue=vault::authorization(&name,&id,&secret)?;
                    let envelope=vault::seal(&account,&uid,&id,&secret)?;
                    tx.execute("INSERT INTO dev_keys VALUES(?,?,?,?)",params![id,uid,envelope,now]).map_err(write_error)?;
                    format!("<AccessKey><UserName>{name}</UserName><AccessKeyId>{id}</AccessKeyId><SecretAccessKey>{secret}</SecretAccessKey><Status>Active</Status><CreateDate>{now}</CreateDate></AccessKey>")
                }
                "DeleteAccessKey"=>{
                    if tx.execute("DELETE FROM dev_keys WHERE uid=? AND access=?",params![uid,access]).map_err(write_error)?!=1{return Err(controls::config_error("NoSuchEntity",hyper::StatusCode::NOT_FOUND));}
                    String::new()
                }
                "DeleteUser"=>{
                    if tx.prepare("SELECT 1 FROM dev_keys WHERE uid=?").map_err(internal)?.exists([&uid]).map_err(internal)?{return Err(controls::config_error("DeleteConflict",hyper::StatusCode::CONFLICT));}
                    tx.execute("DELETE FROM dev_users WHERE uid=?",[uid]).map_err(write_error)?;
                    String::new()
                }
                _=>return Err(s3_error!(NotImplemented)),
            }
        };
        tx.commit().map_err(write_error)?;
        if let Some((registry,record))=issue {registry.insert(&record);}
        if action=="DeleteAccessKey" {vault::revoke(&access);}
        Ok(result)
    }).await
}
