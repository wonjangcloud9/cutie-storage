//! Users created at runtime through the admin API.
//!
//! They are stored in the encrypted database, so backups, snapshots and
//! read-only standbys carry them, and loaded into this registry at startup.
//! Only plain bucket-scoped roles are offered; issuers, session tokens and
//! the evidence and replica roles stay in the security profile.
use super::{Role, User};
use s3s::auth::SecretKey;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::RwLock,
};

pub(crate) const MAX_USERS: usize = 1000;

/// A stored runtime user. The secret is only returned when it is created.
#[derive(Clone, serde::Serialize)]
pub(crate) struct Record {
    pub name: String,
    pub access_key: String,
    #[serde(skip)]
    pub secret: String,
    pub role: String,
    pub buckets: Vec<String>,
    pub created_unix: i64,
}

pub(crate) struct Accounts {
    // Lookups hand out `&'static User` so the authorization code keeps its
    // borrowed form. A deleted user's entry is leaked, a few hundred bytes,
    // and stays valid for requests already in flight; MAX_USERS bounds the set.
    users: RwLock<HashMap<String, (&'static User, SecretKey)>>,
    // Access keys and names of the admin and profile users.
    reserved: HashSet<String>,
    // Protected and inventory buckets stay out of reach of runtime users.
    forbidden: RwLock<HashSet<String>>,
}

fn user(r: &Record) -> Option<User> {
    let role = match r.role.as_str() {
        "reader" => Role::Reader,
        "writer" => Role::Writer,
        "object_manager" => Role::ObjectManager,
        _ => return None,
    };
    Some(User {
        name: r.name.clone(),
        access_key: r.access_key.clone(),
        secret_file: PathBuf::new(),
        session_tokens: false,
        expires_at_unix: None,
        buckets: r.buckets.iter().cloned().collect(),
        role,
    })
}

impl Accounts {
    pub(super) fn new(reserved: HashSet<String>, protected: HashSet<String>) -> Self {
        Self {
            users: RwLock::default(),
            reserved,
            forbidden: RwLock::new(protected),
        }
    }

    pub(crate) fn forbid(&self, bucket: &str) {
        if let Ok(mut f) = self.forbidden.write() {
            f.insert(bucket.to_owned());
        }
    }

    pub(super) fn user(&self, access_key: &str) -> Option<&'static User> {
        self.users.read().ok()?.get(access_key).map(|(u, _)| *u)
    }

    pub(crate) fn secret(&self, access_key: &str) -> Option<SecretKey> {
        self.users
            .read()
            .ok()?
            .get(access_key)
            .map(|(_, s)| s.clone())
    }

    pub(super) fn any(&self, f: impl Fn(&User) -> bool) -> bool {
        self.users
            .read()
            .is_ok_and(|u| u.values().any(|(u, _)| f(u)))
    }

    /// Checks a new user against the profile and the current set.
    pub(crate) fn admissible(&self, r: &Record) -> Result<(), &'static str> {
        let users = self.users.read().map_err(|_| "registry unavailable")?;
        if users.len() >= MAX_USERS {
            return Err("too many runtime users");
        }
        if r.name.is_empty()
            || r.name.len() > 64
            || !r
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || r.name == "admin"
        {
            return Err("name must be 1-64 letters, digits, '-', '_' or '.'");
        }
        if self.reserved.contains(&r.name)
            || self.reserved.contains(&r.access_key)
            || users.values().any(|(u, _)| u.name == r.name)
            || users.contains_key(&r.access_key)
        {
            return Err("a user with this name already exists");
        }
        if r.buckets.is_empty()
            || r.buckets.len() > 100
            || !r.buckets.iter().all(|b| s3s::path::check_bucket_name(b))
        {
            return Err("buckets must list 1-100 valid bucket names");
        }
        if self
            .forbidden
            .read()
            .map_err(|_| "registry unavailable")?
            .iter()
            .any(|b| r.buckets.contains(b))
        {
            return Err("protected and inventory buckets are reserved for the profile");
        }
        if user(r).is_none() {
            return Err("role must be reader, writer or object_manager");
        }
        if !crate::valid_credentials(&r.access_key, &r.secret) {
            return Err("invalid generated credentials");
        }
        Ok(())
    }

    /// Adds a user already committed to the database.
    pub(crate) fn insert(&self, r: &Record) {
        let Some(u) = user(r) else { return };
        if let Ok(mut users) = self.users.write() {
            users.insert(
                r.access_key.clone(),
                (Box::leak(Box::new(u)), SecretKey::from(r.secret.clone())),
            );
        }
    }

    // Remove cached roles and secrets when another gateway revoked the key.
    // These entries are created only after reading the current Raft catalog.
    pub(crate) fn retain_iam(&self, live: &HashSet<&str>) -> Result<(), ()> {
        self.users
            .write()
            .map_err(|_| ())?
            .retain(|id, _| !id.starts_with("CTIAM") || live.contains(id.as_str()));
        Ok(())
    }

    pub(crate) fn remove(&self, access_key: &str) {
        if let Ok(mut users) = self.users.write() {
            users.remove(access_key);
        }
    }

    /// Loads the stored users at startup. Fails on a record the profile now owns.
    pub(crate) fn load(&self, records: Vec<Record>) -> Result<(), String> {
        for r in &records {
            if self.reserved.contains(&r.name) || self.reserved.contains(&r.access_key) {
                return Err(format!(
                    "runtime user {} collides with the security profile; delete it or rename the profile user",
                    r.name
                ));
            }
            if user(r).is_none() {
                return Err(format!("runtime user {} has an unknown role", r.name));
            }
            self.insert(r);
        }
        Ok(())
    }
}
