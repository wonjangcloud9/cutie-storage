//! Local role trust is attached to an exact signing key. Caller-selected
//! session labels are never used for ownership or authorization.
use super::*;
use sha2::{Digest, Sha256};

fn default_max() -> u64 {
    3600
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    name: String,
    role: Role,
    buckets: HashSet<String>,
    trusted_access_keys: Vec<String>,
    #[serde(default = "default_max")]
    max_session_seconds: u64,
    #[serde(default, deserialize_with = "expiry::configured")]
    external_id: Option<String>,
}

pub(super) struct Binding {
    subjects: HashMap<String, User>,
    name: String,
    id: String,
    account: String,
    max_seconds: u64,
    external_id: Option<String>,
}

pub(super) type Bindings = HashMap<String, Binding>;

fn label(value: &str, min: usize) -> bool {
    (min..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
}

fn external(value: &str) -> bool {
    (2..=1224).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-:/".contains(&b))
}

pub(super) fn compile(
    grants: Vec<Grant>,
    account: Option<&str>,
    users: &HashMap<String, User>,
) -> Result<Bindings, Error> {
    let mut bindings = HashMap::new();
    let mut names = HashSet::new();
    let mut assigned = HashSet::new();
    for grant in grants {
        let account = account.ok_or("assume_roles requires bucket_owner_id")?;
        if !label(&grant.name, 1)
            || !names.insert(grant.name.to_ascii_lowercase())
            || grant.buckets.is_empty()
            || grant
                .buckets
                .iter()
                .any(|b| !s3s::path::check_bucket_name(b))
            || grant.trusted_access_keys.is_empty()
            || matches!(grant.role, Role::Issuer)
            || !(3600..=43200).contains(&grant.max_session_seconds)
            || grant.external_id.as_deref().is_some_and(|v| !external(v))
        {
            return Err("invalid or duplicate local STS role".into());
        }
        let arn = format!("arn:aws:iam::{account}:role/{}", grant.name);
        let id = format!("AROA{}", &format!("{:X}", Sha256::digest(&arn))[..24]);
        let mut subjects = HashMap::new();
        for key in grant.trusted_access_keys {
            let issuer = users
                .get(&key)
                .filter(|u| matches!(u.role, Role::Issuer) && label(&u.name, 1))
                .ok_or("role trust requires a configured issuer key")?;
            let subject = User {
                name: format!("assumed-role/{account}/{}/{}", grant.name, issuer.name),
                role: grant.role.clone(),
                buckets: grant.buckets.clone(),
                ..issuer.clone()
            };
            if subjects.insert(key.clone(), subject).is_some() {
                return Err("duplicate role trust key".into());
            }
            assigned.insert(key);
        }
        bindings.insert(
            arn,
            Binding {
                subjects,
                name: grant.name,
                id,
                account: account.to_owned(),
                max_seconds: grant.max_session_seconds,
                external_id: grant.external_id,
            },
        );
    }
    if users
        .values()
        .any(|u| matches!(u.role, Role::Issuer) && !assigned.contains(&u.access_key))
    {
        return Err("issuer must be trusted by a local role".into());
    }
    Ok(bindings)
}

#[derive(Clone)]
pub(super) struct Request {
    pub(super) arn: String,
    pub(super) session: String,
    external_id: Option<String>,
}

fn decode(value: &str) -> S3Result<String> {
    percent_encoding::percent_decode_str(&value.replace('+', " "))
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| s3_error!(InvalidArgument))
}

impl Request {
    /// A role request for a directory login; the session name is the username.
    pub(super) fn federated(arn: &str, session: &str) -> Self {
        Self {
            arn: arn.to_owned(),
            session: session.to_owned(),
            external_id: None,
        }
    }

    pub(super) fn parse(fields: &mut HashMap<&str, &str>) -> S3Result<Self> {
        let arn = decode(
            fields
                .remove("RoleArn")
                .ok_or_else(|| s3_error!(InvalidArgument))?,
        )?;
        let session = decode(
            fields
                .remove("RoleSessionName")
                .ok_or_else(|| s3_error!(InvalidArgument))?,
        )?;
        let external_id = fields.remove("ExternalId").map(decode).transpose()?;
        if !label(&session, 2) || external_id.as_deref().is_some_and(|v| !external(v)) {
            return Err(s3_error!(InvalidArgument));
        }
        Ok(Self {
            arn,
            session,
            external_id,
        })
    }
}

#[derive(Clone)]
pub(super) struct Identity {
    pub(super) role: String,
    pub(super) arn: String,
    pub(super) user_id: String,
}

impl Binding {
    pub(super) fn shared(&self, bucket: &str) -> bool {
        self.subjects.values().any(|u| u.buckets.contains(bucket))
    }

    pub(super) fn subject(&self, key: &str) -> Option<&User> {
        self.subjects.get(key)
    }

    pub(super) fn assume(&self, request: &Request, key: &str, seconds: u64) -> S3Result<Identity> {
        if self.subject(key).is_none() || self.external_id != request.external_id {
            return Err(s3_error!(AccessDenied));
        }
        if seconds > self.max_seconds {
            return Err(s3_error!(InvalidArgument));
        }
        Ok(Identity {
            role: request.arn.clone(),
            arn: format!(
                "arn:aws:sts::{}:assumed-role/{}/{}",
                self.account, self.name, request.session
            ),
            user_id: format!("{}:{}", self.id, request.session),
        })
    }
}

impl Grant {
    pub(super) fn stripe_compatible(&self) -> bool {
        matches!(self.role, Role::Reader | Role::Writer | Role::ObjectManager)
    }
}

// The virtual issuer is never registered as a permanent signing credential.
pub(super) fn web_role(
    name: &str,
    kind: &str,
    account: &str,
    role: Role,
    buckets: HashSet<String>,
    roles: &mut Bindings,
) -> Result<String, Error> {
    let grant = Grant {
        name: name.to_owned(),
        role,
        buckets,
        trusted_access_keys: vec![format!("{kind}/{name}")],
        max_session_seconds: 3600,
        external_id: None,
    };
    if !grant.stripe_compatible() || roles.values().any(|r| r.name.eq_ignore_ascii_case(name)) {
        return Err("unsupported or duplicate federated role".into());
    }
    let key = grant.trusted_access_keys[0].clone();
    let user = User {
        name: "web".into(),
        secret_file: PathBuf::new(),
        access_key: key.clone(),
        session_tokens: false,
        expires_at_unix: None,
        buckets: HashSet::new(),
        role: Role::Issuer,
    };
    let mapping = compile(vec![grant], Some(account), &HashMap::from([(key, user)]))?;
    roles.extend(mapping);
    Ok(format!("arn:aws:iam::{account}:role/{name}"))
}
