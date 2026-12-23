//! The installation has exactly one canonical owner. Storing an explicit
//! private ACL pins that owner, never creating new principals or public grants.
use super::*;
#[derive(Clone, Serialize, Deserialize, Default)]
pub(super) struct Settings {
    #[serde(default)]
    pub(super) abac: bool,
    pub(super) replication: Option<ReplicationConfiguration>,
    #[serde(default)]
    pub(super) policy: Option<(String, String)>,
    pub(super) ownership: Option<String>,
    pub(super) public: Option<PublicAccessBlockConfiguration>,
    pub(super) suspended: bool,
    pinned_owner: Option<String>,
}
impl Layout {
    pub(super) fn acl(&self) -> (Owner, Grants) {
        controls::owner_acl(digest(
            format!("cutie/stripe-v1/owner/{}", self.id).as_bytes(),
        ))
    }
    fn verify_owner(&self, c: &Catalog) -> S3Result<(Owner, Grants)> {
        let acl = self.acl();
        if c.features
            .governance
            .pinned_owner
            .as_ref()
            .is_some_and(|p| acl.0.id.as_ref() != Some(p))
        {
            return Err(s3_error!(InternalError));
        }
        Ok(acl)
    }
}
impl Engine {
    pub(super) async fn change_settings<T: Default + Send + 'static>(
        &self,
        bucket: String,
        f: impl Fn(&mut Settings) + Send + 'static,
    ) -> S3Result<S3Response<T>> {
        self.task(move |l| {
            l.update(&bucket, |c| {
                f(&mut c.features.governance);
                Ok(S3Response::new(T::default()))
            })
        })
        .await
    }
    pub(super) async fn read_acl(
        &self,
        bucket: String,
        target: Option<(String, Option<String>)>,
    ) -> S3Result<(Owner, Grants)> {
        self.task(move |l| {
            l.bucket(&bucket, false, |c| {
                if let Some((k, v)) = target {
                    lookup(c, &k, v.as_deref())?;
                }
                l.verify_owner(c)
            })
        })
        .await
    }
    pub(super) async fn write_acl<T: Default + Send + 'static>(
        &self,
        bucket: String,
        target: Option<(String, Option<String>)>,
        acl: Option<String>,
        policy: Option<AccessControlPolicy>,
    ) -> S3Result<S3Response<T>> {
        self.task(move |l| {
            l.update(&bucket, |c| {
                let ownership = c.features.governance.ownership.as_deref();
                if !(private_acl::enabled() && ownership == Some("BucketOwnerPreferred")
                    || minio_compat() && ownership.is_none())
                {
                    return Err(s3_error!(AccessControlListNotSupported));
                }
                if let Some((k, v)) = target.clone() {
                    lookup(c, &k, v.as_deref())?;
                }
                let (owner, grants) = l.verify_owner(c)?;
                match (acl.as_deref(), policy.clone()) {
                    (Some("private"), None) => (),
                    (None, Some(p))
                        if p.owner.as_ref() == Some(&owner)
                            && p.grants.as_ref() == Some(&grants) => {}
                    _ => return Err(s3_error!(AccessControlListNotSupported)),
                }
                c.features.governance.pinned_owner = owner.id;
                Ok(S3Response::new(T::default()))
            })
        })
        .await
    }
}
pub(in crate::store::stripe) fn check(c: &Catalog, key: &str, action: &str) -> S3Result<()> {
    if let Some((bucket, doc)) = &c.features.governance.policy {
        let tags = c
            .features
            .governance
            .abac
            .then(|| wire_tags(&c.features.tags));
        policy::stripe_policy(bucket, doc, Some((key, action)), tags.as_deref())?;
    }
    Ok(())
}
/// Whether the bucket policy opens a key to unsigned requests.
fn public(c: &Catalog, key: &str) -> S3Result<bool> {
    let settings = &c.features.governance;
    let Some((bucket, doc)) = &settings.policy else {
        return Ok(false);
    };
    let restricted = settings
        .public
        .as_ref()
        .is_some_and(|p| p.restrict_public_buckets == Some(true));
    Ok(!restricted && c.features.directory.is_none() && policy::allows_read(bucket, key, doc)?)
}
/// An unsigned read never learns whether a private key exists.
pub(super) fn check_anonymous(c: &Catalog, key: &str, version: Option<&str>) -> S3Result<()> {
    if version.is_some() || !public(c, key)? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}
pub(super) fn check_read(c: &Catalog, key: &str, version: Option<&str>) -> S3Result<()> {
    check(c, key, "s3:GetObject")?;
    if version.is_some() {
        check(c, key, "s3:GetObjectVersion")?;
    }
    Ok(())
}
pub(super) fn check_put(c: &Catalog, key: &str, info: &Info) -> S3Result<()> {
    check(c, key, "s3:PutObject")?;
    if info.hold.is_some() {
        check(c, key, "s3:PutObjectLegalHold")?
    }
    if info.retention.is_some() {
        check(c, key, "s3:PutObjectRetention")?
    }
    if !info.tags.is_empty() {
        check(c, key, "s3:PutObjectTagging")?
    }
    Ok(())
}
pub(super) fn principal<T>(req: &S3Request<T>) -> S3Result<Option<String>> {
    use crate::security::Principal;
    match req.extensions.get::<Principal>() {
        Some(Principal::Admin) => Ok(None),
        Some(Principal::User(name)) => Ok(Some(name.clone())),
        None => Err(s3_error!(AccessDenied)),
    }
}
impl Upload {
    pub(in crate::store::stripe) fn visible(&self, owner: &Option<String>) -> bool {
        owner.is_none() || self.owner == *owner
    }
}

impl Engine {
    pub(in crate::store) async fn control_tags(
        &self,
        b: String,
        write: bool,
        update: impl FnOnce(&mut TagSet) + Send + 'static,
    ) -> S3Result<TagSet> {
        self.task(move |l| {
            l.bucket(&b, write, |c| {
                let mut tags = wire_tags(&c.features.tags);
                update(&mut tags);
                tags::validate(&tags, 50)?;
                if c.features.governance.abac {
                    controls::unique_keys(&tags)?
                }
                if write {
                    if tags.is_empty() {
                        c.features.tags.clear()
                    } else {
                        c.features.tags = parse_tags(tags.clone(), 50)?;
                    }
                }
                Ok(tags)
            })
        })
        .await
    }
}
