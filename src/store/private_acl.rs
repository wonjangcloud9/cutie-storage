//! Single installation owner. An explicit ACL transaction pins that identity
//! for the bucket and all versions without modifying object or retention data.
use super::*;

pub(super) fn enabled() -> bool {
    std::env::var_os("CUTIE_PRIVATE_ACLS").as_deref() == Some(std::ffi::OsStr::new("1"))
}

pub(super) fn read(db: &Connection, b: &str) -> S3Result<(Owner, Grants)> {
    let acl = controls::private_acl(db)?;
    if controls::get::<String>(db, b, "private_acl_owner")?
        .is_some_and(|pin| acl.0.id.as_ref() != Some(&pin))
    {
        return Err(s3_error!(InternalError));
    }
    Ok(acl)
}

pub(super) fn verify<T>(r: &S3Request<T>) -> S3Result<()> {
    if r.headers.get_all("x-amz-acl").iter().count() > 1
        || r.headers
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-grant-"))
    {
        return Err(s3_error!(AccessControlListNotSupported));
    }
    if r.extensions
        .get::<XmlBody>()
        .is_some_and(|body| !body.0.is_empty())
    {
        config_xml::verify(r, "AccessControlPolicy")?;
    } else if r.headers.contains_key("content-md5")
        || r.headers
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-checksum-"))
    {
        verify_xml(r)?;
    }
    Ok(())
}

pub(super) fn write(
    db: &mut Connection,
    b: &str,
    obj: Option<(&str, Option<&str>)>,
    acl: Option<&str>,
    policy: Option<AccessControlPolicy>,
) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, b)?;
    if !enabled()
        || controls::get::<String>(&tx, b, "ownership")?.as_deref() != Some("BucketOwnerPreferred")
    {
        return Err(s3_error!(AccessControlListNotSupported));
    }
    if let Some((key, version)) = obj {
        tags::target(&tx, b, key, version)?;
    }
    let (owner, grants) = read(&tx, b)?;
    match (acl, policy) {
        (Some("private"), None) => (),
        (None, Some(p))
            if p.owner.as_ref() == Some(&owner) && p.grants.as_ref() == Some(&grants) => {}
        _ => return Err(s3_error!(AccessControlListNotSupported)),
    }
    controls::save(
        &tx,
        b,
        "private_acl_owner",
        &owner.id.ok_or_else(|| s3_error!(InternalError))?,
    )?;
    tx.commit().map_err(write_error)
}
