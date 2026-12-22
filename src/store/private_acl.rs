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
    if compat::public_enabled()
        && let Ok(alias) = std::env::var("CUTIE_DEV_OWNER")
    {
        if alias.is_empty()
            || alias.len() > 64
            || !alias
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(s3_error!(InvalidArgument));
        }
        let (mut owner, mut grants) = controls::owner_acl(alias.clone());
        owner.display_name = Some(alias.clone());
        if let Some(g) = grants[0].grantee.as_mut() {
            g.display_name = Some(alias);
        }
        return Ok((owner, grants));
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
    access: Option<&str>,
    b: &str,
    obj: Option<(&str, Option<&str>)>,
    acl: Option<&str>,
    policy: Option<AccessControlPolicy>,
) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, b)?;
    compat::require(&tx, b, access, "WRITE_ACP")?;
    let ownership = controls::get::<String>(&tx, b, "ownership")?;
    if !(enabled() && ownership.as_deref() == Some("BucketOwnerPreferred")
        || minio_compat() && ownership.is_none())
    {
        return Err(s3_error!(AccessControlListNotSupported));
    }
    if let Some((key, version)) = obj {
        tags::target(&tx, b, key, version)?;
    }
    let (owner, grants) = read(&tx, b)?;
    if compat::public_enabled() {
        if let Some((key, None)) = obj {
            if !versions::enabled(&tx, b)? {
                if acl.is_none()
                    && let Some(p) = &policy
                    && compat::owner_permission(&tx, b, key, &owner, p)?
                {
                    return tx.commit().map_err(write_error);
                }
                if let Some(p) = &policy
                    && acl.is_none()
                    // Accept the authenticated development account name as an
                    // owner alias, but require the real owner's canonical grant.
                    && p.owner.as_ref().is_some_and(|o| o.id == owner.id ||
                        o.id.as_ref().is_some_and(|id| std::env::var("CUTIE_ACCESS_KEY").as_ref() == Ok(id)))
                    && let Some(list) = &p.grants
                    && list.len() <= 100
                    && list.contains(&grants[0])
                    && list.iter().all(|g| {
                        g.permission
                            .as_ref()
                            .is_some_and(|v| v.as_str() == "FULL_CONTROL")
                            && g.grantee.as_ref().is_some_and(|v| {
                                v.type_.as_str() == "CanonicalUser"
                                    && v.uri.is_none()
                                    && v.email_address.is_none()
                                    && v.id
                                        .as_ref()
                                        .is_some_and(|id| !id.is_empty() && id.len() <= 128)
                            })
                    })
                {
                    let extra = list
                        .iter()
                        .filter(|g| !grants.contains(g))
                        .cloned()
                        .collect();
                    compat::save(&tx, b, key, &extra)?;
                    return tx.commit().map_err(write_error);
                }
                if let Some(value @ ("public-read" | "public-read-write" | "authenticated-read")) =
                    acl
                    && policy.is_none()
                {
                    compat::canned(&tx, b, Some(key), value)?;
                    return tx.commit().map_err(write_error);
                }
                tx.execute(
                    "DELETE FROM compat_acl WHERE bucket=? AND key=?",
                    params![b, key],
                )
                .map_err(write_error)?;
            }
        } else if obj.is_none() {
            controls::save(
                &tx,
                b,
                "compat_grants",
                &Vec::<(String, String, String)>::new(),
            )?;
            if acl.is_none()
                && let Some(p) = &policy
            {
                tx.execute(
                    "DELETE FROM bucket_settings WHERE bucket=? AND kind='compat_acl'",
                    [b],
                )
                .map_err(write_error)?;
                compat::bucket_grants(&tx, b, &owner, p)?;
                return tx.commit().map_err(write_error);
            }
            if let Some(value @ ("public-read" | "public-read-write" | "authenticated-read")) = acl
                && policy.is_none()
            {
                compat::canned(&tx, b, None, value)?;
                return tx.commit().map_err(write_error);
            }
            tx.execute(
                "DELETE FROM bucket_settings WHERE bucket=? AND kind='compat_acl'",
                [b],
            )
            .map_err(write_error)?;
        }
    }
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
        &controls::private_acl(&tx)?
            .0
            .id
            .ok_or_else(|| s3_error!(InternalError))?,
    )?;
    tx.commit().map_err(write_error)
}
