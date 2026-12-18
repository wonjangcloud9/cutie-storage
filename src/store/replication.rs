//! One prefix route consumed by a separately credentialed replay worker.
//! A bucket ARN never selects a network endpoint or acquires credentials.
use super::*;

const KIND: &str = "replication";

fn valid_role(arn: &str) -> bool {
    let Some((account, name)) = arn
        .strip_prefix("arn:aws:iam::")
        .and_then(|s| s.split_once(":role/"))
    else {
        return false;
    };
    account.len() == 12
        && account.bytes().all(|c| c.is_ascii_digit())
        && (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_+=,.@-".contains(&c))
}

pub(super) fn validate(c: &ReplicationConfiguration) -> S3Result<()> {
    let [rule] = c.rules.as_slice() else {
        return Err(s3_error!(InvalidArgument));
    };
    let destination = &rule.destination;
    if !valid_role(&c.role)
        || !matches!(rule.status.as_str(), "Enabled" | "Disabled")
        || rule
            .id
            .as_deref()
            .is_some_and(|v| v.is_empty() || v.len() > 255 || v.chars().any(char::is_control))
        || !destination
            .bucket
            .strip_prefix("arn:aws:s3:::")
            .is_some_and(s3s::path::check_bucket_name)
    {
        return Err(s3_error!(InvalidArgument));
    }
    if destination
        != &(Destination {
            bucket: destination.bucket.clone(),
            ..Default::default()
        })
        || rule.existing_object_replication.is_some()
        || rule.source_selection_criteria.is_some()
    {
        return Err(s3_error!(NotImplemented));
    }
    let prefix = match (
        &rule.prefix,
        &rule.filter,
        rule.priority,
        &rule.delete_marker_replication,
    ) {
        (Some(prefix), None, None, None) => prefix,
        (None, Some(filter), Some(priority), Some(markers))
            if priority >= 0
                && filter.and.is_none()
                && filter.tag.is_none()
                && markers
                    .status
                    .as_ref()
                    .is_some_and(|s| s.as_str() == "Enabled") =>
        {
            filter
                .prefix
                .as_ref()
                .ok_or_else(|| s3_error!(InvalidArgument))?
        }
        _ => return Err(s3_error!(InvalidArgument)),
    };
    if prefix.len() > 1024 || prefix.chars().any(char::is_control) {
        return Err(s3_error!(InvalidArgument));
    }
    Ok(())
}

fn read(db: &Connection, b: &str) -> S3Result<Option<ReplicationConfiguration>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT value FROM bucket_settings WHERE bucket=? AND kind='replication'",
            [b],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let c: ReplicationConfiguration = serde_json::from_str(&raw).map_err(internal)?;
    if !versions::enabled(db, b)?
        || validate(&c).is_err()
        || serde_json::to_string(&c).map_err(internal)? != raw
    {
        return Err(s3_error!(InternalError));
    }
    Ok(Some(c))
}

pub(super) fn valid(db: &Connection, b: &str) -> bool {
    read(db, b).is_ok()
}

pub(super) fn get(db: &Connection, b: &str) -> S3Result<GetBucketReplicationOutput> {
    bucket(db, b)?;
    let c = read(db, b)?.ok_or_else(|| s3_error!(ReplicationConfigurationNotFoundError))?;
    Ok(GetBucketReplicationOutput {
        replication_configuration: Some(c),
    })
}

pub(super) fn put(db: &mut Connection, i: PutBucketReplicationInput) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, &i.bucket)?;
    if !versions::enabled(&tx, &i.bucket)? {
        return Err(s3_error!(InvalidRequest));
    }
    if i.token.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    validate(&i.replication_configuration)?;
    controls::save(&tx, &i.bucket, KIND, &i.replication_configuration)?;
    tx.commit().map_err(write_error)
}

pub(super) fn delete(db: &mut Connection, b: &str) -> S3Result<()> {
    let tx = versions::begin(db)?;
    bucket(&tx, b)?;
    tx.execute(
        "DELETE FROM bucket_settings WHERE bucket=? AND kind='replication'",
        [b],
    )
    .map_err(write_error)?;
    tx.commit().map_err(write_error)
}
