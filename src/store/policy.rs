//! Explicit denials narrow the existing bucket roles. No grants or implicit
//! interpretation of unrecognized principals, resources, actions or conditions.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(untagged)]
enum Many<T> {
    List(Vec<T>),
    Single(T),
}
impl<T> Many<T> {
    fn items(&self) -> &[T] {
        match self {
            Self::List(v) => v,
            Self::Single(t) => std::slice::from_ref(t),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    version: String,
    statement: Many<Statement>,
    #[serde(rename = "Id")]
    _id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    #[serde(rename = "Sid")]
    _sid: Option<String>,
    effect: String,
    principal: String,
    action: Many<String>,
    resource: Many<String>,
}

fn parse(b: &str, s: &str) -> S3Result<Document> {
    let doc: Document = serde_json::from_str(s).map_err(|_| s3_error!(MalformedPolicy))?;
    if s.len() > 20480 || doc.version != "2012-10-17" || doc.statement.items().is_empty() {
        return Err(s3_error!(MalformedPolicy));
    }
    let arn = format!("arn:aws:s3:::{b}/");
    for st in doc.statement.items() {
        if st.principal != "*"
            || st.effect != "Deny"
            || st.action.items().is_empty()
            || st.resource.items().is_empty()
            || st.action.items().iter().any(|a| {
                !matches!(
                    a.as_str(),
                    "s3:GetObject"
                        | "s3:GetObjectVersion"
                        | "s3:GetIncompleteUpload"
                        | "s3:ListMultipartUploadParts"
                        | "s3:AbortMultipartUpload"
                        | "s3:GetObjectLegalHold"
                        | "s3:PutObjectLegalHold"
                        | "s3:GetObjectRetention"
                        | "s3:PutObjectRetention"
                        | "s3:BypassGovernanceRetention"
                        | "s3:PutObject"
                        | "s3:DeleteObject"
                        | "s3:DeleteObjectVersion"
                )
            })
        {
            return Err(s3_error!(MalformedPolicy));
        }
        for res in st.resource.items() {
            let key = res
                .strip_prefix(&arn)
                .ok_or_else(|| s3_error!(MalformedPolicy))?;
            if key.is_empty()
                || key.trim_end_matches('*').contains('*')
                || key.ends_with("**")
                || key.contains('?')
                || key.contains("${")
            {
                return Err(s3_error!(MalformedPolicy));
            }
        }
    }
    Ok(doc)
}

pub(super) async fn put(store: &Store, r: S3Request<PutBucketPolicyInput>) -> S3Result<()> {
    verify_xml(&r)?;
    let i = r.input;
    parse(&i.bucket, &i.policy)?;
    store.set_setting(i.bucket, "policy", i.policy).await
}

pub(super) fn check(db: &Connection, b: &str, k: &str, action: &str) -> S3Result<()> {
    if denied(db, b, k, action)? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

pub(super) fn denied(db: &Connection, b: &str, k: &str, action: &str) -> S3Result<bool> {
    let Some(s) = controls::get::<String>(db, b, "policy")? else {
        return Ok(false);
    };
    let doc = parse(b, &s)?;
    let arn = format!("arn:aws:s3:::{b}/{k}");
    Ok(doc.statement.items().iter().any(|st| {
        st.action.items().iter().any(|a| a == action)
            && st
                .resource
                .items()
                .iter()
                .any(|r| match r.strip_suffix('*') {
                    Some(prefix) => arn.starts_with(prefix),
                    None => r == &arn,
                })
    }))
}

pub(super) fn read(db: &Connection, b: &str, k: &str, version: Option<&str>) -> S3Result<()> {
    check(
        db,
        b,
        k,
        if version.is_some() {
            "s3:GetObjectVersion"
        } else {
            "s3:GetObject"
        },
    )
}
