//! Explicit denials narrow the existing bucket roles. The only grant is an
//! unconditional Allow of s3:GetObject for everyone, which opens anonymous GET
//! and HEAD of the matching keys. No implicit interpretation of unrecognized
//! principals, resources, actions or conditions.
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
    principal: serde_json::Value,
    action: Many<String>,
    resource: Many<String>,
    #[serde(default)]
    condition: Condition,
}

#[derive(Default)]
struct Condition(Vec<Predicate>);

#[derive(Clone, Copy, Deserialize, PartialEq)]
enum Operator {
    Bool,
    StringEquals,
    StringNotEquals,
    Null,
    #[serde(rename = "ForAnyValue:StringEquals")]
    AnyEqual,
    #[serde(rename = "ForAnyValue:StringNotEquals")]
    AnyOther,
    #[serde(rename = "ForAllValues:StringEquals")]
    AllEqual,
    #[serde(rename = "ForAllValues:StringNotEquals")]
    AllOther,
}

impl Operator {
    fn set(self) -> bool {
        matches!(
            self,
            Self::AnyEqual | Self::AnyOther | Self::AllEqual | Self::AllOther
        )
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Source {
    Match,
    NoneMatch,
    Creation,
    Encryption,
    Request,
    Existing,
    Bucket,
}

// Only final destination predicates count. Source-copy checks and the
// existence of staged parts cannot satisfy a destination precondition.
#[derive(Clone, Copy, Default)]
pub(super) struct Preconditions {
    staged: bool,
    explicit_aes: bool,
    matching: Option<bool>,
    none_matching: Option<bool>,
}
impl Preconditions {
    pub(super) fn new(
        matching: Option<&ETagCondition>,
        none_matching: Option<&ETagCondition>,
    ) -> Self {
        let wildcard = |value: &ETagCondition| matches!(value, ETagCondition::Any);
        Self {
            staged: false,
            explicit_aes: false,
            matching: matching.map(wildcard),
            none_matching: none_matching.map(wildcard),
        }
    }
    pub(super) fn encryption(mut self, explicit_aes: bool) -> Self {
        self.explicit_aes = explicit_aes;
        self
    }

    pub(super) fn staging() -> Self {
        Self {
            staged: true,
            ..Self::default()
        }
    }
}

struct Predicate {
    op: Operator,
    source: Source,
    key: String,
    values: Many<String>,
}

// Keep duplicate entries visible until we can reject them, including differently
// capitalized spellings of a key under the same operator.
struct Entries<K, V>(Vec<(K, V)>);

impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Deserialize<'de> for Entries<K, V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};
        struct NonEmpty<K, V>(std::marker::PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Visitor<'de> for NonEmpty<K, V> {
            type Value = Entries<K, V>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("nonempty condition object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut entries = vec![];
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                if entries.is_empty() {
                    return Err(M::Error::custom("empty condition"));
                }
                Ok(Entries(entries))
            }
        }
        deserializer.deserialize_map(NonEmpty(std::marker::PhantomData))
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let operators =
            Entries::<Operator, Entries<String, Many<String>>>::deserialize(deserializer)?;
        let mut result = Self::default();
        for (op, keys) in operators.0 {
            if result.0.iter().any(|r| r.op == op) {
                return Err(D::Error::custom("duplicate operator"));
            }
            for (name, values) in keys.0 {
                let precondition = match name.as_str() {
                    "s3:if-match" => Some(Source::Match),
                    "s3:if-none-match" => Some(Source::NoneMatch),
                    "s3:ObjectCreationOperation" => Some(Source::Creation),
                    "s3:x-amz-server-side-encryption" => Some(Source::Encryption),
                    _ => None,
                };
                if let Some(source) = precondition {
                    let valid = match (source, op, &values) {
                        (Source::Creation, Operator::Bool, Many::Single(v))
                        | (
                            Source::Match | Source::NoneMatch | Source::Encryption,
                            Operator::Null,
                            Many::Single(v),
                        ) => v == "true" || v == "false",
                        (
                            Source::Match | Source::NoneMatch,
                            Operator::StringEquals | Operator::StringNotEquals,
                            Many::Single(v),
                        ) => v == "*",
                        (
                            Source::Encryption,
                            Operator::StringEquals | Operator::StringNotEquals,
                            Many::Single(v),
                        ) => v == "AES256",
                        _ => false,
                    };
                    if !valid || result.0.iter().any(|r| r.op == op && r.source == source) {
                        return Err(D::Error::custom("invalid request precondition"));
                    }
                    result.0.push(Predicate {
                        op,
                        source,
                        key: name,
                        values,
                    });
                    continue;
                }
                if op == Operator::Bool {
                    return Err(D::Error::custom("unsupported boolean condition"));
                }
                let (source, key) = if op.set() {
                    if name != "s3:RequestObjectTagKeys" {
                        return Err(D::Error::custom("unsupported set condition"));
                    }
                    (Source::Request, name.as_str())
                } else if let Some(k) = name.strip_prefix("s3:RequestObjectTag/") {
                    (Source::Request, k)
                } else if let Some(k) = name.strip_prefix("s3:ExistingObjectTag/") {
                    (Source::Existing, k)
                } else if let Some(k) = name.strip_prefix("s3:BucketTag/") {
                    (Source::Bucket, k)
                } else {
                    return Err(D::Error::custom("unsupported tag condition"));
                };
                if !key.is_ascii()
                    || result.0.iter().any(|r| {
                        r.op == op && r.source == source && r.key.eq_ignore_ascii_case(key)
                    })
                    || values.items().is_empty()
                    || (op == Operator::Null
                        && !matches!(&values, Many::Single(v) if v == "true" || v == "false"))
                    || values.items().iter().any(|v| {
                        tags::validate(
                            &[Tag {
                                key: Some(if op.set() { v.clone() } else { key.to_owned() }),
                                value: Some(if op.set() { String::new() } else { v.clone() }),
                            }],
                            1,
                        )
                        .is_err()
                    })
                {
                    return Err(D::Error::custom("invalid tag condition"));
                }
                result.0.push(Predicate {
                    op,
                    source,
                    key: key.to_owned(),
                    values,
                });
            }
        }
        Ok(result)
    }
}

impl Condition {
    fn supports(&self, action: &str) -> bool {
        self.0.iter().all(|r| {
            if r.source == Source::Match {
                matches!(action, "s3:PutObject" | "s3:DeleteObject")
            } else if matches!(
                r.source,
                Source::NoneMatch | Source::Creation | Source::Encryption
            ) {
                action == "s3:PutObject"
            } else if r.source == Source::Bucket {
                true
            } else if r.source == Source::Request {
                matches!(
                    action,
                    "s3:PutObject" | "s3:PutObjectTagging" | "s3:PutObjectVersionTagging"
                )
            } else {
                matches!(action, "s3:GetObject" | "s3:GetObjectVersion")
            }
        })
    }

    fn denies(&self, object: &[Tag], bucket: &[Tag], request: Preconditions) -> bool {
        let mut deny = true;
        for rule in &self.0 {
            if rule.source == Source::Encryption {
                // Only a signed AES256 request can set this bit. Automatic
                // encryption does not satisfy a header requirement.
                deny &= match rule.op {
                    Operator::Null => request.explicit_aes == (rule.values.items()[0] == "false"),
                    Operator::StringEquals => request.explicit_aes,
                    Operator::StringNotEquals => !request.explicit_aes,
                    _ => return true,
                };
                continue;
            }
            if rule.source == Source::Creation {
                deny &= request.staged == (rule.values.items()[0] == "false");
                continue;
            }
            if matches!(rule.source, Source::Match | Source::NoneMatch) {
                let header = if rule.source == Source::Match {
                    request.matching
                } else {
                    request.none_matching
                };
                deny &= match rule.op {
                    Operator::Null => header.is_none() == (rule.values.items()[0] == "true"),
                    Operator::StringEquals => header == Some(true),
                    Operator::StringNotEquals => header != Some(true),
                    _ => return true,
                };
                continue;
            }
            let tags = if rule.source == Source::Bucket {
                bucket
            } else {
                object
            };
            if rule.op.set() {
                let equal = matches!(rule.op, Operator::AnyEqual | Operator::AllEqual);
                let compare = |tag: &Tag| {
                    tag.key
                        .as_ref()
                        .is_some_and(|k| rule.values.items().contains(k))
                        == equal
                };
                deny &= if matches!(rule.op, Operator::AnyEqual | Operator::AnyOther) {
                    tags.iter().any(compare)
                } else {
                    tags.iter().all(compare)
                };
                continue;
            }
            let mut matching = tags.iter().filter(|tag| {
                tag.key
                    .as_ref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(&rule.key))
            });
            let value = matching.next().and_then(|tag| tag.value.as_ref());
            // A second spelling is ambiguous even when another condition is false.
            if matching.next().is_some() {
                return true;
            }
            let matches = value.is_some_and(|v| rule.values.items().contains(v));
            deny &= match rule.op {
                Operator::StringEquals => matches,
                Operator::StringNotEquals => !matches,
                Operator::Null => value.is_none() == (rule.values.items()[0] == "true"),
                _ => return true,
            };
        }
        deny
    }
}

fn parse(b: &str, s: &str) -> S3Result<Document> {
    if s.len() > 20480 {
        return Err(s3_error!(MalformedPolicy));
    }
    let doc: Document = serde_json::from_str(s).map_err(|_| s3_error!(MalformedPolicy))?;
    if doc.version != "2012-10-17" || doc.statement.items().is_empty() {
        return Err(s3_error!(MalformedPolicy));
    }
    let arn = format!("arn:aws:s3:::{b}/");
    for st in doc.statement.items() {
        if st.action.items().iter().any(|a| !st.condition.supports(a)) {
            return Err(s3_error!(MalformedPolicy));
        }
        let everyone = st.principal == "*"
            || st.principal == serde_json::json!({"AWS": "*"})
            || st.principal == serde_json::json!({"AWS": ["*"]});
        let grant = st.effect == "Allow";
        if grant
            && (st.action.items().iter().any(|a| a != "s3:GetObject") || !st.condition.0.is_empty())
        {
            return Err(s3_error!(MalformedPolicy));
        }
        if !everyone
            || !(grant || st.effect == "Deny")
            || st.action.items().is_empty()
            || st.resource.items().is_empty()
            || st.action.items().iter().any(|a| {
                !matches!(
                    a.as_str(),
                    "s3:GetObject"
                        | "s3:GetObjectVersion"
                        | "s3:GetObjectTagging"
                        | "s3:GetObjectVersionTagging"
                        | "s3:PutObjectTagging"
                        | "s3:PutObjectVersionTagging"
                        | "s3:DeleteObjectTagging"
                        | "s3:DeleteObjectVersionTagging"
                        | "s3:GetIncompleteUpload"
                        | "s3:ListMultipartUploadParts"
                        | "s3:AbortMultipartUpload"
                        | "s3:GetObjectLegalHold"
                        | "s3:PutObjectLegalHold"
                        | "s3:GetObjectRetention"
                        | "s3:PutObjectRetention"
                        | "s3:BypassGovernanceRetention"
                        | "s3:PutObject"
                        | "s3:UpdateObjectEncryption"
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

pub(super) fn uses_bucket_tags(b: &str, policy: &str) -> S3Result<bool> {
    if compat::extra(b, policy).is_some() {
        return Ok(false);
    }
    let doc = parse(b, policy)?;
    Ok(doc.statement.items().iter().any(|st| {
        st.condition
            .0
            .iter()
            .any(|rule| rule.source == Source::Bucket)
    }))
}

pub(super) fn grants_read(bucket: &str, policy: &str) -> S3Result<bool> {
    if let Some(grant) = compat::extra(bucket, policy) {
        return Ok(matches!(
            grant,
            compat::Extra::All | compat::Extra::List(true) | compat::Extra::Tagging(..)
        ));
    }
    Ok(parse(bucket, policy)?
        .statement
        .items()
        .iter()
        .any(|st| st.effect == "Allow"))
}

pub(super) async fn put(store: &Store, r: S3Request<PutBucketPolicyInput>) -> S3Result<()> {
    verify_xml(&r)?;
    let i = r.input;
    let block_owner = i.confirm_remove_self_bucket_access == Some(true)
        && matches!(
            compat::extra(&i.bucket, &i.policy),
            Some(compat::Extra::AdminOnly)
        );
    let requires_abac = uses_bucket_tags(&i.bucket, &i.policy)?;
    let grants = grants_read(&i.bucket, &i.policy)?;
    store
        .run(move |db| {
            let tx = versions::begin(db)?;
            bucket(&tx, &i.bucket)?;
            if requires_abac && controls::abac_tags(&tx, &i.bucket)?.is_none() {
                return Err(s3_error!(InvalidRequest));
            }
            // As in S3, BlockPublicPolicy refuses a policy that grants public access.
            if grants
                && controls::get::<PublicAccessBlockConfiguration>(&tx, &i.bucket, "public")?
                    .is_some_and(|c| c.block_public_policy == Some(true))
            {
                return Err(s3_error!(AccessDenied));
            }
            management(&tx, &i.bucket)?;
            if block_owner {
                controls::save(&tx, &i.bucket, "policy_owner_denied", &true)?;
            }
            controls::save(&tx, &i.bucket, "policy", &i.policy)?;
            tx.commit().map_err(write_error)
        })
        .await
}

/// Anonymous GET and HEAD need an Allow of s3:GetObject on the key and no Deny.
pub(super) fn public(db: &Connection, b: &str, k: &str, access: Option<&str>) -> S3Result<bool> {
    if compat::delegated(db, b, Some(k), access, "READ")?
        || compat::allows(db, b, Some(k), false, None)?
    {
        return Ok(!denied(db, b, k, "s3:GetObject")?);
    }
    let Some(s) = controls::get::<String>(db, b, "policy")? else {
        return Ok(false);
    };
    let block = controls::get::<PublicAccessBlockConfiguration>(db, b, "public")?;
    if block.is_some_and(|c| c.restrict_public_buckets == Some(true)) {
        return Ok(false);
    }
    if compat::extra(b, &s).is_some() {
        return Ok(false);
    }
    Ok(allows_read(b, k, &s)? && !denied(db, b, k, "s3:GetObject")?)
}

/// Whether a statement opens a key to everyone. A Deny is judged separately.
pub(super) fn allows_read(b: &str, k: &str, policy: &str) -> S3Result<bool> {
    let arn = format!("arn:aws:s3:::{b}/{k}");
    Ok(parse(b, policy)?.statement.items().iter().any(|st| {
        st.effect == "Allow"
            && st.action.items().iter().any(|a| a == "s3:GetObject")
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

pub(super) fn check(db: &Connection, b: &str, k: &str, action: &str) -> S3Result<()> {
    if denied(db, b, k, action)? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

pub(super) fn denied(db: &Connection, b: &str, k: &str, action: &str) -> S3Result<bool> {
    denied_with(db, b, k, action, Preconditions::default(), || {
        Err(s3_error!(AccessDenied))
    })
}

fn denied_with(
    db: &Connection,
    b: &str,
    k: &str,
    action: &str,
    request: Preconditions,
    load: impl Fn() -> S3Result<TagSet>,
) -> S3Result<bool> {
    let Some(s) = controls::get::<String>(db, b, "policy")? else {
        return Ok(false);
    };
    if compat::extra(b, &s).is_some() {
        return Ok(false);
    }
    let doc = parse(b, &s)?;
    let arn = format!("arn:aws:s3:::{b}/{k}");
    let mut tags = None;
    let mut bucket_tags = None;
    for st in doc.statement.items() {
        if st.effect != "Deny"
            || !st.action.items().iter().any(|a| a == action)
            || !st
                .resource
                .items()
                .iter()
                .any(|r| match r.strip_suffix('*') {
                    Some(prefix) => arn.starts_with(prefix),
                    None => r == &arn,
                })
        {
            continue;
        }
        if st.condition.0.is_empty() {
            return Ok(true);
        }
        if bucket_tags.is_none()
            && st
                .condition
                .0
                .iter()
                .any(|rule| rule.source == Source::Bucket)
        {
            bucket_tags = Some(controls::abac_tags(db, b)?.ok_or_else(|| s3_error!(AccessDenied))?);
        }
        if tags.is_none()
            && st
                .condition
                .0
                .iter()
                .any(|rule| matches!(rule.source, Source::Request | Source::Existing))
        {
            let loaded = load()?;
            tags::validate(&loaded, 10).map_err(|_| s3_error!(AccessDenied))?;
            tags = Some(loaded);
        }
        if st.condition.denies(
            tags.as_deref().unwrap_or_default(),
            bucket_tags.as_deref().unwrap_or_default(),
            request,
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn write(
    db: &Connection,
    b: &str,
    k: &str,
    action: &str,
    tags: &TagSet,
) -> S3Result<()> {
    evaluate(db, b, k, action, tags, Preconditions::default())
}

pub(super) fn put_object(
    db: &Connection,
    b: &str,
    k: &str,
    tags: &TagSet,
    request: Preconditions,
) -> S3Result<()> {
    sealed_parts::kms::reject(db, b, Some(k))?;
    evaluate(db, b, k, "s3:PutObject", tags, request)
}

pub(super) fn delete_object(
    db: &Connection,
    b: &str,
    k: &str,
    matching: Option<&ETagCondition>,
) -> S3Result<()> {
    if denied_with(
        db,
        b,
        k,
        "s3:DeleteObject",
        Preconditions::new(matching, None),
        || Err(s3_error!(AccessDenied)),
    )? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

fn evaluate(
    db: &Connection,
    b: &str,
    k: &str,
    action: &str,
    tags: &TagSet,
    request: Preconditions,
) -> S3Result<()> {
    if denied_with(db, b, k, action, request, || Ok(tags.clone()))? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

fn check_read(
    db: &Connection,
    b: &str,
    k: &str,
    versioned: bool,
    load: impl Fn() -> S3Result<TagSet>,
) -> S3Result<()> {
    let action = if versioned {
        "s3:GetObjectVersion"
    } else {
        "s3:GetObject"
    };
    if denied_with(db, b, k, action, Preconditions::default(), load)? {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

pub(super) fn read(db: &Connection, b: &str, k: &str, version: Option<&str>) -> S3Result<()> {
    check_read(db, b, k, version.is_some(), || {
        let seq = versions::resolve(db, b, k, version)?.map(|v| v.seq);
        tags::load(db, b, k, seq)
    })
}

pub(super) fn staged_read(
    db: &Connection,
    b: &str,
    k: &str,
    versioned: bool,
    upload: &str,
) -> S3Result<()> {
    check_read(db, b, k, versioned, || tags::staged(db, upload))
}

// Stripe evaluates this subset in the same catalog revision as each operation.
// Only bucket tag conditions and supported actions may be installed.
pub(super) fn stripe_policy(
    b: &str,
    s: &str,
    access: Option<(&str, &str)>,
    tags: Option<&[Tag]>,
) -> S3Result<()> {
    let doc = parse(b, s)?;
    for st in doc.statement.items() {
        // Signed requests need no grant. Unsigned ones ask for it by name.
        if st.effect == "Allow" {
            continue;
        }
        if st.condition.0.iter().any(|p| p.source != Source::Bucket)
            || st.action.items().iter().any(|a| {
                !matches!(
                    a.as_str(),
                    "s3:GetObject"
                        | "s3:GetObjectVersion"
                        | "s3:PutObject"
                        | "s3:UpdateObjectEncryption"
                        | "s3:DeleteObject"
                        | "s3:DeleteObjectVersion"
                        | "s3:GetObjectTagging"
                        | "s3:GetObjectVersionTagging"
                        | "s3:PutObjectTagging"
                        | "s3:PutObjectVersionTagging"
                        | "s3:DeleteObjectTagging"
                        | "s3:DeleteObjectVersionTagging"
                        | "s3:GetObjectRetention"
                        | "s3:PutObjectRetention"
                        | "s3:BypassGovernanceRetention"
                        | "s3:GetObjectLegalHold"
                        | "s3:PutObjectLegalHold"
                        | "s3:AbortMultipartUpload"
                        | "s3:ListMultipartUploadParts"
                )
            })
        {
            return Err(s3_error!(MalformedPolicy));
        }
        if !st.condition.0.is_empty() && tags.is_none() {
            return Err(s3_error!(InvalidRequest));
        }
        if let Some((k, action)) = access
            && st
                .condition
                .denies(&[], tags.unwrap_or_default(), Preconditions::default())
            && st.action.items().iter().any(|a| a == action)
        {
            let arn = format!("arn:aws:s3:::{b}/{k}");
            if st
                .resource
                .items()
                .iter()
                .any(|r| match r.strip_suffix('*') {
                    Some(prefix) => arn.starts_with(prefix),
                    None => r == &arn,
                })
            {
                return Err(s3_error!(AccessDenied));
            }
        }
    }
    Ok(())
}

pub(super) fn management(db: &Connection, b: &str) -> S3Result<()> {
    if controls::get::<bool>(db, b, "policy_owner_denied")? == Some(true) {
        return Err(s3_error!(AccessDenied));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOW: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
        "Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/public/*"}]}"#;

    #[test]
    fn fuzz_bucket_policies() {
        let deny = r#"{"Version":"2012-10-17","Statement":[{"Sid":"x","Effect":"Deny","Principal":{"AWS":["*"]},
            "Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::b/*","arn:aws:s3:::b"],
            "Condition":{"StringEquals":{"s3:ExistingObjectTag/team":"a"},"Null":{"aws:SecureTransport":"true"}}}]}"#;
        let seeds: &[&[u8]] = &[ALLOW.as_bytes(), deny.as_bytes()];
        let dictionary: &[&[u8]] = &[
            b"{",
            b"}",
            b"[",
            b"]",
            b"\"",
            b":",
            b",",
            b"*",
            b"?",
            b"arn:aws:s3:::",
            b"\"Condition\":",
            b"\"NotAction\":",
            b"\\u0000",
            b"1e999",
            b"null",
        ];
        crate::fuzzing::run("bucket-policy", 8, 20_000, seeds, dictionary, |data| {
            let _ = parse("b", &String::from_utf8_lossy(data));
        });
    }

    #[test]
    fn both_engines_accept_only_a_public_read_grant() {
        assert!(parse("b", ALLOW).is_ok());
        assert!(stripe_policy("b", ALLOW, None, None).is_ok());
        assert!(allows_read("b", "public/x", ALLOW).unwrap());
        assert!(!allows_read("b", "private/x", ALLOW).unwrap());
        // The grant says nothing about signed requests, and a Deny still counts.
        let deny = ALLOW.replace("Allow", "Deny");
        let get = Some(("public/x", "s3:GetObject"));
        assert!(stripe_policy("b", ALLOW, get, None).is_ok());
        assert!(stripe_policy("b", &deny, get, None).is_err());
        assert!(!allows_read("b", "public/x", &deny).unwrap());
        let write = ALLOW.replace("s3:GetObject", "s3:PutObject");
        assert!(parse("b", &write).is_err());
        let named = ALLOW.replace(
            r#""Principal":"*""#,
            r#""Principal":{"AWS":"arn:aws:iam::1:root"}"#,
        );
        assert!(parse("b", &named).is_err());
    }
}
