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
    #[serde(default)]
    condition: Condition,
}

#[derive(Default)]
struct Condition(Vec<TagMatch>);

#[derive(Clone, Copy, Deserialize, PartialEq)]
enum Operator {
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

struct TagMatch {
    op: Operator,
    request: bool,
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
                let (request, key) = if op.set() {
                    if name != "s3:RequestObjectTagKeys" {
                        return Err(D::Error::custom("unsupported set condition"));
                    }
                    (true, name.as_str())
                } else if let Some(k) = name.strip_prefix("s3:RequestObjectTag/") {
                    (true, k)
                } else if let Some(k) = name.strip_prefix("s3:ExistingObjectTag/") {
                    (false, k)
                } else {
                    return Err(D::Error::custom("unsupported tag condition"));
                };
                if !key.is_ascii()
                    || result
                        .0
                        .iter()
                        .any(|r| r.op == op && r.key.eq_ignore_ascii_case(key))
                    || values.items().is_empty()
                    || (op == Operator::Null
                        && !matches!(&values, Many::Single(v) if v == "true" || v == "false"))
                    || values.items().iter().any(|v| {
                        tags::validate(
                            &vec![Tag {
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
                result.0.push(TagMatch {
                    op,
                    request,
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
            if r.request {
                matches!(
                    action,
                    "s3:PutObject" | "s3:PutObjectTagging" | "s3:PutObjectVersionTagging"
                )
            } else {
                matches!(action, "s3:GetObject" | "s3:GetObjectVersion")
            }
        })
    }

    fn denies(&self, tags: &TagSet) -> bool {
        let mut deny = true;
        for rule in &self.0 {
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
        if st.principal != "*"
            || st.effect != "Deny"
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
    denied_with(db, b, k, action, || Err(s3_error!(AccessDenied)))
}

fn denied_with(
    db: &Connection,
    b: &str,
    k: &str,
    action: &str,
    load: impl Fn() -> S3Result<TagSet>,
) -> S3Result<bool> {
    let Some(s) = controls::get::<String>(db, b, "policy")? else {
        return Ok(false);
    };
    let doc = parse(b, &s)?;
    let arn = format!("arn:aws:s3:::{b}/{k}");
    let mut tags = None;
    for st in doc.statement.items() {
        if !st.action.items().iter().any(|a| a == action)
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
        if tags.is_none() {
            let loaded = load()?;
            tags::validate(&loaded, 10).map_err(|_| s3_error!(AccessDenied))?;
            tags = Some(loaded);
        }
        if tags.as_ref().is_some_and(|set| st.condition.denies(set)) {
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
    if denied_with(db, b, k, action, || Ok(tags.clone()))? {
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
    if denied_with(db, b, k, action, load)? {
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
