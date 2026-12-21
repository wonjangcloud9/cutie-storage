//! Never let a skipped field turn a malformed retention request into removal.
use super::*;
use quick_xml::events::Event;
use std::collections::HashSet;

// These SDK operations do not require Content-MD5. For unsigned payloads
// require an authenticated TLS administrator, never a forwarded presigned URL.
pub(super) fn verify_optional_checksum<T>(request: &S3Request<T>) -> S3Result<()> {
    let tls_admin = matches!(
        request.extensions.get::<crate::security::Principal>(),
        Some(crate::security::Principal::Admin)
    ) && request.headers.contains_key("authorization");
    verify_configuration(request, Some(tls_admin))?;
    Ok(())
}

pub(super) fn verify<T>(request: &S3Request<T>, root: &str) -> S3Result<()> {
    if matches!(
        root,
        "InventoryConfiguration"
            | "AccelerateConfiguration"
            | "MetadataConfiguration"
            | "MetadataTableConfiguration"
            | "AnnotationTableConfiguration"
            | "JournalTableConfiguration"
            | "InventoryTableConfiguration"
            | "MetricsConfiguration"
            | "IntelligentTieringConfiguration"
            | "RestoreRequest"
            | "ObjectEncryption"
            | "AnalyticsConfiguration"
            | "AbacStatus"
            | "ReplicationConfiguration"
    ) {
        verify_optional_checksum(request)?;
    } else {
        verify_xml(request)?;
    }
    let xml = &request
        .extensions
        .get::<XmlBody>()
        .ok_or_else(|| s3_error!(InvalidRequest))?
        .0;
    let mut reader = quick_xml::Reader::from_reader(xml.as_ref());
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<String> = Vec::new();
    // OptionalFields and opt-in ACL grants repeat. Prefix has separate source and destination parents.
    let mut seen = HashSet::new();
    let multiple = root == "AccessControlPolicy" && compat::public_enabled();
    loop {
        match reader.read_event().map_err(|_| s3_error!(MalformedXML))? {
            Event::Start(node) => {
                let tag = node.name();
                let name = tag.as_ref();
                let parent = stack.last().map(String::as_str).unwrap_or("");
                let valid = match (parent, name) {
                    ("", n) => n == root && seen.is_empty(),
                    ("Owner" | "Grantee", "DisplayName") | ("Grantee", "URI" | "EmailAddress")
                        if multiple =>
                    {
                        true
                    }
                    _ if root == "AccessControlPolicy" => matches!(
                        (parent, name),
                        ("AccessControlPolicy", "Owner" | "AccessControlList")
                            | ("Owner" | "Grantee", "ID")
                            | ("AccessControlList", "Grant")
                            | ("Grant", "Grantee" | "Permission")
                    ),
                    _ if root == "RestoreRequest" => {
                        (minio_compat() || external_tier::enabled())
                            && parent == "RestoreRequest"
                            && name == "Days"
                    }
                    _ if root == "IntelligentTieringConfiguration" => matches!(
                        (parent, name),
                        (
                            "IntelligentTieringConfiguration",
                            "Id" | "Status" | "Tiering"
                        ) | ("Tiering", "Days" | "AccessTier")
                    ),
                    _ if root == "WebsiteConfiguration" => matches!(
                        (parent, name),
                        ("WebsiteConfiguration", "IndexDocument") | ("IndexDocument", "Suffix")
                    ),
                    _ if root == "ReplicationConfiguration" => matches!(
                        (parent, name),
                        ("ReplicationConfiguration", "Role" | "Rule")
                            | (
                                "Rule",
                                "ID" | "Status"
                                    | "Destination"
                                    | "Prefix"
                                    | "Filter"
                                    | "Priority"
                                    | "DeleteMarkerReplication"
                            )
                            | ("Destination", "Bucket")
                            | ("Filter", "Prefix")
                            | ("DeleteMarkerReplication", "Status")
                    ),
                    (
                        "InventoryConfiguration",
                        "Id"
                        | "IsEnabled"
                        | "IncludedObjectVersions"
                        | "Schedule"
                        | "OptionalFields"
                        | "Filter"
                        | "Destination",
                    )
                    | ("AccelerateConfiguration", "Status")
                    | ("RequestPaymentConfiguration", "Payer")
                    | ("DefaultStorageClassConfiguration", "DefaultStorageClass")
                    | ("AnalyticsConfiguration", "Id" | "Filter" | "StorageClassAnalysis")
                    | ("ObjectEncryption", "SSE-KMS")
                    | ("SSE-KMS", "KMSKeyArn" | "BucketKeyEnabled")
                    | ("StorageClassAnalysis", "DataExport")
                    | ("DataExport", "Destination" | "OutputSchemaVersion")
                    | (
                        "MetadataConfiguration",
                        "JournalTableConfiguration"
                        | "InventoryTableConfiguration"
                        | "AnnotationTableConfiguration",
                    )
                    | ("JournalTableConfiguration", "RecordExpiration")
                    | ("RecordExpiration", "Expiration" | "Days")
                    | (
                        "InventoryTableConfiguration" | "AnnotationTableConfiguration",
                        "ConfigurationState",
                    )
                    | ("MetadataTableConfiguration", "S3TablesDestination")
                    | ("S3TablesDestination", "TableBucketArn" | "TableName")
                    | ("MetricsConfiguration", "Id" | "Filter")
                    | ("Schedule", "Frequency")
                    | ("OptionalFields", "Field")
                    | ("Filter", "Prefix")
                    | ("Destination", "S3BucketDestination")
                    | ("S3BucketDestination", "Bucket" | "Format" | "Prefix")
                    | ("ObjectLockConfiguration", "ObjectLockEnabled" | "Rule") => true,
                    ("ServerSideEncryptionConfiguration", "Rule")
                    | (
                        "Rule",
                        "ApplyServerSideEncryptionByDefault"
                        | "BucketKeyEnabled"
                        | "BlockedEncryptionTypes",
                    ) if root == "ServerSideEncryptionConfiguration" => true,
                    ("ApplyServerSideEncryptionByDefault", "SSEAlgorithm" | "KMSMasterKeyID")
                    | ("BlockedEncryptionTypes", "EncryptionType")
                        if root == "ServerSideEncryptionConfiguration" =>
                    {
                        true
                    }
                    ("Rule", "DefaultRetention") if root == "ObjectLockConfiguration" => true,
                    ("DefaultRetention", "Days" | "Years" | "Mode")
                    | ("LegalHold" | "AbacStatus", "Status")
                    | ("Retention", "Mode" | "RetainUntilDate")
                    | ("VersioningConfiguration", "Status" | "MfaDelete" | "MFADelete") => true,
                    _ => false,
                };
                if multiple && name == "Grant" && parent == "AccessControlList" {
                    seen.retain(|(p, n): &(String, String)| {
                        p != "Grant" && p != "Grantee" && n != "Grant"
                    });
                }
                if !valid || (name != "Field" && !seen.insert((parent.to_owned(), name.to_owned())))
                {
                    return Err(s3_error!(MalformedXML));
                }
                stack.push(name.to_owned());
            }
            Event::End(_) => {
                stack.pop().ok_or_else(|| s3_error!(MalformedXML))?;
            }
            Event::Eof if stack.is_empty() && !seen.is_empty() => return Ok(()),
            Event::Decl(_) | Event::Comment(_) => (),
            Event::GeneralRef(_) if stack.last().is_some_and(|v| v == "Prefix") => (),
            Event::Text(t)
                if t.as_ref().trim().is_empty()
                    || matches!(
                        stack.last().map(String::as_str),
                        Some(
                            "SSEAlgorithm"
                                | "AccessTier"
                                | "Permission"
                                | "DisplayName"
                                | "URI"
                                | "EmailAddress"
                                | "Suffix"
                                | "Payer"
                                | "DefaultStorageClass"
                                | "KMSKeyArn"
                                | "KMSMasterKeyID"
                                | "BucketKeyEnabled"
                                | "EncryptionType"
                                | "Id"
                                | "ID"
                                | "Role"
                                | "Priority"
                                | "Bucket"
                                | "Prefix"
                                | "Format"
                                | "Field"
                                | "IsEnabled"
                                | "Frequency"
                                | "OutputSchemaVersion"
                                | "TableBucketArn"
                                | "TableName"
                                | "Expiration"
                                | "ConfigurationState"
                                | "IncludedObjectVersions"
                                | "Status"
                                | "ObjectLockEnabled"
                                | "Mode"
                                | "Days"
                                | "Years"
                                | "RetainUntilDate"
                                | "MfaDelete"
                                | "MFADelete"
                        )
                    ) => {}
            _ => return Err(s3_error!(MalformedXML)),
        }
    }
}
