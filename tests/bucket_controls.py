"""Exercise private bucket controls, migration and real S3 client behavior."""
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile
import time

import boto3
from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server


def reject(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"expected {code}")


bucket = dict(Bucket="finance")
obj = dict(**bucket, Key="records/2026")
other = dict(**bucket, Key="outside")
tags = dict(TagSet=[dict(Key=f"team{i}", Value="문서") for i in range(50)])
public = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
owner = dict(Rules=[dict(ObjectOwnership="BucketOwnerEnforced")])
statement = dict(Effect="Deny", Principal="*", Action=["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObject"],
                 Resource="arn:aws:s3:::finance/records/*")
policy = dict(Version="2012-10-17", Statement=[statement])
attrs = ["ETag", "ObjectSize", "Checksum", "ObjectParts", "StorageClass"]


def no_settings(s3):
    reject("NoSuchTagSet", s3.get_bucket_tagging, **bucket)
    reject("NoSuchPublicAccessBlockConfiguration", s3.get_public_access_block, **bucket)
    reject("OwnershipControlsNotFoundError", s3.get_bucket_ownership_controls, **bucket)
    reject("NoSuchBucketPolicy", s3.get_bucket_policy, **bucket)
    reject("NoSuchLifecycleConfiguration", s3.get_bucket_lifecycle_configuration, **bucket)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root, Path(os.getenv("CUTIE_PRE_CONTROLS_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket)
        put = s3.put_object(**obj, Body=b"old")
    with start(root) as (s3, _, _):
        no_settings(s3)
        s3.put_bucket_tagging(**bucket, Tagging=tags)
        reject("InvalidTag", s3.put_bucket_tagging, **bucket, Tagging=dict(TagSet=tags["TagSet"]*2))
        reject("BadDigest", s3.put_bucket_tagging, **bucket, Tagging=tags, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        reject("BadDigest", s3.put_bucket_abac, **bucket, AbacStatus={"Status":"Enabled"},
               ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        reject("InvalidArgument", s3.put_bucket_abac, **bucket, AbacStatus={"Status":"Other"})
        assert s3.get_bucket_abac(**bucket)["AbacStatus"]["Status"] == "Disabled"
        s3.put_bucket_abac(**bucket, AbacStatus={"Status":"Enabled"})
        assert s3.get_bucket_abac(**bucket)["AbacStatus"]["Status"] == "Enabled"
        assert s3.get_bucket_tagging(**bucket)["TagSet"] == tags["TagSet"]
        reject("InvalidRequest", s3.delete_bucket_tagging, **bucket)
        reject("InvalidRequest", s3.put_bucket_tagging, **bucket, Tagging=tags)
        rule = dict(statement, Condition={"StringEquals":{"s3:BucketTag/team0":"문서"}})
        s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(policy, Statement=[rule])))
        reject("AccessDenied", s3.delete_object, **obj)
        reject("InvalidRequest", s3.put_bucket_abac, **bucket, AbacStatus={"Status":"Disabled"})
        s3.delete_bucket_policy(**bucket)
        s3.put_bucket_abac(**bucket, AbacStatus={"Status":"Disabled"})
        s3.put_public_access_block(**bucket, PublicAccessBlockConfiguration=public)
        s3.put_bucket_ownership_controls(**bucket, OwnershipControls=owner)
        reject("NotImplemented", s3.put_bucket_ownership_controls, **bucket,
               OwnershipControls=dict(Rules=[dict(ObjectOwnership="ObjectWriter")]))
        acl = s3.get_bucket_acl(**bucket)
        canonical = acl["Owner"]["ID"]
        assert len(canonical) == 64
        for name in ("finance-test", "finance-test2", "zeta"):
            s3.create_bucket(Bucket=name)
        page = s3.list_buckets(Prefix="finance", MaxBuckets=1, BucketRegion="us-east-1")
        assert page["Prefix"] == "finance" and page["Owner"]["ID"] == canonical
        assert [v["Name"] for v in page["Buckets"]] == ["finance"]
        assert page["Buckets"][0]["BucketRegion"] == "us-east-1"
        token = page["ContinuationToken"]
        reject("InvalidArgument", s3.list_buckets, Prefix="zeta", ContinuationToken=token)
        reject("InvalidArgument", s3.list_buckets, MaxBuckets=10001)
        reject("InvalidArgument", s3.list_buckets, ContinuationToken="invalid")
        end = s3.list_buckets(Prefix="finance", ContinuationToken=token)
        assert "ContinuationToken" not in end
        assert [v["Name"] for v in end["Buckets"]] == ["finance-test", "finance-test2"]
        for name in ("finance-test", "finance-test2", "zeta"):
            s3.delete_bucket(Bucket=name)
        assert acl["Grants"] == [dict(Grantee=dict(Type="CanonicalUser", ID=canonical), Permission="FULL_CONTROL")]
        assert s3.get_object_acl(**obj)["Grants"] == acl["Grants"]
        reject("NoSuchKey", s3.get_object_acl, **other)
        canned = "bucket-owner-full-control"
        s3.put_object(**other, ACL=canned, Body=b"private")
        for options in (dict(ACL="public-read"), dict(ACL="private"), dict(GrantRead='id="'+canonical+'"')):
            reject("AccessControlListNotSupported", s3.put_object, **other, Body=b"bad", **options)
            reject("AccessControlListNotSupported", s3.copy_object, **other, CopySource=obj, **options)
            reject("AccessControlListNotSupported", s3.create_multipart_upload, **other, **options)
        assert not s3.list_multipart_uploads(**bucket).get("Uploads")
        assert s3.get_object(**other)["Body"].read() == b"private"
        s3.copy_object(**other, CopySource=obj, ACL=canned)
        assert s3.get_object_acl(**other)["Grants"] == acl["Grants"]
        session = dict(**other, UploadId=s3.create_multipart_upload(**other, ACL=canned)["UploadId"])
        last = s3.upload_part(**session, PartNumber=1, Body=b"part")
        s3.complete_multipart_upload(**session, MultipartUpload={"Parts":[dict(PartNumber=1, ETag=last["ETag"])]})
        assert s3.get_object_acl(**other)["Grants"] == acl["Grants"]
        s3.delete_object(**other)
        assert s3.get_bucket_request_payment(**bucket)["Payer"] == "BucketOwner"
        assert s3.get_bucket_abac(**bucket)["AbacStatus"]["Status"] == "Disabled"
        standard = {"DefaultStorageClass": "STANDARD"}
        assert s3.get_bucket_default_storage_class(**bucket)["DefaultStorageClassConfiguration"] == standard
        reject("AccessDenied", s3.get_bucket_default_storage_class, **bucket, ExpectedBucketOwner="012345678901")
        reject("NoSuchBucket", s3.get_bucket_default_storage_class, Bucket="missing-class")
        s3.put_bucket_default_storage_class(**bucket, DefaultStorageClassConfiguration=standard)
        reject("BadDigest", s3.put_bucket_default_storage_class, **bucket, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==",
               DefaultStorageClassConfiguration=standard)
        reject("NotImplemented", s3.put_bucket_default_storage_class, **bucket,
               DefaultStorageClassConfiguration={"DefaultStorageClass": "INTELLIGENT_TIERING"})
        reject("NoSuchBucket", s3.get_bucket_default_storage_class, Bucket="missing-class")
        s3.put_object(**other, Body=b"standard")
        for call, args in ((s3.put_object, dict(Body=b"unsupported")),
                           (s3.copy_object, dict(CopySource=obj)), (s3.create_multipart_upload, {})):
            reject("NotImplemented", call, **other, **args, StorageClass="INTELLIGENT_TIERING")
        assert not s3.list_multipart_uploads(**bucket).get("Uploads")
        assert s3.get_object(**other)["Body"].read() == b"standard"
        for result in (s3.list_objects(**bucket), s3.list_objects_v2(**bucket)):
            assert {item["StorageClass"] for item in result["Contents"]} == {"STANDARD"}
        assert s3.get_object_attributes(**other, ObjectAttributes=["StorageClass"])["StorageClass"] == "STANDARD"
        s3.delete_object(**other)
        assert "LoggingEnabled" not in s3.get_bucket_logging(**bucket)
        assert "Status" not in s3.get_bucket_accelerate_configuration(**bucket)
        s3.put_bucket_accelerate_configuration(**bucket, AccelerateConfiguration={"Status":"Suspended"})
        reject("NotImplemented", s3.put_bucket_accelerate_configuration, **bucket,
               AccelerateConfiguration={"Status":"Enabled"})
        reject("InvalidArgument", s3.put_bucket_accelerate_configuration, **bucket,
               AccelerateConfiguration={"Status":"Unknown"})
        s3.put_bucket_request_payment(**bucket, RequestPaymentConfiguration={"Payer":"BucketOwner"})
        reject("NotImplemented", s3.put_bucket_request_payment, **bucket,
               RequestPaymentConfiguration={"Payer":"Requester"})
        reject("BadDigest", s3.put_bucket_request_payment, **bucket, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==",
               RequestPaymentConfiguration={"Payer":"BucketOwner"})
        assert s3.get_bucket_request_payment(**bucket)["Payer"] == "BucketOwner"
        assert set(s3.get_bucket_notification_configuration(**bucket)) == {"ResponseMetadata"}
        assert set(s3.get_bucket_notification(**bucket)) == {"ResponseMetadata"}
        reject("NoSuchBucket", s3.get_bucket_logging, Bucket="missing")
        assert s3.get_object_attributes(**obj, ObjectAttributes=attrs)["ETag"] == put["ETag"].strip('"')
        s3.put_bucket_versioning(**bucket, VersioningConfiguration=dict(Status="Enabled"))
        pending = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")["UploadId"])
        part = s3.upload_part(**pending, PartNumber=1, Body=b"body")
        completion = dict(**pending, MultipartUpload=dict(Parts=[
            dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]))
        s3.put_bucket_policy(**bucket, Policy=json.dumps(policy))
        for change in [dict(Effect="Allow"), dict(Condition={}), dict(Resource="arn:aws:s3:::other/*"),
                       dict(Action="s3:*"), dict(Principal="unknown")]:
            reject("MalformedPolicy", s3.put_bucket_policy, **bucket,
                   Policy=json.dumps(dict(policy, Statement=[dict(statement, **change)])))
    with start(root) as (s3, _, _):
        assert s3.get_bucket_accelerate_configuration(**bucket)["Status"] == "Suspended"
        assert s3.get_bucket_acl(**bucket)["Owner"]["ID"] == canonical
        assert s3.get_bucket_tagging(**bucket)["TagSet"] == tags["TagSet"]
        assert s3.get_public_access_block(**bucket)["PublicAccessBlockConfiguration"] == public
        assert s3.get_bucket_ownership_controls(**bucket)["OwnershipControls"] == owner
        assert json.loads(s3.get_bucket_policy(**bucket)["Policy"]) == policy
        assert not s3.get_bucket_policy_status(**bucket)["PolicyStatus"]["IsPublic"]
        reject("AccessDenied", s3.put_object, **obj, Body=b"blocked")
        reject("AccessDenied", s3.delete_object, **obj)
        reject("AccessDenied", s3.delete_object, **obj, VersionId="null")
        reject("AccessDenied", s3.create_multipart_upload, **obj)
        reject("AccessDenied", s3.upload_part, **pending, PartNumber=1, Body=b"bad")
        reject("AccessDenied", s3.complete_multipart_upload, **completion)
        s3.put_object(**other, Body=b"copy")
        reject("AccessDenied", s3.copy_object, **obj, CopySource=other)
        reject("AccessDenied", s3.upload_part_copy, **pending, PartNumber=1, CopySource=other)
        batch = s3.delete_objects(**bucket, Delete=dict(Objects=[dict(Key=item["Key"]) for item in [obj, other]]))
        assert batch["Errors"][0]["Code"] == "AccessDenied" and batch["Deleted"][0]["Key"] == other["Key"]
        assert s3.get_object(**obj)["Body"].read() == b"old"
        current_etag = s3.head_object(**obj)["ETag"]
        read_rule = dict(statement, Action=["s3:GetObject", "s3:GetObjectVersion"])
        s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(policy, Statement=read_rule)))
        for etag in (current_etag, '"wrong"'):
            reject("AccessDenied",s3.delete_object,**obj,IfMatch=etag)
            refusal = s3.delete_objects(**bucket,Delete={"Objects":[{"Key":obj["Key"],"ETag":etag}]})
            assert refusal["Errors"][0]["Code"]=="AccessDenied" and not refusal.get("Deleted")
        destination = dict(**other, UploadId=s3.create_multipart_upload(**other)["UploadId"])
        for source in [obj, dict(**obj, VersionId="null")]:
            reject("AccessDenied", s3.get_object, **source)
            reject("403", s3.head_object, **source)
            reject("AccessDenied", s3.get_object_attributes, **source, ObjectAttributes=attrs)
            reject("AccessDenied", s3.copy_object, **other, CopySource=source)
            reject("AccessDenied", s3.upload_part_copy, **destination, PartNumber=1, CopySource=source)
        assert not s3.list_parts(**destination).get("Parts")
        s3.abort_multipart_upload(**destination)
        s3.delete_bucket_policy(**bucket)
        s3.complete_multipart_upload(**completion)
        s3.delete_bucket_tagging(**bucket)
        s3.delete_bucket_ownership_controls(**bucket)
        s3.delete_public_access_block(**bucket)
        no_settings(s3)
        print("Bucket controls, owner identity, atomic write/delete denials and upgrade passed")

rule = dict(ID="stale", Status="Enabled", Filter=dict(Prefix="records/"),
            AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=7))
rules = [rule, dict(rule, ID="disabled", Status="Disabled", Filter={})]
config = dict(Rules=rules)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"keep")
        expired = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        s3.upload_part(**expired, PartNumber=1, Body=b"incomplete")
        outside = dict(**other, UploadId=s3.create_multipart_upload(**other)["UploadId"])
        legacy = dict(ID="old", Prefix="old/", Status="Disabled",
                      AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=7))
        s3.put_bucket_lifecycle(**bucket, LifecycleConfiguration=dict(Rules=[legacy]))
        assert s3.get_bucket_lifecycle(**bucket)["Rules"] == [legacy]
        s3.put_bucket_lifecycle_configuration(**bucket, LifecycleConfiguration=config)
        reject("NotImplemented", s3.put_bucket_lifecycle_configuration, **bucket,
               LifecycleConfiguration=dict(Rules=[dict(rule, Transitions=[dict(Days=30, StorageClass="GLACIER")])]))
        reject("InvalidArgument", s3.put_bucket_lifecycle_configuration, **bucket,
               LifecycleConfiguration=dict(Rules=[rule, rule]))
        assert s3.get_bucket_lifecycle_configuration(**bucket)["Rules"] == rules
        assert s3.get_bucket_lifecycle(**bucket)["Rules"][0]["ID"] == rule["ID"]
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("UPDATE uploads SET created=created-8*86400")
    with start(root) as (s3, _, _):
        fresh = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        deadline = time.monotonic() + 5
        while len(s3.list_multipart_uploads(**bucket)["Uploads"]) > 2:
            assert time.monotonic() < deadline
            time.sleep(0.05)
        reject("NoSuchUpload", s3.list_parts, **expired)
        assert not s3.list_parts(**outside).get("Parts")
        assert not s3.list_parts(**fresh).get("Parts")
        assert s3.get_object(**obj)["Body"].read() == b"keep"
        s3.delete_bucket_lifecycle(**bucket)
        no_settings(s3)
        s3.abort_multipart_upload(**outside)
        s3.abort_multipart_upload(**fresh)
        s3.delete_object(**obj)
        s3.put_bucket_tagging(**bucket, Tagging=tags)
        s3.put_bucket_policy(**bucket, Policy=json.dumps(policy))
        s3.delete_bucket(**bucket)
        s3.create_bucket(**bucket)
        no_settings(s3)
        print("Lifecycle prefix, age, disabled rules, published data and bucket recreation passed")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    password = secrets.token_hex(32)
    (root / "writer").write_text(password)
    agent_key = secrets.token_hex(32)
    (root / "agent").write_text(agent_key)
    manager_key = secrets.token_hex(32)
    (root / "manager").write_text(manager_key)
    (root / "profile.json").write_text(json.dumps(dict(certificate=str(root / "cert"),
        private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", protected_buckets=["sealed"],
        users=[dict(name="writer", access_key="writer", role="writer", buckets=["finance"],
                    secret_file=str(root / "writer")),
               dict(name="agent", access_key="agent", role="backup", buckets=["finance", "sealed"],
                    secret_file=str(root / "agent")),
               dict(name="manager", access_key="manager", role="object_manager", buckets=["finance", "sealed"],
                    secret_file=str(root / "manager"))])))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        s3.create_bucket(**bucket, ObjectOwnership="BucketOwnerEnforced", ObjectLockEnabledForBucket=True)
        user = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                            verify=str(root / "cert"), aws_access_key_id="writer", aws_secret_access_key=password)
        agent = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                             verify=str(root / "cert"), aws_access_key_id="agent", aws_secret_access_key=agent_key)
        s3.create_bucket(Bucket="sealed")
        s3.create_bucket(Bucket="separate")
        reject("AccessDenied", agent.delete_object, Bucket="sealed", Key="data")
        reject("AccessDenied", agent.delete_object, Bucket="separate", Key="data")
        reject("AccessDenied", agent.delete_bucket, Bucket="finance")
        reject("AccessDenied", agent.delete_bucket_policy, **bucket)
        temporary = agent.put_object(**other, Body=b"lock")
        reject("AccessDenied", agent.delete_object, **other, VersionId=temporary["VersionId"])
        reject("AccessDenied", agent.delete_object, **other, BypassGovernanceRetention=True)
        reject("AccessDenied", agent.delete_objects, **bucket, Delete=dict(Objects=[dict(Key="outside")]))
        reject("AccessDenied", user.delete_object, **other)
        manager = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                               verify=str(root / "cert"), aws_access_key_id="manager", aws_secret_access_key=manager_key)
        single = dict(Objects=[dict(Key="outside")])
        mixed = dict(Objects=[dict(Key="outside"), dict(Key="outside", VersionId=temporary["VersionId"])])
        reject("AccessDenied", manager.delete_objects, **bucket, Delete=mixed)
        reject("AccessDenied", manager.delete_objects, **bucket, Delete=single, BypassGovernanceRetention=True)
        reject("AccessDenied", manager.delete_objects, Bucket="sealed", Delete=single)
        reject("AccessDenied", manager.delete_objects, Bucket="separate", Delete=single)
        reject("AccessDenied", manager.delete_object, **other, VersionId=temporary["VersionId"])
        reject("AccessDenied", manager.delete_bucket_policy, **bucket)
        assert s3.get_object(**other)["Body"].read() == b"lock"
        assert agent.delete_object(**other)["DeleteMarker"]
        assert s3.get_object(**other, VersionId=temporary["VersionId"])["Body"].read() == b"lock"
        upload = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256",
                                                                 ObjectLockLegalHoldStatus="ON")["UploadId"])
        parts = []
        sizes = [5 * 1024**2 + 7, 1234]
        for n, size in enumerate(sizes, 1):
            part = s3.upload_part(**upload, PartNumber=n, Body=os.urandom(size), ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=n, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
        result = s3.complete_multipart_upload(**upload, MultipartUpload=dict(Parts=parts))
        version = dict(**obj, VersionId=result["VersionId"])
        first = user.get_object_attributes(**obj, ObjectAttributes=attrs, MaxParts=1)
        assert first["ObjectSize"] == sum(sizes) and first["ETag"] == result["ETag"].strip('"')
        assert first["StorageClass"] == "STANDARD" and first["Checksum"]["ChecksumSHA256"] == result["ChecksumSHA256"]
        page = first["ObjectParts"]
        assert page["TotalPartsCount"] == 2 and page["IsTruncated"] and int(page["NextPartNumberMarker"]) == 1
        assert page["Parts"][0]["ChecksumSHA256"] == parts[0]["ChecksumSHA256"]
        assert page["Parts"][0]["Size"] == sizes[0]
        reject("AccessDenied", user.get_object_attributes, **version, ObjectAttributes=attrs)
        reject("AccessDenied", user.put_bucket_tagging, **bucket, Tagging=tags)
        reject("AccessDenied", user.put_public_access_block, **bucket, PublicAccessBlockConfiguration=public)
        reject("AccessDenied", user.get_bucket_acl, **bucket)
        reject("AccessDenied", user.delete_bucket_policy, **bucket)
        reject("AccessDenied", user.put_bucket_lifecycle_configuration, **bucket, LifecycleConfiguration=config)
        s3.put_object(**obj, Body=b"replacement")
        s3.put_bucket_policy(**bucket, Policy=json.dumps(policy))
        reject("AccessDenied", user.put_object, **obj, Body=b"blocked")
        reject("AccessDenied", user.put_object, **obj, ACL="bucket-owner-full-control", Body=b"blocked")
        reject("AccessDenied", user.create_multipart_upload, **obj, ACL="bucket-owner-full-control")
        reject("AccessDenied", agent.delete_object, **obj)
        manager.put_object(**other, Body=b"new")
        outcome = manager.delete_objects(**bucket, Delete=dict(Objects=[dict(Key=obj["Key"]), dict(Key="outside")]))
        assert outcome["Deleted"][0]["Key"] == "outside" and outcome["Deleted"][0]["DeleteMarker"]
        assert outcome["Errors"][0]["Code"] == "AccessDenied" and outcome["Errors"][0]["Key"] == obj["Key"]
        s3.put_bucket_tagging(**bucket, Tagging=tags)
        s3.put_public_access_block(**bucket, PublicAccessBlockConfiguration=public)
        s3.put_bucket_lifecycle_configuration(**bucket, LifecycleConfiguration=config)
    shutil.copytree(root / "db", root / "restored")
    with (root / "audit").open("ab") as log, server(root / "restored", security=root, error_log=log) as (s3, _):
        assert s3.get_bucket_ownership_controls(**bucket)["OwnershipControls"] == owner
        assert s3.get_bucket_tagging(**bucket)["TagSet"] == tags["TagSet"]
        assert s3.get_public_access_block(**bucket)["PublicAccessBlockConfiguration"] == public
        assert s3.get_bucket_lifecycle_configuration(**bucket)["Rules"] == rules
        reject("AccessDenied", s3.delete_object, **obj)
        second = s3.get_object_attributes(**version, ObjectAttributes=["ObjectParts"], PartNumberMarker=1)
        assert "ObjectSize" not in second and second["VersionId"] == version["VersionId"]
        page = second["ObjectParts"]
        assert not page["IsTruncated"] and page["Parts"][0]["Size"] == sizes[1]
        assert s3.get_object_attributes(**obj, ObjectAttributes=["ObjectSize"])["ObjectSize"] == 11
        s3.delete_bucket_policy(**bucket)
        reject("AccessDenied", s3.delete_object, **version)
    audit = (root / "audit").read_text()
    assert "configuration_body_sha256" in audit and "records/" not in audit and "team45" not in audit
    print("Versioned object attributes, multipart pagination, scoped roles and encrypted control restore passed")
