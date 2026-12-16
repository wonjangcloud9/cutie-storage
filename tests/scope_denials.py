"""Check every directly covered boto3 operation against a valid but out-of-scope key."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

import boto3
from botocore import xform_name
from botocore.config import Config
from botocore.exceptions import ClientError

from local_store import test_certificate
from recovery import server


def check(names):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        password = secrets.token_hex(32)
        (root / "manager").write_text(password)
        identity = dict(name="limited", access_key="manager", role="object_manager",
                        buckets=["allowed"], secret_file=str(root / "manager"))
        (root / "profile.json").write_text(json.dumps(dict(certificate=str(root / "cert"),
            private_key=str(root / "private"), db_key_file=str(root / "key"), users=[identity],
            hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", protected_buckets=[])))
        with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
            client = boto3.client("s3", endpoint_url=admin.meta.endpoint_url, region_name="us-east-1",
                verify=str(root / "cert"), aws_access_key_id="manager", aws_secret_access_key=password,
                config=Config(signature_version="s3v4", retries={"max_attempts":0}, s3={"addressing_style":"path"}))
            admin.create_bucket(Bucket="allowed")
            permitted = dict(Bucket="allowed", Key="source")
            client.put_object(**permitted, Body=b"allowed")
            assert client.get_object(**permitted)["Body"].read() == b"allowed"
            bucket = dict(Bucket="restricted")
            obj = dict(**bucket, Key="report")
            admin.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
            admin.put_object(**obj, Body=b"original")
            admin.put_object_annotation(**obj, AnnotationName="review", AnnotationPayload=b"kept")
            session = dict(**obj, UploadId=admin.create_multipart_upload(**obj)["UploadId"])
            part = admin.upload_part(**session, PartNumber=1, Body=b"unfinished")
            values = dict(**session, PartNumber=1, Id="audit",
                MetricsConfiguration=dict(Id="audit"),
                InventoryConfiguration=dict(Id="audit", IsEnabled=True, IncludedObjectVersions="Current",
                    Destination={"S3BucketDestination":{"Bucket":"arn:aws:s3:::reports","Format":"CSV"}},
                    Schedule={"Frequency":"Daily"}), CopySource=permitted, BucketLoggingStatus={}, NotificationConfiguration={},
                Delete={"Objects":[{"Key":"report"}]}, ObjectAttributes=["ObjectSize"],
                AnnotationName="review", AnnotationPayload=b"changed",
                CORSConfiguration={"CORSRules":[dict(AllowedOrigins=["https://files.example.org"], AllowedMethods=["GET"])]},
                OwnershipControls={"Rules":[dict(ObjectOwnership="BucketOwnerEnforced")]},
                Policy=json.dumps(dict(Version="2012-10-17", Statement=[dict(Effect="Deny", Principal="*",
                    Action="s3:GetObject", Resource="arn:aws:s3:::restricted/*")])),
                VersioningConfiguration=dict(Status="Enabled"), Tagging={"TagSet":[dict(Key="team", Value="one")]},
                PublicAccessBlockConfiguration=dict(BlockPublicAcls=True, IgnorePublicAcls=True,
                                                    BlockPublicPolicy=True, RestrictPublicBuckets=True))
            rule = dict(ID="cleanup", Status="Enabled", Prefix="tmp/",
                        AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=7))
            options = dict(CreateBucket=dict(Bucket="unassigned"),
                CompleteMultipartUpload=dict(MultipartUpload={"Parts":[dict(PartNumber=1, ETag=part["ETag"])]}),
                PutBucketLifecycle=dict(LifecycleConfiguration={"Rules":[rule]}),
                PutBucketLifecycleConfiguration=dict(LifecycleConfiguration={"Rules":[rule]}),
                PutObject=dict(Body=b"replace"), UploadPart=dict(Body=b"replace"),
                PutObjectLegalHold=dict(LegalHold={"Status":"ON"}),
                PutObjectLockConfiguration=dict(ObjectLockConfiguration={"ObjectLockEnabled":"Enabled"}),
                PutObjectRetention=dict(Retention=dict(Mode="GOVERNANCE", RetainUntilDate="2100-01-01T00:00:00Z")))
            negative = {}
            for name in names:
                model = client.meta.service_model.operation_model(name)
                params = {field:values[field] for field in model.input_shape.required_members}
                params.update(options.get(name, {}))
                try:
                    getattr(client, xform_name(name))(**params)
                except ClientError as exc:
                    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
                    code = exc.response["Error"]["Code"]
                    assert status == 403 and code in ({"403","AccessDenied"} if name.startswith("Head")
                                                       else {"AccessDenied"}), (name, status, code)
                else:
                    raise AssertionError(f"out-of-scope access allowed for {name}")
                missing = dict(params, Bucket="unassigned")
                if name == "CreateBucket":
                    missing = bucket
                    expected = (409, "BucketAlreadyOwnedByYou")
                elif name == "ListBuckets":
                    missing = dict(ContinuationToken="invalid")
                    expected = (400, "InvalidArgument")
                elif name.startswith("Head"):
                    expected = (404, "404")
                elif "UploadId" in params and name != "GetPart":
                    expected = (404, "NoSuchUpload")
                else:
                    expected = (404, "NoSuchBucket")
                    if name == "PutBucketPolicy":
                        missing["Policy"] = missing["Policy"].replace("restricted", "unassigned")
                try:
                    getattr(admin, xform_name(name))(**missing)
                except ClientError as exc:
                    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
                    code = exc.response["Error"]["Code"]
                    assert (status, code) == expected, (name, status, code)
                    negative[name] = str(status)
                else:
                    raise AssertionError(f"expected {expected} for {name}")
            assert admin.get_object(**obj)["Body"].read() == b"original"
            assert admin.get_object_annotation(**obj, AnnotationName="review")["AnnotationPayload"].read() == b"kept"
            assert len(admin.list_object_versions(**bucket)["Versions"]) == 1
            assert admin.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
            assert {item["Name"] for item in admin.list_buckets()["Buckets"]} == {"allowed", "restricted"}
        records = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
        manager = hashlib.sha256(b"manager").hexdigest()
        denied = Counter(e["request"]["operation"] for e in records if e.get("status") == 403
                         and (e.get("request") or {}).get("access_key_sha256") == manager)
        aliases = {"GetBucketLifecycle", "GetBucketNotification", "PutBucketNotification", "PutBucketLifecycle"}
        expected = Counter(name+"Configuration" if name in aliases else name for name in names)
        assert denied == expected, (expected-denied, denied-expected)
        assert set(negative) == set(names)
        print(f"Verified client errors and signed scope denials for {len(names)} SDK operations via {len(denied)} server operations")


if __name__ == "__main__":
    assert len(sys.argv) > 1
    check(sys.argv[1:])
