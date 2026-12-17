"""Exercise each covered SDK operation with two real signing identities on an isolated endpoint."""
from collections import Counter
from contextlib import closing
from unittest.mock import patch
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
from hybrid_server import sealed_environment
import workload_sessions
from recovery import server


# Independent expectations for a bucket explicitly assigned to each role.
# Operations with narrower resource checks (e.g. GetPart) need their own fixtures.
READ = set("""HeadBucket GetBucketLocation GetBucketVersioning ListObjects ListObjectsV2
    HeadObject GetObject GetObjectTagging GetObjectAnnotation ListObjectAnnotations
    GetObjectAttributes GetPart""".split())
WRITE = READ | set("""PutObjectAnnotation DeleteObjectAnnotation PutObjectTagging
    DeleteObjectTagging PutObject CopyObject CreateMultipartUpload UploadPart UploadPartCopy
    CompleteMultipartUpload ListParts ListMultipartUploads AbortMultipartUpload""".split())
REPLICA = set("""GetBucketVersioning GetObjectLockConfiguration ListObjectVersions GetObject
    GetObjectRetention GetObjectLegalHold GetObjectTagging ListObjectAnnotations""".split())
POSSIBLE = {
    "replica_reader": REPLICA | {"GetBucketReplication"},
    "replica_writer": REPLICA | {"DeleteObject"},
    # Ordinary objects and unscoped requests are denied even in assigned buckets.
    "evidence_reader": set(),
    "evidence_publisher": {"GetObjectLockConfiguration"},
    "reader": READ,
    "writer": WRITE,
    "backup": WRITE | {"DeleteObject"},
    "object_manager": WRITE | {"DeleteObject", "DeleteObjects"},
    "event_consumer": {"GetObject", "HeadObject", "ListObjectsV2", "DeleteObject"},
}


def check(names, runner=None):
    modes = [None, "GetSessionToken", "AssumeRole"] if os.getenv("CUTIE_SESSION_MATRIX") == "1" else [None]
    for method in modes:
        check_identity(names, runner, method)


def check_identity(names, runner, method):
    exercise(names, runner, method)
    if runner is None or os.getenv("CUTIE_ROLE_MATRIX") == "1":
        for role, possible in POSSIBLE.items():
            forbidden = [name for name in names if name not in possible and name not in ("ListBuckets", "CreateBucket")]
            if forbidden:
                exercise(forbidden, runner, method, role)


def exercise(names, runner, method, role=None):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        password = secrets.token_hex(32)
        (root / "manager").write_text(password)
        identity = dict(session_tokens=bool(method), name="limited", access_key="manager", role=role or "object_manager",
                        buckets=["allowed", "restricted"] if role else ["allowed"], secret_file=str(root / "manager"))
        (root / "profile.json").write_text(json.dumps(dict(certificate=str(root / "cert"),
            private_key=str(root / "private"), db_key_file=str(root / "key"),
            **workload_sessions.bindings([identity], assume=method == "AssumeRole"),
            hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", protected_buckets=[])))
        with patch.dict(os.environ, sealed_environment(root)), (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log, inject_host_prefix=False) as (admin, _):
            access, token = "manager", ""
            if method:
                with closing(boto3.client("sts", endpoint_url=admin.meta.endpoint_url, region_name="us-east-1",
                                  verify=str(root / "cert"), aws_access_key_id=access,
                                  aws_secret_access_key=password)) as sts:
                    bundle = (workload_sessions.assume_role(sts, access) if method == "AssumeRole" else
                              sts.get_session_token(DurationSeconds=900)["Credentials"])
                access, password, token = bundle["AccessKeyId"], bundle["SecretAccessKey"], bundle["SessionToken"]
            client = boto3.client("s3", endpoint_url=admin.meta.endpoint_url, region_name="us-east-1",
                verify=str(root / "cert"), aws_access_key_id=access, aws_secret_access_key=password,
                aws_session_token=token or None,
                config=Config(signature_version="s3v4", inject_host_prefix=False, retries={"max_attempts":0}, s3={"addressing_style":"path"}))
            evidence = role in ("evidence_reader","evidence_publisher")
            admin.create_bucket(Bucket="allowed", **({"ObjectLockEnabledForBucket":True} if evidence else {}))
            permitted = dict(Bucket="allowed", Key="source")
            (admin if role else client).put_object(**permitted, Body=b"allowed")
            if evidence:
                key = "cutie-evidence/v1/" + hashlib.sha256(b"allowed").hexdigest() + ".json"
                item = dict(Bucket="allowed", Key=key)
                held = admin.put_object(**item, Body=b"allowed", ObjectLockLegalHoldStatus="ON")
                assert client.get_object(**item, VersionId=held["VersionId"])["Body"].read() == b"allowed"
            elif role == "event_consumer":
                assert client.list_objects_v2(Bucket="allowed")["KeyCount"] == 0
            else:
                assert client.get_object(**permitted)["Body"].read() == b"allowed"
            bucket = dict(Bucket="restricted")
            obj = dict(**bucket, Key="report")
            admin.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
            admin.put_object(**obj, Body=b"original")
            admin.put_object_annotation(**obj, AnnotationName="review", AnnotationPayload=b"kept")
            session = dict(**obj, UploadId=admin.create_multipart_upload(**obj)["UploadId"])
            part = admin.upload_part(**session, PartNumber=1, Body=b"unfinished")
            values = dict(**session, PartNumber=1, Id="audit",
                ObjectEncryption={"SSEKMS":{"KMSKeyArn":"arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"}},
                RequestRoute="restricted", RequestToken="0"*64,
                MetricsConfiguration=dict(Id="audit"), RenameSource="source",
                MetadataConfiguration={"JournalTableConfiguration":{"RecordExpiration":{"Expiration":"DISABLED"}}},
                MetadataTableConfiguration={"S3TablesDestination":{
                    "TableBucketArn":"arn:aws:s3tables:us-east-1:000000000000:bucket/local","TableName":"mytable"}},
                AnnotationTableConfiguration={"ConfigurationState":"ENABLED"},
                InventoryTableConfiguration={"ConfigurationState":"ENABLED"},
                JournalTableConfiguration={"RecordExpiration":{"Expiration":"DISABLED"}},
                IntelligentTieringConfiguration=dict(Id="audit",Status="Enabled",
                    Tierings=[dict(Days=90,AccessTier="ARCHIVE_ACCESS")]),
                Expression="SELECT * FROM S3Object", ExpressionType="SQL",
                InputSerialization={"CSV":{}}, OutputSerialization={"CSV":{}},
                AnalyticsConfiguration=dict(Id="audit",
                    StorageClassAnalysis={"DataExport":{"OutputSchemaVersion":"V_1","Destination":{
                        "S3BucketDestination":{"Format":"CSV","Bucket":"arn:aws:s3:::reports","Prefix":"analytics/"}}}}),
                WebsiteConfiguration={"IndexDocument":{"Suffix":"index.html"}},
                AccelerateConfiguration={"Status":"Suspended"},
                DefaultStorageClassConfiguration={"DefaultStorageClass":"STANDARD"},
                RequestPaymentConfiguration={"Payer":"BucketOwner"},
                ReplicationConfiguration=dict(Role="arn:aws:iam::123456789012:role/Copy",
                    Rules=[dict(ID="archive",Prefix="docs/",Status="Enabled",
                                Destination=dict(Bucket="arn:aws:s3:::backup-documents"))]),
                InventoryConfiguration=dict(Id="audit", IsEnabled=True, IncludedObjectVersions="Current",
                    Destination={"S3BucketDestination":{"Bucket":"arn:aws:s3:::reports","Format":"CSV"}},
                    Schedule={"Frequency":"Daily"}), CopySource=permitted, BucketLoggingStatus={}, NotificationConfiguration={},
                Delete={"Objects":[{"Key":"report"}]}, ObjectAttributes=["ObjectSize"],
                AnnotationName="review", AnnotationPayload=b"changed",
                CORSConfiguration={"CORSRules":[dict(AllowedOrigins=["https://files.example.org"], AllowedMethods=["GET"])]},
                OwnershipControls={"Rules":[dict(ObjectOwnership="BucketOwnerEnforced")]},
                Policy=json.dumps(dict(Version="2012-10-17", Statement=[dict(Effect="Deny", Principal="*",
                    Action="s3:GetObject", Resource="arn:aws:s3:::restricted/*")])),
                AbacStatus=dict(Status="Enabled"),
                ServerSideEncryptionConfiguration={"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]},
                VersioningConfiguration=dict(Status="Enabled"), Tagging={"TagSet":[dict(Key="team", Value="one")]},
                PublicAccessBlockConfiguration=dict(BlockPublicAcls=True, IgnorePublicAcls=True,
                                                    BlockPublicPolicy=True, RestrictPublicBuckets=True))
            rule = dict(ID="cleanup", Status="Enabled", Prefix="tmp/",
                        AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=7))
            options = dict(RestoreObject=dict(RestoreRequest={}),
                CreateSession=dict(SessionMode="ReadOnly"),
                WriteGetObjectResponse=dict(StatusCode=200,Body=b"transformed"),
                ListDirectoryBuckets=dict(MaxDirectoryBuckets=50),
                PutObjectAcl=dict(ACL="private"), PutBucketAcl=dict(ACL="private"),
                CreateBucket=dict(Bucket="unassigned"),
                CompleteMultipartUpload=dict(MultipartUpload={"Parts":[dict(PartNumber=1, ETag=part["ETag"])]}),
                PutBucketLifecycle=dict(LifecycleConfiguration={"Rules":[rule]}),
                PutBucketLifecycleConfiguration=dict(LifecycleConfiguration={"Rules":[rule]}),
                PutObject=dict(Body=b"replace"), UploadPart=dict(Body=b"replace"),
                PutObjectLegalHold=dict(LegalHold={"Status":"ON"}),
                PutObjectLockConfiguration=dict(ObjectLockConfiguration={"ObjectLockEnabled":"Enabled"}),
                PutObjectRetention=dict(Retention=dict(Mode="GOVERNANCE", RetainUntilDate="2100-01-01T00:00:00Z")))
            negative = {}
            cases = []
            for name in names:
                model = client.meta.service_model.operation_model(name)
                params = {field:values[field] for field in model.input_shape.required_members}
                params.update(options.get(name, {}))
                missing = dict(params, Bucket="unassigned")
                if name == "CreateBucket":
                    missing = bucket
                    expected = (409, "BucketAlreadyOwnedByYou")
                elif name == "WriteGetObjectResponse":
                    missing = dict(params,RequestRoute="unassigned")
                    expected = (404,"NoSuchRequest")
                elif name == "ListDirectoryBuckets":
                    missing = dict(MaxDirectoryBuckets=50, ContinuationToken="invalid")
                    expected = (400, "InvalidArgument")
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
                cases.append((name, params, missing, expected))
            if runner:
                negative = runner(admin.meta.endpoint_url, root / "cert", access, password, token, cases)
            else:
                for name, params, missing, expected in cases:
                    for sdk, request, error in ((client, params, (403, "AccessDenied")), (admin, missing, expected)):
                        try:
                            getattr(sdk, xform_name(name))(**request)
                        except ClientError as exc:
                            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
                            code = exc.response["Error"]["Code"]
                            if name.startswith("Head") and status == 403 and code == "403":
                                code = "AccessDenied"
                            assert (status, code) == error, (name, status, code)
                        else:
                            raise AssertionError(f"expected {error} for {name}")
                    negative[name] = str(status)
            assert admin.get_object(**obj)["Body"].read() == b"original"
            assert admin.get_object_annotation(**obj, AnnotationName="review")["AnnotationPayload"].read() == b"kept"
            assert len(admin.list_object_versions(**bucket)["Versions"]) == 1
            assert admin.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
            assert {item["Name"] for item in admin.list_buckets()["Buckets"]} == {"allowed", "restricted"}
        records = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
        aliases = {"GetBucketLifecycle", "GetBucketNotification", "PutBucketNotification", "PutBucketLifecycle"}

        def canonical(name):
            return name + "Configuration" if name in aliases else name

        def failures(access_key):
            digest = hashlib.sha256(access_key).hexdigest()
            return Counter((e["request"]["operation"], e["status"]) for e in records
                           if e["status"] >= 400 and (e.get("request") or {}).get("access_key_sha256") == digest)

        denied = Counter((canonical(name), 403) for name in names)
        admin_errors = Counter((canonical(name), error[0]) for name, _, _, error in cases)
        if method:
            issued = [e["result"]["issued_access_key_sha256"] for e in records
                      if (e.get("request") or {}).get("operation") == method]
            assert issued == [hashlib.sha256(access.encode()).hexdigest()]
            assert not failures(b"manager")
        for identity, wanted in ((access.encode(), denied), (b"test", admin_errors)):
            observed = failures(identity)
            assert observed == wanted, (wanted - observed, observed - wanted)
        assert negative == {name: str(error[0]) for name, _, _, error in cases}
        if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1":
            assert records and all(e["tls_group"] == "X25519MLKEM768" for e in records)
        scope = f"assigned bucket ({role})" if role else "out-of-scope bucket"
        if method:
            scope = method + " " + scope
        print(f"Verified {scope} denials and admin errors for {len(names)} SDK operations via {len(denied)} server operations")


if __name__ == "__main__":
    assert len(sys.argv) > 1
    check(sys.argv[1:])
