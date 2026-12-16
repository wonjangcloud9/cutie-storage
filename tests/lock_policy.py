"""Use temporary signed requests to verify lock administration and policy boundaries."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import boto3
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from local_store import start, test_certificate
from recovery import server


def reject(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
    else:
        raise AssertionError(f"expected {code} from {call.__name__}")


def malformed(endpoint, path, text):
    body = text.encode()
    uri = endpoint + path
    headers = {"Content-MD5": base64.b64encode(hashlib.md5(body).digest()).decode()}
    request = AWSRequest(method="PUT", url=uri, data=body, headers=headers)
    S3SigV4Auth(Credentials("test", secret), "s3", "us-east-1").add_auth(request)
    try:
        urlopen(Request(uri, method="PUT", data=body, headers=dict(request.headers)), timeout=5)
    except HTTPError as exc:
        assert exc.code == 400, exc
        exc.close()
    else:
        raise AssertionError("ambiguous XML accepted")


bucket = dict(Bucket="archive")
obj = dict(**bucket, Key="private/doc")
until = (datetime.now(timezone.utc) + timedelta(days=7)).replace(microsecond=0)
retention = dict(Mode="GOVERNANCE", RetainUntilDate=until)
config = dict(ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="GOVERNANCE", Days=7)))
bad = dict(ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    secret = secrets.token_hex(32)
    with start(root / "plain", secret=secret) as (s3, _, _):
        s3.create_bucket(**bucket)
        versioning = dict(VersioningConfiguration=dict(Status="Enabled"))
        reject("BadDigest", s3.put_bucket_versioning, **bucket, **versioning, **bad)
        assert "Status" not in s3.get_bucket_versioning(**bucket)
        s3.put_bucket_versioning(**bucket, **versioning)
        s3.put_object_lock_configuration(**bucket, ObjectLockConfiguration=config)
        reject(
            "BadDigest",
            s3.put_object_lock_configuration,
            **bucket,
            ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled"),
            **bad,
        )
        malformed(
            s3.meta.endpoint_url,
            "/archive?object-lock",
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
            "<Rules/></ObjectLockConfiguration>",
        )
        assert s3.get_object_lock_configuration(**bucket)["ObjectLockConfiguration"] == config
        s3.put_object(**obj, Body=b"keep", ObjectLockLegalHoldStatus="ON")
        reject("BadDigest", s3.put_object_legal_hold, **obj, LegalHold=dict(Status="OFF"), **bad)
        reject(
            "BadDigest", s3.put_object_retention, **obj, Retention={}, BypassGovernanceRetention=True, **bad
        )
        malformed(
            s3.meta.endpoint_url,
            "/archive/private/doc?legal-hold",
            "<LegalHold><Status>ON</Status><Status>OFF</Status></LegalHold>",
        )
        head = s3.head_object(**obj)
        assert head["ObjectLockLegalHoldStatus"] == "ON" and head["ObjectLockMode"] == "GOVERNANCE"

    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "writer").write_text(secret)
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(
        json.dumps(
            dict(
                certificate=str(root / "cert"),
                private_key=str(root / "private"),
                db_key_file=str(root / "key"),
                users=[
                    dict(
                        name="writer",
                        access_key="writer",
                        secret_file=str(root / "writer"),
                        buckets=["archive"],
                        role="writer",
                    )
                ],
                protected_buckets=[],
                hybrid_only=hybrid,
            )
        )
    )

    def deny(*actions):
        policy = dict(
            Version="2012-10-17",
            Statement=[
                dict(
                    Effect="Deny",
                    Principal="*",
                    Action=["s3:" + a for a in actions],
                    Resource="arn:aws:s3:::archive/private/*",
                )
            ],
        )
        s3.put_bucket_policy(**bucket, Policy=json.dumps(policy))

    def hidden(client, fields):
        for call in [client.get_object, client.head_object]:
            result = call(**obj)
            if "Body" in result:
                assert result["Body"].read() == b"held"
            assert all(name not in result for name in fields)

    def session(**options):
        return dict(**obj, UploadId=s3.create_multipart_upload(**obj, **options)["UploadId"])

    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        writer = boto3.client(
            "s3",
            endpoint_url=s3.meta.endpoint_url,
            verify=str(root / "cert"),
            aws_access_key_id="writer",
            aws_secret_access_key=secret,
            region_name="us-east-1",
            config=Config(signature_version="s3v4", retries={"max_attempts": 0}),
        )
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        options = dict(ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)
        governed = s3.put_object(**obj, Body=b"governed", **options)["VersionId"]
        s3.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON", **options)
        fields = ["ObjectLockLegalHoldStatus", "ObjectLockMode", "ObjectLockRetainUntilDate"]
        hidden(writer, fields)
        reject("AccessDenied", writer.get_object_retention, **obj)
        reject("AccessDenied", writer.get_object_legal_hold, **obj)
        deny("GetObjectLegalHold")
        hidden(s3, fields[:1])
        assert s3.head_object(**obj)["ObjectLockMode"] == "GOVERNANCE"
        reject("AccessDenied", s3.get_object_legal_hold, **obj)
        deny("GetObjectRetention")
        hidden(s3, fields[1:])
        assert s3.head_object(**obj)["ObjectLockLegalHoldStatus"] == "ON"
        reject("AccessDenied", s3.get_object_retention, **obj)
        deny("BypassGovernanceRetention")
        bypass = dict(**obj, VersionId=governed, BypassGovernanceRetention=True)
        reject("AccessDenied", s3.delete_object, **bypass)
        reject("AccessDenied", s3.put_object_retention, **bypass, Retention={})
        batch = s3.delete_objects(
            **bucket,
            Delete={"Objects": [dict(Key=obj["Key"], VersionId=governed)]},
            BypassGovernanceRetention=True,
        )
        assert batch["Errors"][0]["Code"] == "AccessDenied"
        assert s3.get_object_retention(**obj, VersionId=governed)["Retention"] == retention
        other = dict(**bucket, Key="other")
        s3.put_object(**other, Body=b"source")
        pending = session(ObjectLockLegalHoldStatus="ON", **options)
        part = s3.upload_part(**pending, PartNumber=1, Body=b"after")
        complete = dict(**pending, MultipartUpload=dict(Parts=[dict(PartNumber=1, ETag=part["ETag"])]))
        for action, headers in [
            ("PutObjectLegalHold", dict(ObjectLockLegalHoldStatus="ON")),
            ("PutObjectRetention", options),
        ]:
            deny(action)
            reject("AccessDenied", s3.put_object, **obj, Body=b"bad", **headers)
            reject("AccessDenied", s3.copy_object, **obj, CopySource=other, **headers)
            reject("AccessDenied", s3.create_multipart_upload, **obj, **headers)
            reject("AccessDenied", s3.complete_multipart_upload, **complete)
            assert s3.get_object(**obj)["Body"].read() == b"held"
        deny("PutObjectLegalHold", "PutObjectRetention", "ListMultipartUploadParts", "AbortMultipartUpload")
        reject("AccessDenied", s3.put_object_legal_hold, **obj, LegalHold=dict(Status="OFF"))
        reject("AccessDenied", s3.put_object_retention, **bypass, Retention={})
        reject("AccessDenied", s3.list_parts, **pending)
        reject("AccessDenied", s3.abort_multipart_upload, **pending)
        s3.put_object_legal_hold(**other, LegalHold=dict(Status="ON"))
        assert s3.get_object_legal_hold(**other)["LegalHold"]["Status"] == "ON"
    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        reject("AccessDenied", s3.complete_multipart_upload, **complete)
        reject("AccessDenied", s3.abort_multipart_upload, **pending)
        assert s3.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
        s3.delete_bucket_policy(**bucket)
        assert s3.list_parts(**pending)["Parts"][0]["ETag"] == part["ETag"]
        s3.complete_multipart_upload(**complete)
        assert s3.head_object(**obj)["ObjectLockLegalHoldStatus"] == "ON"
        assert s3.get_object_retention(**obj)["Retention"] == retention
        s3.delete_object(**bypass)
    events = [json.loads(row) for row in (root / "audit").read_text().splitlines() if row.startswith("{")]
    assert events and (not hybrid or all(e["tls_group"] == "X25519MLKEM768" for e in events))
    assert any(
        e["status"] == 403
        and e["request"].get("operation") == "PutObjectLegalHold"
        and len(e["request"]["configuration_body_sha256"]) == 64
        for e in events
    )
    print("Lock checksums, XML, metadata, governance, batch and staged policy rechecks passed")
