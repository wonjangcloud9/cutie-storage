"""Exercise batch deletion on disposable plain and encrypted databases."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile

import boto3
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server


def reject(code, client, **args):
    try:
        client.delete_objects(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"Expected {code}")


bucket = "batch-store"
key = " 계획/결산 + <&> "
request = dict(Bucket=bucket, Delete={"Objects": [{"Key": key}]})
with tempfile.TemporaryDirectory() as root, server(root) as (s3, _):
    s3.create_bucket(Bucket=bucket)
    tag = s3.put_object(Bucket=bucket, Key=key, Body=b"keep")["ETag"]
    entries = [{"Key": key}] + [{"Key": str(i)} for i in range(1000)]
    reject("MalformedXML", s3, Bucket=bucket, Delete={"Objects": entries})
    reject("NotImplemented", s3, Bucket=bucket, Delete={"Objects": [{"Key": key}, {"Key": "x", "Size": 1}]})

    def set_digest(request, **kwargs):
        if mode == "bad-md5":
            request.headers["Content-MD5"] = "AAAAAAAAAAAAAAAAAAAAAA=="
            return
        if mode == "mismatch":
            if "x-amz-sdk-checksum-algorithm" in request.headers:
                del request.headers["x-amz-sdk-checksum-algorithm"]
            request.headers["x-amz-sdk-checksum-algorithm"] = "SHA256"
            return
        for header in list(request.headers):
            if header.lower() in ("x-amz-checksum-crc32", "x-amz-sdk-checksum-algorithm"):
                del request.headers[header]
        if mode == "md5":
            request.headers["Content-MD5"] = base64.b64encode(hashlib.md5(request.body).digest()).decode()
        elif mode.startswith("bad-"):
            name = mode[4:]
            request.headers["x-amz-checksum-" + name] = "AAAAAAAAAAA=" if name == "crc64nvme" else "AAAAAA=="
        elif mode == "multiple":
            request.headers["x-amz-checksum-crc32c"] = "AAAAAA=="
            request.headers["x-amz-checksum-crc32"] = "AAAAAA=="

    event = "before-sign.s3.DeleteObjects"
    s3.meta.events.register(event, set_digest)
    for mode, code in [("missing", "InvalidRequest"), ("bad-crc32", "BadDigest"),
                       ("bad-crc32c", "BadDigest"), ("bad-crc64nvme", "BadDigest"),
                       ("multiple", "InvalidRequest"), ("mismatch", "BadDigest"), ("bad-md5", "BadDigest")]:
        reject(code, s3, **request)
    assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == b"keep"
    mode = "md5"
    response = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": key, "ETag": "stale"},
                                                                    {"Key": "absent"}], "Quiet": True})
    assert "Deleted" not in response and response["Errors"][0]["Code"] == "PreconditionFailed"
    s3.meta.events.unregister(event, set_digest)
    entries[0]["ETag"] = tag
    response = s3.delete_objects(Bucket=bucket, Delete={"Objects": entries[:1000]}, ChecksumAlgorithm="SHA256")
    assert [r["Key"] for r in response["Deleted"]] == [e["Key"] for e in entries[:1000]]
    assert not s3.list_objects_v2(Bucket=bucket).get("Contents")
    obj = dict(Bucket=bucket, Key=key)
    tag = s3.put_object(**obj, Body=b"replace")["ETag"]
    try:
        s3.delete_object(**obj, IfMatch='"stale"')
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
    else:
        raise AssertionError("stale conditional delete succeeded")
    s3.delete_object(**obj, IfMatch=tag)
    assert not s3.list_objects_v2(Bucket=bucket).get("Contents")
    print("Batch checksum, count limits, conditional deletion and quiet responses passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    (root / "key").write_bytes(os.urandom(32))
    secret = secrets.token_hex(32)
    (root / "writer").write_text(secret)
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        bucket_owner_id="012345678901", protected_buckets=["protected"], hybrid_only=hybrid,
        users=[dict(name="writer", access_key="writer", secret_file=str(root / "writer"),
                    buckets=[bucket], role="writer")])))
    with (root / "log").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        writer = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                              verify=str(cert), aws_access_key_id="writer", aws_secret_access_key=secret)
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="protected")
        s3.put_object(Bucket="protected", Key=key, Body=b"protected", IfNoneMatch="*")
        reject("AccessDenied", s3, Bucket="protected", Delete=request["Delete"])

        def put(name, **args):
            obj = s3.put_object(Bucket=bucket, Key=name, Body=name.encode(), **args)
            return dict(Key=name, VersionId=obj["VersionId"])

        until = datetime.now(timezone.utc) + timedelta(days=2)
        held = put(key, ObjectLockLegalHoldStatus="ON")
        compliance = put("strict", ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)
        governance = put("policy", ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)
        free = put("free")
        reject("AccessDenied", writer, **request, BypassGovernanceRetention=True)
        reject("AccessDenied", s3, **request, ExpectedBucketOwner="000000000000")
        group = [held, compliance, governance, free, {"Key": key, "ETag": "*"}]
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": group})
        assert [e["Code"] for e in result["Errors"]] == ["AccessDenied"] * 3
        assert [e["VersionId"] for e in result["Errors"]] == [e["VersionId"] for e in group[:3]]
        deleted, marker = result["Deleted"]
        assert deleted == free and marker["DeleteMarker"] and marker["Key"] == key
        marker_id = marker["DeleteMarkerVersionId"]
        try:
            s3.delete_object(Bucket=bucket, Key=key, IfMatch="*")
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
        else:
            raise AssertionError("conditional delete added a second marker")
        response = s3.delete_objects(Bucket=bucket, BypassGovernanceRetention=True,
                                     Delete={"Objects": [held, compliance, governance], "Quiet": True})
        assert "Deleted" not in response and [e["Key"] for e in response["Errors"]] == [key, "strict"]
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [dict(Key=key, VersionId=marker_id)]})
        assert result["Deleted"][0]["DeleteMarkerVersionId"] == marker_id

    shutil.copytree(root / "db", root / "restored")
    with (root / "log").open("ab") as log, server(root / "restored", security=root, error_log=log) as (s3, _):
        versions = s3.list_object_versions(Bucket=bucket)
        assert {v["VersionId"] for v in versions["Versions"]} == {held["VersionId"], compliance["VersionId"]}
        assert not versions.get("DeleteMarkers")
        assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == key.encode()
        assert s3.get_object_legal_hold(Bucket=bucket, **held)["LegalHold"]["Status"] == "ON"
        assert s3.get_object_retention(Bucket=bucket, **compliance)["Retention"]["Mode"] == "COMPLIANCE"
        assert s3.get_object(Bucket="protected", Key=key)["Body"].read() == b"protected"
    events = [json.loads(line) for line in (root / "log").read_text().splitlines() if line.startswith("{")]
    batches = [e for e in events if e["request"]["operation"] == "DeleteObjects"]
    assert [e["status"] for e in batches] == [403, 403, 403, 200, 200, 200]
    assert all(len(e["request"]["delete_body_sha256"]) == 64 for e in batches)
    assert [(e["result"]["delete_count"], e["result"]["delete_errors"]) for e in batches[3:]] == [
        (5, 3), (3, 2), (1, 0)]
    assert key not in json.dumps(events, ensure_ascii=False)
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("Batch owner, protected bucket, Object Lock, audit and SQLCipher restore passed")

# Never delete an earlier valid item if a later guard was skipped by the XML decoder.
with tempfile.TemporaryDirectory() as root, server(root) as (s3, _):
    s3.create_bucket(Bucket=bucket)
    obj = dict(Bucket=bucket, Key="conditional")
    s3.put_object(**obj, Body=b"keep")
    s3.put_object(Bucket=bucket, Key="first", Body=b"keep too")

    def substitute(params, **_):
        params["body"] = (
            "<Delete><Object><Key>first</Key></Object><Object><Key>conditional</Key>"
            + guard + "</Object></Delete>"
        ).encode()

    s3.meta.events.register("before-call.s3.DeleteObjects", substitute)
    for guard in [
        "<VersionID>old</VersionID>", "<Etag>stale</Etag>", "<Key>first</Key>",
        "<VersionId>old</VersionId><VersionId>new</VersionId>",
        "<ETag>stale</ETag><ETag>*</ETag>", "<IfMatch>*</IfMatch>",
    ]:
        try:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": "conditional"}]})
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 400, exc
            assert exc.response["Error"]["Code"] in ("MalformedXML", "InvalidRequest", "InvalidArgument"), exc
        else:
            raise AssertionError("ambiguous conditional delete accepted")
        assert s3.get_object(**obj)["Body"].read() == b"keep"
        assert s3.get_object(Bucket=bucket, Key="first")["Body"].read() == b"keep too"
    print("Six malformed delete batches left both objects intact")
