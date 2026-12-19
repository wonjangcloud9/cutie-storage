"""Temporary S3 version history, delete recovery and retention tests."""
from email.utils import parsedate_to_datetime
import os
import json
import subprocess
import secrets
from pathlib import Path
import tempfile
from urllib.request import urlopen
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from botocore.exceptions import ClientError
from local_store import start, binary


def overview(request):
    with urlopen(request, timeout=5) as page:
        return page.read().decode()


def reject(status, call, **args):
    try:
        call(**args)
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] == status, error
        return error.response["ResponseMetadata"]["HTTPHeaders"]
    raise AssertionError(call.__name__)


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    bucket = dict(Bucket="versions")
    obj = dict(**bucket, Key="docs/file")
    data = os.urandom(600000)
    def preflight(directory, name):
        env = dict(os.environ, CUTIE_DATA=str(directory), CUTIE_ACCESS_KEY="test",
                   CUTIE_SECRET_KEY=secrets.token_hex(32))
        env.pop("CUTIE_SECURITY_FILE", None)
        return subprocess.run([binary, "--check-versioning", name], env=env, capture_output=True, timeout=10)

    assert preflight(root / "missing", "versions").returncode != 0
    assert not (root / "missing").exists()
    with start(root, Path(os.getenv("CUTIE_PREVIOUS_BIN", binary)).resolve()) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=data, Metadata={"test": "first"}, ChecksumAlgorithm="SHA256")
        session = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        part = s3.upload_part(**session, PartNumber=1, Body=b"second")
    with start(root) as (s3, _, console):
        page = overview(console)
        assert "Version history" not in page and "Estimate ·" in page
        assert preflight(root, "absent").returncode != 0
        report = preflight(root, "versions")
        report.check_returncode()
        assert b"docs/file" not in report.stdout
        plan = json.loads(report.stdout)
        assert plan["inventory"]["objects"] == 1 and plan["inventory"]["body_bytes"] == len(data)
        assert plan["estimated_required_bytes"] > 2 * len(data) and plan["sufficient"]
        assert not plan["inventory"]["versioned"]
        assert "Status" not in s3.get_bucket_versioning(**bucket)
        assert s3.list_object_versions(**bucket)["Versions"][0]["VersionId"] == "null"
        owner = s3.get_bucket_acl(**bucket)["Owner"]
        assert owner["ID"] and s3.list_objects(**bucket)["Contents"][0]["Owner"] == owner
        assert "Owner" not in s3.list_objects_v2(**bucket, FetchOwner=False)["Contents"][0]
        assert s3.list_objects_v2(**bucket, FetchOwner=True)["Contents"][0]["Owner"] == owner
        for op in (s3.list_objects, s3.list_objects_v2, s3.list_object_versions):
            reject(400, op, **bucket, EncodingType="unsupported")
        for _ in range(2):
            s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        assert s3.get_bucket_versioning(**bucket)["Status"] == "Enabled"
        assert json.loads(preflight(root, "versions").stdout)["estimated_required_bytes"] == 0
        assert "<td>Enabled</td>" in overview(console)
        reject(501, s3.put_bucket_versioning, **bucket,
               VersioningConfiguration={"Status": "Enabled", "MFADelete": "Disabled"})
        result = s3.complete_multipart_upload(**session, MultipartUpload={
            "Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
        second = result["VersionId"]
        assert s3.head_object(**obj)["VersionId"] == second
        assert "Noncurrent versions · 1 · 585.9 KiB" in overview(console)
        before = s3.get_object(**obj, VersionId="null", ChecksumMode="ENABLED")
        assert before["Body"].read() == data and before["Metadata"]["test"] == "first"
        assert before["ChecksumSHA256"]
        removed = s3.delete_object(**obj)
        assert removed["DeleteMarker"]
        marker = removed["VersionId"]
        assert "Versioned</small></td><td>2</td><td>585.9 KiB</td><td>1</td>" in overview(console)
        for operation in (s3.get_object, s3.head_object):
            current = reject(404, operation, **obj)
            explicit = reject(405, operation, **obj, VersionId=marker)
            for headers in (current, explicit):
                assert headers["x-amz-delete-marker"] == "true"
                assert headers["x-amz-version-id"] == marker
            modified = parsedate_to_datetime(explicit["last-modified"])
            assert modified.tzinfo is not None
            assert s3.head_object(**obj, VersionId=second)["VersionId"] == second
        reject(404, s3.get_object, **obj, VersionId="absent")
        assert not s3.list_objects_v2(**bucket).get("Contents")
        reject(409, s3.delete_bucket, **bucket)
        pages = list(s3.get_paginator("list_object_versions").paginate(
            **bucket, Prefix="docs/", PaginationConfig={"PageSize": 1}))
        assert len(pages) == 3, pages
        assert pages[0]["DeleteMarkers"][0]["Owner"] == owner
        assert all(page["Versions"][0]["Owner"] == owner for page in pages[1:])
        assert pages[0]["DeleteMarkers"][0]["IsLatest"]
        assert pages[0]["DeleteMarkers"][0]["LastModified"].replace(microsecond=0) == modified
        assert [page["Versions"][0]["VersionId"] for page in pages[1:]] == [second, "null"]
        assert s3.list_object_versions(**bucket, Delimiter="/")["CommonPrefixes"] == [{"Prefix": "docs/"}]
    if os.getenv("CUTIE_PREVIOUS_BIN"):
        with start(root, Path(os.environ["CUTIE_PREVIOUS_BIN"]).resolve()) as (old, _, _):
            reject(500, old.put_object, **obj, Body=b"stale writer")
    with start(root) as (s3, _, console):
        assert s3.delete_object(**obj, VersionId=marker)["DeleteMarker"]
        assert s3.get_object(**obj)["Body"].read() == b"second"
        s3.delete_object(**obj, VersionId=second)
        restored = s3.get_object(**obj, ChecksumMode="ENABLED")
        assert "Noncurrent versions · 0 · 0 B" in overview(console)
        assert restored["Body"].read() == data and restored["ChecksumSHA256"] == before["ChecksumSHA256"]
        def write(n):
            return s3.put_object(**obj, Body=bytes([n]))["VersionId"]
        with ThreadPoolExecutor(4) as pool:
            ids = list(pool.map(write, range(8)))
        versions = s3.list_object_versions(**bucket)["Versions"]
        assert len(versions) == 9 and sum(v["IsLatest"] for v in versions) == 1
        for n, version in enumerate(ids):
            assert s3.get_object(**obj, VersionId=version)["Body"].read() == bytes([n])
            s3.delete_object(**obj, VersionId=version)
        s3.delete_object(**obj, VersionId="null")
        s3.delete_bucket(**bucket)
        print("Upgrade, null version, multipart, pagination, concurrency and marker recovery passed")
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        assert s3.get_bucket_versioning(**bucket)["Status"] == "Enabled"
        year_rule = {"ObjectLockEnabled": "Enabled",
                     "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 1}}}
        s3.put_object_lock_configuration(**bucket, ObjectLockConfiguration=year_rule)
        assert s3.get_object_lock_configuration(**bucket)["ObjectLockConfiguration"] == year_rule
        annual = s3.put_object(**obj, Body=b"year")["VersionId"]
        retained = s3.get_object_retention(**obj, VersionId=annual)["Retention"]["RetainUntilDate"]
        assert retained.year == datetime.now(timezone.utc).year + 1
        policy = {"ObjectLockEnabled": "Enabled",
                  "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}}
        s3.put_object_lock_configuration(**bucket, ObjectLockConfiguration=policy)
        assert s3.get_object_lock_configuration(**bucket)["ObjectLockConfiguration"] == policy
        reject(403, s3.delete_object, **obj, VersionId=annual, BypassGovernanceRetention=True)
        ident = dict(**obj, VersionId=s3.put_object(**obj, Body=data)["VersionId"])
        assert s3.get_object_retention(**ident)["Retention"]["Mode"] == "GOVERNANCE"
        reject(403, s3.delete_object, **ident)
        s3.put_object_legal_hold(**ident, LegalHold={"Status": "ON"})
        assert s3.get_object_legal_hold(**ident)["LegalHold"]["Status"] == "ON"
        reject(403, s3.delete_object, **ident, BypassGovernanceRetention=True)
        s3.put_object_legal_hold(**ident, LegalHold={"Status": "OFF"})
        s3.delete_object(**ident, BypassGovernanceRetention=True)
        until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=2)
        session = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ObjectLockMode="COMPLIANCE",
                       ObjectLockRetainUntilDate=until, ObjectLockLegalHoldStatus="ON")["UploadId"])
        part = s3.upload_part(**session, PartNumber=1, Body=data)
    with start(root) as (s3, _, console):
        locked = dict(**obj, VersionId=s3.complete_multipart_upload(**session, MultipartUpload={
            "Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})["VersionId"])
        head = s3.head_object(**locked)
        assert head["ObjectLockMode"] == "COMPLIANCE" and head["ObjectLockLegalHoldStatus"] == "ON"
        assert head["ObjectLockRetainUntilDate"] == until
        assert "Lock enabled</small></td><td>1</td><td>4 B</td><td>0</td><td>2</td><td>1</td><td>0</td><td>1</td>" in overview(console)
        s3.put_object_legal_hold(**locked, LegalHold={"Status": "OFF"})
        reject(403, s3.delete_object, **locked, BypassGovernanceRetention=True)
        reject(403, s3.put_object_retention, **locked, BypassGovernanceRetention=True,
               Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until - timedelta(hours=1)})
        s3.put_object_retention(**locked, Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until + timedelta(days=1)})
        s3.put_object(**obj, Body=b"new")
        s3.delete_object(**obj)
        assert s3.get_object(**locked)["Body"].read() == data
        reject(403, s3.delete_object, **locked)
        print("Default retention, legal hold, governance bypass and compliance protection passed")
