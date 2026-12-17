"""Shared preconditions and independent restore checks for Go and Java."""
import json
import os
from unittest.mock import patch
import shutil

from recovery import server


bucket = "batch-hybrid"
key = "결산 + <&>"


def prepare_batch(root):
    profile = root / "profile.json"
    config = json.loads(profile.read_text())
    config["protected_buckets"] = ["protected"]
    profile.write_text(json.dumps(config))
    with patch.dict(os.environ, CUTIE_SEAL_BODIES="1"), (root / "setup").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        s3.create_bucket(Bucket="protected")
        s3.put_object(Bucket="protected", Key="keep", Body=b"protected", IfNoneMatch="*")
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        held = s3.put_object(Bucket=bucket, Key=key, Body=b"original", ObjectLockLegalHoldStatus="ON")
        (root / "held").write_text(held["VersionId"])
        s3.put_object(Bucket=bucket, Key="remove", Body=b"temporary")


def verify_batch(root, events, last_algorithm, receipt_algorithm):
    retained = [e for e in events if e["request"].get("bucket") == "retention-sdk"]
    for operation, statuses in (("PutObjectRetention", [200, 403]), ("PutObjectLegalHold", [200]),
                                ("DeleteObject", [403, 204, 204]), ("ListObjectVersions", [200, 200, 200]),
                                ("GetBucketLifecycleConfiguration", [200, 404])):
        assert [e["status"] for e in retained if e["request"]["operation"] == operation] == statuses, operation
    batches = [e for e in events if e["request"]["operation"] == "DeleteObjects"]
    assert [e["status"] for e in batches] == [200, 200, 200, 403]
    results = [e["result"] for e in batches[:3]]
    assert [(r["delete_checksum"], r["delete_count"], r["delete_errors"]) for r in results] == [
        ("CRC32", 3, 2), ("CRC32C", 2, 1), (last_algorithm, 1, 0)], results
    assert all(len(e["request"]["delete_body_sha256"]) == 64 for e in batches)
    assert key not in json.dumps(batches, ensure_ascii=False)
    restored = shutil.copytree(root / "db", root / "restored")
    with (root / "restore").open("wb") as log, server(restored, security=root, error_log=log) as (s3, _):
        history = s3.list_object_versions(Bucket=bucket)
        assert not history["IsTruncated"] and not history.get("DeleteMarkers")
        version, = history["Versions"]
        assert version["Key"] == key and version["VersionId"] == (root / "held").read_text()
        assert s3.get_object_legal_hold(Bucket=bucket, Key=key)["LegalHold"]["Status"] == "ON"
        assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == b"original"
        assert s3.get_object(Bucket="protected", Key="keep")["Body"].read() == b"protected"
        receipt = dict(Bucket="retention-sdk", Key="records/receipt")
        latest, = s3.list_object_versions(Bucket=receipt["Bucket"])["Versions"]
        assert latest["IsLatest"] and latest["Key"] == receipt["Key"]
        assert latest["ChecksumAlgorithm"] == [receipt_algorithm]
        assert latest["ChecksumType"] == "FULL_OBJECT"
        obj = s3.get_object(**receipt, VersionId=latest["VersionId"])
        assert obj["Body"].read() == b"receipt"
        assert obj["ObjectLockMode"] == "COMPLIANCE" and obj["ObjectLockLegalHoldStatus"] == "ON"
        lifetime = obj["ObjectLockRetainUntilDate"] - latest["LastModified"]
        assert 47.5 * 3600 < lifetime.total_seconds() < 48.5 * 3600
