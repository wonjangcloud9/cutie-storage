"""Shared preconditions and independent restore checks for Go and Java."""
import json
import shutil

from recovery import server


bucket = "batch-hybrid"
key = "결산 + <&>"


def prepare_batch(root):
    profile = root / "profile.json"
    config = json.loads(profile.read_text())
    config["protected_buckets"] = ["protected"]
    profile.write_text(json.dumps(config))
    with (root / "setup").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        s3.create_bucket(Bucket="protected")
        s3.put_object(Bucket="protected", Key="keep", Body=b"protected", IfNoneMatch="*")
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        held = s3.put_object(Bucket=bucket, Key=key, Body=b"original", ObjectLockLegalHoldStatus="ON")
        (root / "held").write_text(held["VersionId"])
        s3.put_object(Bucket=bucket, Key="remove", Body=b"temporary")


def verify_batch(root, events, last_algorithm):
    batches = [e for e in events if e["request"]["operation"] == "DeleteObjects"]
    assert [e["status"] for e in batches] == [200, 200, 200, 403]
    results = [e["request"] for e in batches[:3]]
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
