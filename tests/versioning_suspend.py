"""Suspend versioning: new writes and delete markers replace the single null version."""
import os
from pathlib import Path
import secrets
import tempfile

from botocore.exceptions import ClientError
from local_store import start


def listing(client, bucket, key):
    page = client.list_object_versions(Bucket=bucket, Prefix=key)
    rows = [(v["VersionId"], "data", v["IsLatest"]) for v in page.get("Versions", [])]
    rows += [(m["VersionId"], "marker", m["IsLatest"]) for m in page.get("DeleteMarkers", [])]
    return sorted(rows)


def body(client, bucket, key, **extra):
    return client.get_object(Bucket=bucket, Key=key, **extra)["Body"].read()


def code(call):
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("request succeeded")


def status(client, bucket):
    return client.get_bucket_versioning(Bucket=bucket).get("Status")


def exercise(client):
    """Return the version IDs that a restarted server must still know."""
    b = "suspend"
    client.create_bucket(Bucket=b)
    client.put_object(Bucket=b, Key="k", Body=b"a")
    client.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    kept = client.put_object(Bucket=b, Key="k", Body=b"b")["VersionId"]
    assert kept != "null"
    client.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})
    assert status(client, b) == "Suspended"

    # 1. A write while suspended replaces the null version from before versioning.
    assert client.put_object(Bucket=b, Key="k", Body=b"c")["VersionId"] == "null"
    assert listing(client, b, "k") == sorted([("null", "data", True), (kept, "data", False)])
    assert client.put_object(Bucket=b, Key="k", Body=b"d")["VersionId"] == "null"
    assert len(listing(client, b, "k")) == 2
    assert body(client, b, "k") == b"d" and body(client, b, "k", VersionId="null") == b"d"
    assert body(client, b, "k", VersionId=kept) == b"b"
    print("Suspended writes replaced the null version and kept the enabled-era version")

    # 2. A large body takes the same path.
    large = os.urandom(3 * 1024 * 1024)
    assert client.put_object(Bucket=b, Key="large", Body=large)["VersionId"] == "null"
    assert client.put_object(Bucket=b, Key="large", Body=large[::-1])["VersionId"] == "null"
    assert body(client, b, "large") == large[::-1]
    assert listing(client, b, "large") == [("null", "data", True)]
    print("3 MiB suspended overwrite kept one null version")

    # 3. A delete adds a null delete marker in place of the null version.
    deleted = client.delete_object(Bucket=b, Key="k")
    assert deleted["VersionId"] == "null" and deleted["DeleteMarker"]
    assert listing(client, b, "k") == sorted([("null", "marker", True), (kept, "data", False)])
    assert code(lambda: client.get_object(Bucket=b, Key="k")) == "NoSuchKey"
    print("Suspended delete replaced the null version with a null delete marker")

    # 4. Enabling again issues new version IDs and keeps the null marker.
    client.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    assert status(client, b) == "Enabled"
    newer = client.put_object(Bucket=b, Key="k", Body=b"e")["VersionId"]
    assert newer not in ("null", kept)
    assert listing(client, b, "k") == sorted(
        [(newer, "data", True), ("null", "marker", False), (kept, "data", False)])
    client.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})

    # 5. Suspending a bucket that never had versioning keeps objects as null versions.
    client.create_bucket(Bucket="fresh")
    client.put_object(Bucket="fresh", Key="z", Body=b"z")
    client.put_bucket_versioning(Bucket="fresh", VersioningConfiguration={"Status": "Suspended"})
    assert status(client, "fresh") == "Suspended"
    assert listing(client, "fresh", "z") == [("null", "data", True)]

    # 6. Object Lock requires versioning Enabled in both directions.
    client.create_bucket(Bucket="locked", ObjectLockEnabledForBucket=True)
    assert code(lambda: client.put_bucket_versioning(
        Bucket="locked", VersioningConfiguration={"Status": "Suspended"})) == "InvalidBucketState"
    assert code(lambda: client.put_object_lock_configuration(
        Bucket="fresh", ObjectLockConfiguration={"ObjectLockEnabled": "Enabled"})) == "InvalidBucketState"
    assert code(lambda: client.put_bucket_versioning(
        Bucket=b, VersioningConfiguration={"Status": "Off"})) == "MalformedXML"
    print("Object Lock buckets cannot be suspended and suspended buckets cannot take Object Lock")
    return kept, newer


def verify_restart(client, kept, newer):
    """The state survives a restart."""
    b = "suspend"
    assert status(client, b) == "Suspended" and status(client, "fresh") == "Suspended"
    assert status(client, "locked") == "Enabled"
    assert client.put_object(Bucket=b, Key="k", Body=b"f")["VersionId"] == "null"
    assert listing(client, b, "k") == sorted(
        [("null", "data", True), (newer, "data", False), (kept, "data", False)])
    print("Suspended state and null-version replacement persisted across a restart")


def main():
    with tempfile.TemporaryDirectory() as folder:
        secret = secrets.token_hex(32)
        with start(Path(folder), secret=secret) as (client, _, _):
            versions = exercise(client)
        with start(Path(folder), secret=secret) as (client, _, _):
            verify_restart(client, *versions)


if __name__ == "__main__":
    main()
