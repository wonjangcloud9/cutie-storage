"""Verify the inventory contents against independent S3 reads and signed mutations."""

import base64
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
from unittest.mock import patch
from urllib.parse import unquote

from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server

source = dict(Bucket="warehouse")
target = dict(Bucket="reports")
obj = dict(**source, Key='data/한국어, 10%+?"')
ident = dict(**source, Id="audit")
plan = dict(
    Id="audit",
    IsEnabled=True,
    IncludedObjectVersions="All",
    Filter={"Prefix": "data/"},
    OptionalFields=["Size", "LastModifiedDate", "ETag", "StorageClass"],
    Schedule={"Frequency": "Daily"},
    Destination={
        "S3BucketDestination": {"Bucket": "arn:aws:s3:::reports", "Format": "CSV", "Prefix": "inventory"}
    },
)


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"accepted {call.__name__}")


def keys(client):
    return [e["Key"] for e in client.list_objects_v2(**target).get("Contents", [])]


def read(client, key):
    reply = client.get_object(**target, Key=key, ChecksumMode="ENABLED")
    body = reply["Body"].read()
    assert reply["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
    return body


def verify(client):
    names = keys(client)
    assert len(names) == 4, names
    manifest = next(k for k in names if k.endswith("manifest.json"))
    raw = read(client, manifest)
    assert read(client, manifest.replace(".json", ".checksum")) == hashlib.md5(raw).hexdigest().encode()
    document = json.loads(raw)
    assert document["sourceBucket"] == "warehouse" and document["destinationBucket"] == "arn:aws:s3:::reports"
    assert (
        document["fileSchema"]
        == "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag, StorageClass"
    )
    (file,) = document["files"]
    assert (
        read(client, next(k for k in names if k.endswith("symlink.txt")))
        == f"s3://reports/{file['key']}\n".encode()
    )
    data = read(client, file["key"])
    assert len(data) == file["size"] and hashlib.md5(data).hexdigest() == file["MD5checksum"]
    rows = list(csv.reader(io.StringIO(gzip.decompress(data).decode())))
    assert len(rows) == 2 and all(r[0] == "warehouse" and unquote(r[1]) == obj["Key"] for r in rows)
    assert rows[0][2:6] == [marker, "true", "true", ""]
    assert rows[1][2:6] == [version, "false", "false", "6"]
    assert rows[1][7:] == [hashlib.md5(b"secret").hexdigest(), "STANDARD"]
    assert client.get_object(**obj, VersionId=version)["Body"].read() == b"secret"
    return names


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, CUTIE_INVENTORY_BUCKET="reports"):
    root = Path(folder)
    previous = Path(os.getenv("CUTIE_PRE_INVENTORY_BIN", binary))
    with start(root / "plain", previous) as (s3, _, _):
        s3.create_bucket(**source, ObjectLockEnabledForBucket=True)
        s3.create_bucket(**target)
        s3.put_object(**source, Key="ignore", Body=b"skipped")
        version = s3.put_object(**obj, Body=b"secret", ObjectLockLegalHoldStatus="ON")["VersionId"]
        marker = s3.delete_object(**obj)["VersionId"]
    with start(root / "plain") as (s3, _, _):
        reject(
            "InvalidArgument",
            s3.put_bucket_inventory_configuration,
            **ident,
            InventoryConfiguration=dict(plan, Id="other"),
        )
        reject("InvalidArgument", s3.list_bucket_inventory_configurations, **source, ContinuationToken="bad")
        reject("NoSuchConfiguration", s3.delete_bucket_inventory_configuration, **ident)
        reject(
            "AccessDenied",
            s3.put_bucket_inventory_configuration,
            **ident,
            InventoryConfiguration=dict(
                plan,
                Destination={"S3BucketDestination": {"Bucket": "arn:aws:s3:::warehouse", "Format": "CSV"}},
            ),
        )
        reject(
            "NotImplemented",
            s3.put_bucket_inventory_configuration,
            **ident,
            InventoryConfiguration=dict(plan, OptionalFields=["EncryptionStatus"]),
        )
        s3.put_bucket_inventory_configuration(**ident, InventoryConfiguration=plan)
        reject("BucketNotEmpty", s3.delete_bucket, **target)
        assert s3.get_bucket_inventory_configuration(**ident)["InventoryConfiguration"] == plan
        listing = s3.list_bucket_inventory_configurations(**source)
        assert not listing["IsTruncated"] and listing["InventoryConfigurationList"] == [plan]
        deadline = time.monotonic() + 15
        while not keys(s3):
            assert time.monotonic() < deadline
            time.sleep(0.1)
        names = verify(s3)
        s3.delete_bucket_inventory_configuration(**ident)
        reject("NoSuchConfiguration", s3.get_bucket_inventory_configuration, **ident)
        assert names == verify(s3)
        for n in range(101):
            name = f"off-{n:03}"
            s3.put_bucket_inventory_configuration(
                **source, Id=name, InventoryConfiguration=dict(plan, Id=name, IsEnabled=False)
            )
        first = s3.list_bucket_inventory_configurations(**source)
        assert first["IsTruncated"] and len(first["InventoryConfigurationList"]) == 100
        second = s3.list_bucket_inventory_configurations(
            **source, ContinuationToken=first["NextContinuationToken"]
        )
        assert not second["IsTruncated"] and [v["Id"] for v in second["InventoryConfigurationList"]] == [
            "off-100"
        ]
        reject(
            "InvalidArgument",
            s3.list_bucket_inventory_configurations,
            **target,
            ContinuationToken=first["NextContinuationToken"],
        )
    print(
        "Held historical version, marker, filtered CSV, manifest, link, report checksums and schedule deletion passed"
    )

    def command(directory, *args, profile=None, fail=False):
        env = dict(
            os.environ,
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=os.urandom(24).hex(),
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_DATA=str(directory),
        )
        env.pop("CUTIE_SECURITY_FILE", None)
        if profile:
            env["CUTIE_SECURITY_FILE"] = str(profile)
        result = subprocess.run([binary, *args], env=env, capture_output=True, timeout=30)
        assert bool(result.returncode) == fail, result.stderr[-240:]
        return result.stdout

    # A rejection of the last file must roll back both the report and its earlier parts.
    pending = root / "pending"
    with (root / "failed").open("wb") as log, start(pending, error_log=log) as (s3, _, _):
        s3.create_bucket(**source)
        s3.create_bucket(**target, ObjectLockEnabledForBucket=True)
        s3.put_object_lock_configuration(
            **target,
            ObjectLockConfiguration=dict(
                ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=2))
            ),
        )
        s3.put_object(**obj, Body=b"first")
        policy = dict(
            Version="2012-10-17",
            Statement=[
                dict(
                    Effect="Deny",
                    Principal="*",
                    Action="s3:PutObject",
                    Resource="arn:aws:s3:::reports/inventory/warehouse/audit/hive/*",
                )
            ],
        )
        s3.put_bucket_policy(**target, Policy=json.dumps(policy))
        active = dict(plan, IncludedObjectVersions="Current", Schedule={"Frequency": "Weekly"})
        s3.put_bucket_inventory_configuration(**ident, InventoryConfiguration=active)
        deadline = time.monotonic() + 15
        while b'"status":500' not in (root / "failed").read_bytes():
            assert time.monotonic() < deadline
            time.sleep(0.1)
        assert not keys(s3) and not s3.list_object_versions(**target).get("Versions")
        s3.delete_bucket_policy(**target)
    db = pending / "cutie.db"
    with sqlite3.connect(db) as conn:
        due = conn.execute("SELECT due FROM inventory_jobs").fetchone()[0]
        assert 0 < due - time.time() <= 301
        conn.execute("UPDATE inventory_jobs SET due=0")
    # Keep the complete report unpublished under low space, then resume the
    # same queued job after encryption with the reserve back at normal.
    low = root / "low-space"
    with patch.dict(os.environ, CUTIE_RESERVE_MIB=str(2**44-1)), low.open("wb") as log, start(
        pending, error_log=log
    ) as (s3, _, _):
        deadline = time.monotonic() + 15
        while b'"status":503' not in low.read_bytes():
            assert time.monotonic() < deadline
            time.sleep(0.1)
        assert not keys(s3) and not s3.list_object_versions(**target).get("Versions")
    with sqlite3.connect(db) as conn:
        due = conn.execute("SELECT due FROM inventory_jobs").fetchone()[0]
        assert 0 < due - time.time() <= 301
        conn.execute("UPDATE inventory_jobs SET due=0")
    with patch.dict(os.environ):
        del os.environ["CUTIE_INVENTORY_BUCKET"]
        with start(pending) as (s3, _, _):
            assert s3.get_bucket_inventory_configuration(**ident)["InventoryConfiguration"] == active
            reject(
                "AccessDenied", s3.put_bucket_inventory_configuration, **ident, InventoryConfiguration=active
            )
            assert not keys(s3)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    settings = dict(
        certificate=str(root / "cert"),
        private_key=str(root / "private"),
        db_key_file=str(root / "key"),
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
        users=[],
        protected_buckets=[],
    )
    profile.write_text(json.dumps(settings))
    secure = root / "secure"
    command(secure, "--encrypt-copy", db, profile=profile)
    command(secure, "--verify-copy", db, profile=profile)
    with (root / "audit").open("wb") as log, server(secure, security=root, error_log=log) as (s3, _):
        deadline = time.monotonic() + 12
        while not keys(s3):
            assert time.monotonic() < deadline
            time.sleep(0.1)
        delivered = keys(s3)
        assert len(delivered) == 4
        for name in delivered:
            head = s3.head_object(**target, Key=name)
            assert head["ObjectLockMode"] == "COMPLIANCE"
            reject("AccessDenied", s3.delete_object, **target, Key=name, VersionId=head["VersionId"])
        csv_file = next(k for k in delivered if k.endswith(".csv.gz"))
        assert gzip.decompress(read(s3, csv_file)).count(b"\n") == 1
        s3.put_bucket_inventory_configuration(**ident, InventoryConfiguration=active)
    jobs = [json.loads(row) for row in (root / "audit").read_text().splitlines() if row.startswith("{")]
    assert (
        sum(j.get("request", {}).get("operation") == "InventoryDelivery" and j["status"] == 200 for j in jobs)
        == 1
    )
    assert json.loads(command(secure, "--check-all", profile=profile))["verified"]
    with server(secure, security=root, error_log=subprocess.DEVNULL) as (s3, _):
        assert keys(s3) == delivered
        assert s3.get_bucket_inventory_configuration(**ident)["InventoryConfiguration"] == active
        # Both schedulers can use the same ID and protected destination.
        analysis = dict(
            Id=ident["Id"],
            StorageClassAnalysis={"DataExport": {"OutputSchemaVersion": "V_1", "Destination": {
                "S3BucketDestination": {"Bucket": "arn:aws:s3:::reports", "Format": "CSV"}
            }}},
        )
        s3.put_bucket_analytics_configuration(**ident, AnalyticsConfiguration=analysis)
        deadline = time.monotonic() + 15
        while not (new := set(keys(s3)) - set(delivered)):
            assert time.monotonic() < deadline
            time.sleep(0.1)
        (report,) = new
        assert report.startswith("warehouse/audit/analytics/")
        head = s3.head_object(**target, Key=report)
        assert head["ObjectLockMode"] == "COMPLIANCE"
        reject("AccessDenied", s3.delete_object, **target, Key=report, VersionId=head["VersionId"])
        content = read(s3, report)
        s3.delete_bucket_analytics_configuration(**ident)
        assert s3.get_bucket_inventory_configuration(**ident)["InventoryConfiguration"] == active
    assert json.loads(command(secure, "--check-all", profile=profile))["verified"]
    with server(secure, security=root, error_log=subprocess.DEVNULL) as (s3, _):
        assert read(s3, report) == content
        assert set(keys(s3)) == set(delivered) | {report}
    print("Encrypted analytics and inventory with matching IDs retained separate COMPLIANCE reports")
    (root / "password").write_text(os.urandom(32).hex())
    settings["users"] = [
        dict(
            name="reader",
            access_key="reader",
            secret_file=str(root / "password"),
            role="reader",
            buckets=["reports"],
        )
    ]
    profile.write_text(json.dumps(settings))
    command(secure, profile=profile, fail=True)
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE inventory_jobs SET config='{}'")
    assert not json.loads(command(pending, "--check-all", fail=True))["verified"]
    print(
        "Denied final file rolled back, disabled operator gate, encrypted retry, WORM and damaged plan passed"
    )
