"""Refuse inconsistent retention metadata even when all body digests match."""

import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile

from check_bodies import check, digest
from local_store import binary, start, test_certificate


def command(folder, *args, profile=None, executable=binary):
    env = dict(
        os.environ,
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secrets.token_hex(32),
        CUTIE_DATA=str(folder),
        CUTIE_BIND="127.0.0.1:0",
    )
    env.pop("CUTIE_SECURITY_FILE", None)
    if profile:
        env["CUTIE_SECURITY_FILE"] = str(profile)
    result = subprocess.run([executable, *args], env=env, capture_output=True, timeout=10)
    assert b"private-name" not in result.stdout + result.stderr
    assert b"locked-archive" not in result.stdout + result.stderr
    return result


def damage(path, sql):
    db = sqlite3.connect(path / "cutie.db")
    with db:
        assert db.execute(sql).rowcount > 0
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    db.close()


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    source = root / "source"
    bucket = dict(Bucket="locked-archive")
    obj = dict(**bucket, Key="private-name")
    prior = Path(os.getenv("CUTIE_PRE_LOCK_CHECK_BIN", binary))
    with start(source, prior) as (s3, _, _):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="separate")
        s3.put_object_lock_configuration(
            **bucket,
            ObjectLockConfiguration=dict(
                ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=5))
            ),
        )
        old = s3.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON")
        s3.delete_object(**obj)
        s3.create_multipart_upload(**obj, ObjectLockLegalHoldStatus="ON")
    with start(source) as (s3, _, _):
        assert s3.get_object_legal_hold(**obj, VersionId=old["VersionId"])["LegalHold"]["Status"] == "ON"
    assert json.loads(command(source, "--check-all").stdout)["verified"]
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            dict(
                certificate=str(root / "cert"),
                private_key=str(root / "private"),
                db_key_file=str(root / "key"),
                users=[],
                protected_buckets=[],
            )
        )
    )
    bad = [
        "UPDATE history SET until_ms=NULL WHERE hold=1",
        "UPDATE history SET mode=NULL WHERE hold=1",
        "UPDATE history SET mode='UNKNOWN' WHERE hold=1",
        "UPDATE history SET until_ms=-1 WHERE hold=1",
        "UPDATE history SET until_ms=253402300800000 WHERE hold=1",
        "UPDATE history SET hold=2 WHERE hold=1",
        "UPDATE history SET hold=1 WHERE etag IS NULL",
        "UPDATE versioning SET locked=0",
        "UPDATE versioning SET locked=2",
        "UPDATE versioning SET days=0",
        "UPDATE versioning SET days=0.5",
        "UPDATE versioning SET days=NULL,years=101",
        "UPDATE versioning SET mode='unsupported'",
        "UPDATE upload_locks SET mode='COMPLIANCE'",
        "UPDATE upload_locks SET hold=2",
        "UPDATE upload_locks SET until_ms=1000",
    ]
    for index, sql in enumerate(bad):
        fixture = root / str(index)
        shutil.copytree(source, fixture)
        damage(fixture, sql)
        before = digest(fixture)
        if not index and prior != binary:
            assert json.loads(command(fixture, "--check-all", executable=prior).stdout)["verified"]
        report = check(fixture, bucket["Bucket"], verified=False)
        assert report["history"]["mismatched"] == 0
        assert check(fixture, "separate")["verified"]
        result = command(fixture, "--check-all")
        assert result.returncode and json.loads(result.stdout)["failed_buckets"] == 1
        output = root / f"copy-{index}"
        assert command(output, "--encrypt-copy", fixture / "cutie.db", profile=profile).returncode
        assert not (output / "cutie.db").exists() and before == digest(fixture)
        refused = command(fixture)
        assert refused.returncode and b"inconsistent object lock metadata" in refused.stderr
    damage(source, "UPDATE history SET until_ms=1000 WHERE hold=1")
    assert json.loads(command(source, "--check-all").stdout)["verified"]
    with start(source) as (s3, _, _):
        assert s3.get_object(**obj, VersionId=old["VersionId"])["Body"].read() == b"held"
    print(f"Object Lock rejected {len(bad)} intact-body fixtures at startup, offline check and key rotation")

    # The same offline gates must catch changes made by an older tag writer.
    with start(source) as (s3, _, _):
        s3.put_bucket_tagging(**bucket, Tagging={"TagSet": [{"Key": "team", "Value": "sealed"}]})
        s3.put_bucket_abac(**bucket, AbacStatus={"Status": "Enabled"})
        s3.put_bucket_policy(**bucket, Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny", "Principal": "*", "Action": "s3:GetObjectVersion",
                "Resource": "arn:aws:s3:::locked-archive/*",
                "Condition": {"StringEquals": {"s3:BucketTag/team": "sealed"}},
            }],
        }))
    assert json.loads(command(source, "--check-all").stdout)["verified"]
    for index, sql in enumerate([
        "DELETE FROM bucket_settings WHERE kind='abac'",
        "DELETE FROM bucket_settings WHERE kind='tags'",
        "UPDATE bucket_settings SET value=replace(value,'sealed','open') WHERE kind='tags'",
        "UPDATE bucket_settings SET value='null' WHERE kind='abac'",
        "UPDATE bucket_settings SET value='{}' WHERE kind='policy'",
    ]):
        fixture = root / f"policy-{index}"
        shutil.copytree(source, fixture)
        damage(fixture, sql)
        before = digest(fixture)
        assert not check(fixture, bucket["Bucket"], verified=False)["verified"]
        assert check(fixture, "separate")["verified"]
        result = command(fixture, "--check-all")
        assert result.returncode and json.loads(result.stdout)["failed_buckets"] == 1
        output = root / f"blocked-{index}"
        assert command(output, "--encrypt-copy", fixture / "cutie.db", profile=profile).returncode
        assert not (output / "cutie.db").exists() and before == digest(fixture)
        refused = command(fixture)
        assert refused.returncode and b"inconsistent bucket policy metadata" in refused.stderr
    print("Bucket policy and tag binding rejected five inconsistent copies at check, startup and rekey")
