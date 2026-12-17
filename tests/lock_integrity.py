"""Refuse inconsistent retention metadata even when all body digests match."""

import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
from unittest.mock import patch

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

    tagged = root / "tagged"
    prior = Path(os.getenv("CUTIE_PRE_TAG_CHECK_BIN", binary))
    tag = "team=private-name"
    with start(tagged, prior) as (s3, _, _):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="plain")
        s3.create_bucket(Bucket="separate")
        s3.put_bucket_tagging(**bucket, Tagging={"TagSet": [{"Key": "team", "Value": "private-name"}]})
        s3.put_object(Bucket="plain", Key="live", Body=b"plain", Tagging=tag)
        held = s3.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON", Tagging=tag)
        s3.delete_object(**obj)
        s3.put_object(**bucket, Key="current", Body=b"live")
        upload = s3.create_multipart_upload(**obj, Tagging=tag)["UploadId"]
    assert json.loads(command(tagged, "--check-all").stdout)["verified"]
    duplicate = """'[{"key":"x","value":"a"},{"key":"x","value":"b"}]'"""
    cases = [
        ("plain", f"UPDATE object_tags SET tags={duplicate}"),
        ("plain", "UPDATE object_tags SET tags='[]'"),
        ("plain", "UPDATE object_tags SET tags='invalid'"),
        ("plain", """UPDATE object_tags SET tags='[{"key":"aws:reserved","value":"v"}]'"""),
        ("plain", """UPDATE object_tags SET tags='[{"key":"team"}]'"""),
        ("plain", "UPDATE object_tags SET tags=x'ff'"),
        ("locked-archive", f"UPDATE history_tags SET tags={duplicate}"),
        ("locked-archive", "UPDATE history_tags SET seq=(SELECT seq FROM history WHERE etag IS NULL)"),
        ("locked-archive", "INSERT INTO object_tags SELECT 'locked-archive','current',tags FROM history_tags"),
        ("locked-archive", f"UPDATE upload_tags SET tags={duplicate}"),
        ("locked-archive", "UPDATE upload_tags SET tags='[]'"),
        ("locked-archive", f"UPDATE bucket_settings SET value={duplicate} WHERE kind='tags'"),
    ]

    def check_damage(label, name, sql, message):
        fixture = root / label
        shutil.copytree(tagged, fixture)
        damage(fixture, sql)
        before = digest(fixture)
        if prior != binary:
            assert json.loads(command(fixture, "--check-all", executable=prior).stdout)["verified"]
        assert check(fixture, "separate")["verified"]
        assert not check(fixture, name, verified=False)["verified"]
        result = command(fixture, "--check-all")
        assert result.returncode and json.loads(result.stdout)["failed_buckets"] == 1
        output = root / f"blocked-{label}"
        assert command(output, "--encrypt-copy", fixture / "cutie.db", profile=profile).returncode
        assert not (output / "cutie.db").exists() and before == digest(fixture)
        refused = command(fixture)
        assert refused.returncode and message in refused.stderr

    for index, (name, sql) in enumerate(cases):
        check_damage(f"tags-{index}", name, sql, b"inconsistent bucket policy metadata")
    with start(tagged) as (s3, _, _):
        expected = [{"Key": "team", "Value": "private-name"}]
        assert s3.get_object_tagging(**obj, VersionId=held["VersionId"])["TagSet"] == expected
        part = s3.upload_part(**obj, UploadId=upload, PartNumber=1, Body=b"new")
        s3.complete_multipart_upload(**obj, UploadId=upload, MultipartUpload={
            "Parts": [{"ETag": part["ETag"], "PartNumber": 1, "ChecksumCRC32": part["ChecksumCRC32"]}]
        })
        assert s3.get_object_tagging(**obj)["TagSet"] == expected
        s3.put_bucket_versioning(Bucket="plain", VersioningConfiguration={"Status": "Enabled"})
        assert s3.get_object_tagging(Bucket="plain", Key="live", VersionId="null")["TagSet"] == expected
    assert json.loads(command(tagged, "--check-all").stdout)["verified"]
    print(f"Rejected {len(cases)} invalid tag fixtures and retained valid tags after upgrade and completion")

    # A structurally valid reference can claim the wrong bucket, or alias
    # a staged ID. Neither changes a part digest or violates a foreign key.
    with start(tagged) as (s3, _, _):
        pending = s3.create_multipart_upload(**obj)["UploadId"]
        assert pending != upload
    for index, statement in enumerate([
        "UPDATE completed_parts SET bucket='nonexistent'",
        "UPDATE completed_parts SET upload=(SELECT id FROM uploads)",
        "UPDATE completed_parts SET upload=''",
    ]):
        check_damage(f"binding-{index}", bucket["Bucket"], statement, b"inconsistent multipart binding metadata")
    # Sparse parts are valid without a composite checksum. Two healthy
    # versions can therefore share no part numbers and still collide by ID.
    with patch.dict(os.environ, AWS_REQUEST_CHECKSUM_CALCULATION="when_required"), start(tagged) as (s3, _, _):
        sparse = s3.create_multipart_upload(**obj)["UploadId"]
        part = s3.upload_part(**obj, UploadId=sparse, PartNumber=2, Body=b"later")
        s3.complete_multipart_upload(**obj, UploadId=sparse, MultipartUpload={
            "Parts": [{"ETag": part["ETag"], "PartNumber": 2}]
        })
    assert json.loads(command(tagged, "--check-all").stdout)["verified"]
    check_damage("alias", bucket["Bucket"],
                 "UPDATE completed_parts SET upload=(SELECT upload FROM completed_parts WHERE number=1) WHERE number=2",
                 b"inconsistent multipart binding metadata")
    print("Rejected four completed part binding inconsistencies before serving and rekey")
