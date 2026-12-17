"""Exercise both history layouts and interrupt an encrypted marker removal."""

import json
import os
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import test_certificate

from recovery import release, secret, server, test_binary

legacy = """CREATE TABLE history(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL REFERENCES versioning(bucket),
 key TEXT NOT NULL, id TEXT NOT NULL, updated INTEGER NOT NULL,
 etag TEXT, mime TEXT, metadata TEXT, data BLOB, crc32 TEXT, sha256 TEXT,
 hold INTEGER NOT NULL DEFAULT 0, mode TEXT, until_ms INTEGER,
 UNIQUE(bucket,key,id), CHECK((etag IS NULL)=(data IS NULL)));
CREATE INDEX history_order ON history(bucket,key,seq DESC);"""
obj = {"Bucket": "preserved", "Key": "record"}
blocks = [os.urandom(5 * 1024**2 + 1), os.urandom(262145)]
previous = Path(os.getenv("CUTIE_PRE_HISTORY_BIN", release)).resolve()


def profile(folder):
    folder.mkdir()
    test_certificate(folder / "cert", folder / "private")
    (folder / "key").write_bytes(os.urandom(32))
    p = folder / "profile.json"
    p.write_text(
        json.dumps(
            {
                "certificate": str(folder / "cert"),
                "private_key": str(folder / "private"),
                "db_key_file": str(folder / "key"),
                "users": [],
                "protected_buckets": [],
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            }
        )
    )
    return p


def command(dest, profile, *args, fail=False):
    env = dict(
        os.environ,
        CUTIE_DATA=str(dest),
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
        CUTIE_SECURITY_FILE=str(profile),
    )
    result = subprocess.run(
        [release, *args], env=env, check=False, capture_output=True, text=True
    )
    assert (result.returncode != 0) == fail, result.stderr
    if fail:
        assert not (dest / "cutie.db").exists()
    return result.stdout


def read(s3, **kwargs):
    reply = s3.get_object(**obj, **kwargs)
    with closing(reply["Body"]) as body:
        return body.read()


def check_marker(s3):
    try:
        s3.head_object(**obj)
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 404
    else:
        raise AssertionError("marker missing")
    listing = s3.list_object_versions(Bucket=obj["Bucket"])
    assert any(
        m["IsLatest"] and m["VersionId"] == marker for m in listing["DeleteMarkers"]
    )
    assert read(s3, VersionId=version) == b"".join(blocks)
    assert (
        s3.get_object_legal_hold(**obj, VersionId=version)["LegalHold"]["Status"]
        == "ON"
    )


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    plain, encrypted, repacked = (root / x for x in ("plain", "encrypted", "repacked"))
    one, two = profile(root / "one"), profile(root / "two")
    with patch("recovery.release", previous), server(plain):
        pass
    with closing(sqlite3.connect(plain / "cutie.db")) as db:
        if previous == release:
            assert db.execute("PRAGMA table_info(history)").fetchall()[-1][1] == "data"
            db.executescript("DROP TABLE history;" + legacy)
        assert db.execute("PRAGMA table_info(history)").fetchall()[8][1] == "data"
    with patch("recovery.release", previous), server(plain) as (s3, _):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        session = dict(
            **obj,
            UploadId=s3.create_multipart_upload(
                **obj,
                ChecksumAlgorithm="SHA256",
                ObjectLockLegalHoldStatus="ON",
                Tagging="team=ops",
                Metadata={"batch": "retained"},
            )["UploadId"],
        )
        parts = []
        for n, data in enumerate(blocks, 1):
            p = s3.upload_part(
                **session, PartNumber=n, Body=data, ChecksumAlgorithm="SHA256"
            )
            parts.append(
                {
                    "PartNumber": n,
                    "ETag": p["ETag"],
                    "ChecksumSHA256": p["ChecksumSHA256"],
                }
            )
        version = s3.complete_multipart_upload(
            **session, MultipartUpload={"Parts": parts}
        )["VersionId"]
        marker = s3.delete_object(**obj)["VersionId"]
        extra = s3.delete_object(**obj)["VersionId"]
        s3.delete_object(**obj, VersionId=extra)
    with server(plain) as (s3, _):
        check_marker(s3)
        held = dict(**obj, VersionId=version)
        until = datetime.now(UTC).replace(microsecond=0) + timedelta(days=2)
        retention = {"Mode": "COMPLIANCE", "RetainUntilDate": until}
        s3.put_object_retention(**held, Retention=retention)
        check_marker(s3)
        assert s3.get_object_retention(**held)["Retention"] == retention
        for n in (262143, 262144, 262145, 0):
            payload = os.urandom(n)
            s3.put_object(**obj, Body=payload)
            assert read(s3) == payload
        last = s3.put_object(**obj, Body=b"x")["VersionId"]
        s3.delete_object(**obj, VersionId=last)
        assert read(s3) == b""
        marker = s3.delete_object(**obj)["VersionId"]
        listing = s3.list_object_versions(Bucket=obj["Bucket"])
        for v in listing["Versions"]:
            if v["VersionId"] != version:
                s3.delete_object(**obj, VersionId=v["VersionId"])
        for m in listing["DeleteMarkers"]:
            if m["VersionId"] != marker:
                s3.delete_object(**obj, VersionId=m["VersionId"])
        spare = s3.delete_object(**obj)["VersionId"]
        s3.delete_object(**obj, VersionId=spare)
        pending = s3.create_multipart_upload(**obj)["UploadId"]
        s3.upload_part(**obj, UploadId=pending, PartNumber=1, Body=blocks[-1])
    source = plain / "cutie.db"
    if os.name == "posix":
        with server(plain):
            command(root / "busy", one, "--repack-copy", source, fail=True)
            assert not (root / "busy" / "cutie.encrypting").exists()
    interrupted = root / "interrupted"
    env = dict(
        os.environ,
        CUTIE_DATA=str(interrupted),
        CUTIE_SECURITY_FILE=str(one),
        CUTIE_TEST_SOURCE=str(source),
        CUTIE_TEST_FAULT="repack-history",
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
        CUTIE_BIND="127.0.0.1:0",
    )
    result = subprocess.run(
        [test_binary(), "--ignored", "--exact", "recovery::convert"],
        env=env,
        timeout=30,
        check=False,
    )
    assert result.returncode == 86 and (interrupted / "cutie.encrypting").exists()
    assert not (interrupted / "cutie.db").exists()
    result = subprocess.run(
        [release], env=env, check=False, capture_output=True, timeout=10
    )
    assert result.returncode and b"unfinished encrypted copy" in result.stderr
    command(interrupted, one, "--repack-copy", source, fail=True)
    command(encrypted, one, "--encrypt-copy", source)
    prior = encrypted / "cutie.db"
    command(root / "bad", two, "--repack-copy", prior, two, fail=True)
    command(repacked, two, "--repack-copy", prior, one)
    command(repacked, two, "--verify-copy", prior, one)
    command(root / "twice", one, "--repack-copy", repacked / "cutie.db", two, fail=True)
    assert json.loads(command(repacked, two, "--check-all"))["verified"]
    with (
        patch("recovery.release", previous),
        server(repacked, security=two.parent) as (s3, _),
    ):
        check_marker(s3)
    with server(repacked, fault="history-lock", security=two.parent) as (s3, proc):
        # Idempotent, authenticated requests must not enter the BLOB rewrite.
        s3.put_object_retention(**held, Retention=retention)
        s3.put_object_legal_hold(**held, LegalHold={"Status": "ON"})
        try:
            s3.put_object_legal_hold(**held, LegalHold={"Status": "OFF"})
        except ConnectionClosedError:
            assert proc.wait(timeout=5) == 86
        else:
            raise AssertionError("lock update fault missed")
    command(repacked, two, "--verify-copy", prior, one)
    with server(repacked, fault="history-reveal", security=two.parent) as (s3, proc):
        try:
            s3.delete_object(**obj, VersionId=marker)
        except ConnectionClosedError:
            assert proc.wait(timeout=5) == 86
        else:
            raise AssertionError("fault missed")
    command(repacked, two, "--verify-copy", prior, one)
    with server(repacked, security=two.parent) as (s3, _):
        check_marker(s3)
        assert s3.list_parts(**obj, UploadId=pending)["Parts"][0]["Size"] == len(
            blocks[-1]
        )
        s3.delete_object(**obj, VersionId=marker)
        assert read(s3) == b"".join(blocks)
        assert read(s3, PartNumber=2) == blocks[-1]
        extended = {"Mode": "COMPLIANCE", "RetainUntilDate": until + timedelta(days=1)}
        s3.put_object_retention(**held, Retention=extended)
        s3.put_object_legal_hold(**held, LegalHold={"Status": "OFF"})
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "OFF"
        assert s3.get_object_retention(**held)["Retention"] == extended
        try:
            s3.put_object_retention(**held, Retention=retention)
        except ClientError as e:
            assert e.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("retention shortened")
        s3.put_object_legal_hold(**held, LegalHold={"Status": "ON"})
        assert read(s3, VersionId=version) == b"".join(blocks)
        assert read(s3, VersionId=version, PartNumber=2) == blocks[-1]
        assert s3.head_object(**obj)["Metadata"] == {"batch": "retained"}
        assert s3.get_object_tagging(**obj)["TagSet"] == [
            {"Key": "team", "Value": "ops"}
        ]
        try:
            s3.delete_object(**obj, VersionId=version)
        except ClientError as e:
            assert e.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("lost legal hold")
    assert json.loads(command(repacked, two, "--check-all"))["verified"]
    with closing(sqlite3.connect(source)) as db:
        db.execute("CREATE INDEX custom ON history(key)")
        db.commit()
    command(root / "custom", one, "--repack-copy", source, fail=True)
    with closing(sqlite3.connect(source)) as db:
        db.execute("DROP INDEX custom")
        db.execute(
            "UPDATE history SET data=zeroblob(length(data)) WHERE etag IS NOT NULL"
        )
        db.commit()
    command(root / "corrupt", one, "--repack-copy", source, fail=True)
print(
    "History layout, encrypted repack, marker rollback, multipart reveal and hold passed"
)
