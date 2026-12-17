"""Restore held and staged parts through rotation and an independent snapshot key."""

import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import binary, test_certificate

from recovery import server

hybrid = os.environ.get("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
extended = "--extended" in sys.argv
wide = "--wide" in sys.argv
copy = "--copy" in sys.argv
assert sum((wide, extended, copy)) <= 1
if copy:
    count = 4 if "--large" in sys.argv else 13
else:
    count = 17 if extended else (1 if wide else 3)
size = 64 if wide else (32 if extended or "--large" in sys.argv else 5)


def profile(dir):
    dir.mkdir()
    test_certificate(dir / "cert", dir / "private")
    (dir / "key").write_bytes(os.urandom(32))
    (dir / "profile.json").write_text(
        json.dumps(
            dict(
                certificate=str(dir / "cert"),
                private_key=str(dir / "private"),
                db_key_file=str(dir / "key"),
                hybrid_only=hybrid,
                users=[],
                protected_buckets=[],
            )
        )
    )
    return dir


def offline(root, key, *args, fail=False):
    env = dict(
        os.environ,
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secrets.token_hex(32),
        CUTIE_DATA=str(root),
        CUTIE_SECURITY_FILE=str(key / "profile.json"),
        CUTIE_BIND="127.0.0.1:0",
    )
    proc = subprocess.run([binary, *args], env=env, capture_output=True, timeout=120)
    assert bool(proc.returncode) == fail, (proc.stderr[-240:], proc.stdout[-200:])
    return proc.stdout.splitlines()[-1] if proc.stdout else b""


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    old, new, dr = [profile(root / x) for x in ("old", "new", "dr")]
    src, dst, snap, ready = [root / x for x in ("src", "dst", "snap", "ready")]
    bucket = dict(Bucket="archive")
    obj = dict(**bucket, Key="receipt")

    def start(s3):
        return dict(
            **obj,
            UploadId=s3.create_multipart_upload(
                **obj, ChecksumAlgorithm="SHA256", ObjectLockLegalHoldStatus="ON"
            )["UploadId"],
        )

    def write(s3, u, n, data):
        c = base64.b64encode(hashlib.sha256(data).digest()).decode()
        r = s3.upload_part(**u, PartNumber=n, Body=data, ChecksumSHA256=c)
        assert r["ChecksumSHA256"] == c
        return dict(PartNumber=n, ETag=r["ETag"], ChecksumSHA256=c)

    def complete(s3, u, parts):
        return s3.complete_multipart_upload(**u, MultipartUpload={"Parts": parts})["VersionId"]

    def verify(s3, u, n, data, version):
        r = s3.get_part(**u, PartNumber=n, ChecksumMode="ENABLED")
        assert r.get("VersionId") == version and r["Body"].read() == data
        assert r["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(data).digest()).decode()
        assert r["MultipartUploadStatus"] == ("COMPLETED" if version else "IN_PROGRESS")

    data = [os.urandom(size * 1024**2) for _ in range(count)]
    with (root / "audit").open("wb") as audit:
        if copy:
            os.environ["CUTIE_COPY_PART_MIB"] = str(count * size)
        if wide:
            os.environ["CUTIE_PART_MIB"] = "64"
        if extended:
            os.environ["CUTIE_MULTIPART_MIB"] = "768"
        previous = os.environ.get("CUTIE_PRE_WIDE_BIN") if wide or copy else None
        if previous:
            with patch("recovery.release", Path(previous).resolve(strict=True)), server(
                src, security=old, error_log=audit
            ) as (s3, _):
                s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
                up = start(s3)
                write(s3, up, 1, b"old")
        with server(src, security=old, error_log=audit, read_timeout=60) as (s3, _):
            if not previous:
                s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
                up = start(s3)
            v = complete(s3, up, [write(s3, up, i, d) for i, d in enumerate(data, 1)])
            s3.delete_object(**obj)
            pending = start(s3)
            staged = data[0]
            if copy:
                staged = b"".join(data)
                part_args = dict(**pending, PartNumber=1)
                try:
                    s3.upload_part(**part_args, Body=staged, ChecksumAlgorithm="SHA256")
                except ClientError as exc:
                    assert exc.response["Error"]["Code"] == "EntityTooLarge", exc
                else:
                    raise AssertionError("copy limit raised the network upload limit")
                copied = s3.upload_part_copy(**part_args, CopySource=dict(**obj, VersionId=v))
                assert copied["CopySourceVersionId"] == v
                result = copied["CopyPartResult"]
                assert result["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(staged).digest()).decode()
                part = dict(PartNumber=1, ETag=result["ETag"], ChecksumSHA256=result["ChecksumSHA256"])
            else:
                part = write(s3, pending, 1, staged)
        if copy:
            del os.environ["CUTIE_COPY_PART_MIB"]
        if wide:
            del os.environ["CUTIE_PART_MIB"]
        if extended:
            del os.environ["CUTIE_MULTIPART_MIB"]
        receipt = json.loads(offline(dst, new, "--rotate-key", src / "cutie.db", old / "profile.json"))
        with (dst / "cutie.db").open("rb") as db:
            assert hashlib.file_digest(db, "sha256").hexdigest() == receipt["snapshot_sha256"]
        offline(dst, new, "--verify-copy", src / "cutie.db", old / "profile.json")
        offline(dst, old, "--check-all", fail=True)
        with server(dst, security=new, error_log=audit) as (s3, _):
            assert s3.get_object_legal_hold(**obj, VersionId=v)["LegalHold"]["Status"] == "ON"
            receipt = json.loads(offline(snap, dr, "--snapshot", dst / "cutie.db", new / "profile.json"))
        with server(snap, security=dr, error_log=audit, snapshot=receipt["snapshot_sha256"]) as (s3, _):
            verify(s3, up, count, data[-1], v)
            assert s3.get_object_legal_hold(**obj, VersionId=v)["LegalHold"]["Status"] == "ON"
        offline(ready, dr, "--restore-snapshot", snap / "cutie.db", receipt["snapshot_sha256"])
        assert json.loads(offline(ready, dr, "--check-all"))["verified"]
        with server(ready, security=dr, error_log=audit) as (s3, _):
            for i, d in enumerate(data, 1):
                verify(s3, up, i, d, v)
            verify(s3, pending, 1, staged, None)
            v2 = complete(s3, pending, [part])
            verify(s3, pending, 1, staged, v2)
            for version in (v, v2):
                try:
                    s3.delete_object(**obj, VersionId=version)
                except ClientError as e:
                    assert e.response["Error"]["Code"] == "AccessDenied"
                else:
                    raise AssertionError("held version lost")
    events = [json.loads(x) for x in (root / "audit").read_text().splitlines() if x.startswith("{")]
    assert events and (not hybrid or all(x["tls_group"] == "X25519MLKEM768" for x in events))
    assert sum(x["request"]["operation"] == "GetPart" for x in events) == count + 3
    print(f"Three keys, {count * size} MiB held history, {len(staged) // 1024**2} MiB staged resume and {count + 3} GetPart reads passed")
