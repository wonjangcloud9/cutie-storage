"""Disk estimates, refusal before publication and recovery without service secrets."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import release, server

MIB = 1024**2
HIGH = str(2**40)
OBJ = {"Bucket": "archive", "Key": "reserved"}
PENDING = {"Bucket": "archive", "Key": "pending"}


def profile(folder):
    folder.mkdir()
    test_certificate(folder / "cert", folder / "private")
    (folder / "key").write_bytes(os.urandom(32))
    body = {
        "certificate": str(folder / "cert"),
        "private_key": str(folder / "private"),
        "db_key_file": str(folder / "key"),
        "users": [],
        "protected_buckets": [],
        "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
    }
    (folder / "profile.json").write_text(json.dumps(body))
    body = {"db_key_file": str(folder / "key")}
    path = folder / "offline.json"
    path.write_text(json.dumps(body))
    return path


def call(dest, config, *args, reserve="1", fail=False):
    env = dict(
        os.environ,
        CUTIE_DATA=str(dest),
        CUTIE_SECURITY_FILE=str(config),
        CUTIE_RECOVERY_RESERVE_MIB=reserve,
        CUTIE_BIND="127.0.0.1:0",
    )
    for k in ("CUTIE_ACCESS_KEY", "CUTIE_SECRET_KEY"):
        env.pop(k, None)
    p = subprocess.run(
        [release, *args], env=env, capture_output=True, timeout=50, check=False
    )
    assert (p.returncode != 0) == fail, (args, p.stderr)
    return p


def plan(kind, source, *base):
    args = ("--check-recovery", kind, source, *base)
    probe = root / "planned"
    for floor in ("0", "1", HIGH):
        p = call(
            probe, root / "does-not-exist", *args, reserve=floor, fail=floor == HIGH
        )
        assert not probe.exists() and bytes(root) not in p.stdout + p.stderr
        report = json.loads(p.stdout)
        if large and floor == "1":
            print(json.dumps(report))
        assert report["operation"] == kind and report["sufficient"] == (floor != HIGH)
        assert report["source_bytes"] == source.stat().st_size
        assert report["base_bytes"] == (base[0].stat().st_size if base else 0)
        total = source.stat().st_size + report["wal_bytes"]
        predicted = total + (total + 3) // 4
        if kind == "incremental":
            predicted = max(predicted, report["base_bytes"]) + report["base_bytes"]
        if kind == "restore":
            assert report["wal_bytes"] == 0
            predicted = total
        if kind == "repack":
            predicted *= 3
        required = predicted + (int(floor) + 4) * MIB
        assert report["estimated_required_bytes"] == required
        assert report["shortfall_bytes"] == max(0, required - report["available_bytes"])
    return report


def refuse(dest, config, *args):
    p = call(dest, config, *args, reserve=HIGH, fail=True)
    assert b"insufficient recovery space" in p.stderr
    assert not dest.exists()


def last(p):
    return json.loads(p.stdout.splitlines()[-1])


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--large", action="store_true", help="Exercise staged PUT and an 8 MiB pending part"
)
large = parser.parse_args().large
if large:
    os.environ["CUTIE_PUT_MIB"] = "33"

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    old, standby, new = [profile(root / n) for n in ("primary", "standby", "rotated")]
    live = root / "live"
    db = live / "cutie.db"
    body = os.urandom((32 if large else 1) * MIB + 17)
    part = os.urandom(8 * MIB) if large else b"resumable"
    with server(live, security=old.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        held = s3.put_object(
            **OBJ, Body=body, ObjectLockLegalHoldStatus="ON", ChecksumAlgorithm="SHA256"
        )
        upload = dict(
            **PENDING, UploadId=s3.create_multipart_upload(**PENDING)["UploadId"]
        )
        s3.upload_part(**upload, PartNumber=1, Body=part)
        wal = Path(str(db) + "-wal")
        assert plan("snapshot", db)["wal_bytes"] == wal.stat().st_size
        for bad in ("", "-1", "1.5", "+1", str(2**44)):
            output = call(
                root / "invalid", standby, "--snapshot", db, old, reserve=bad, fail=True
            )
            assert (
                b"CUTIE_RECOVERY_RESERVE_MIB" in output.stderr
                and not (root / "invalid").exists()
            )
        full = ("--snapshot", db, old)
        refuse(root / "denied", standby, *full)
        base = root / "full" / "cutie.db"
        stamp = last(call(base.parent, standby, *full))["snapshot_sha256"]
        s3.put_object(**OBJ, Body=b"latest")
        plan("incremental", db, base)
        delta = (*full, base, stamp)
        refuse(root / "denied", standby, *delta)
        tip = root / "delta" / "cutie.db"
        digest = last(call(tip.parent, standby, *delta))["snapshot_sha256"]
    assert hashlib.sha256(base.read_bytes()).hexdigest() == stamp
    plan("restore", tip)
    restore = ("--restore-snapshot", tip, digest)
    refuse(root / "denied", standby, *restore)
    restored = root / "restored"
    assert last(call(restored, standby, *restore))["snapshot_sha256"] == digest
    source = restored / "cutie.db"
    for kind in ("encrypt", "repack"):
        plan(kind, source)
        refuse(root / "denied", new, "--" + kind + "-copy", source, standby)
    rotated = root / "rekey"
    call(rotated, new, "--encrypt-copy", source, standby)
    call(rotated, new, "--verify-copy", source, standby)
    call(rotated, old, "--verify-copy", source, standby, fail=True)
    assert last(call(rotated, new, "--check-all"))["pending_uploads"] == 1
    for action in ("--check-versioning", "--check-parts", "--check-bodies"):
        call(rotated, new, action, "archive")
    call(rotated, new.parent / "profile.json", fail=True)
    alias = root / "alias"
    alias.symlink_to(source)
    call(root / "denied", new, "--check-recovery", "encrypt", alias, fail=True)
    call(root / "denied", new, "--check-recovery", "incremental", source, fail=True)
    # A local binary key provider must not run during planning or a
    # capacity refusal, even if it would have returned the correct key.
    marker = root / "called"
    provider = root / "provider.json"
    program = (
        "import os,sys,pathlib;"
        "assert 'CUTIE_ACCESS_KEY' not in os.environ and 'CUTIE_SECRET_KEY' not in os.environ;"
        "pathlib.Path(sys.argv[1]).touch();sys.stdout.buffer.write(pathlib.Path(sys.argv[2]).read_bytes())"
    )
    command = [sys.executable, "-c", program, str(marker), str(new.parent / "key")]
    provider.write_text(
        json.dumps({"db_key_command": command, "db_key_timeout_seconds": 10})
    )
    call(root / "unused", provider, "--check-recovery", "encrypt", source)
    refuse(root / "unused", provider, "--encrypt-copy", source, standby)
    refuse(root / "unused", provider, "--snapshot", source, standby)
    assert not marker.exists()
    assert last(call(rotated, provider, "--check-all"))["verified"]
    assert marker.is_file()
    marker.unlink()
    for bad in [
        {"db_key_command": command, "unknown": 1},
        {"db_key_file": str(new.parent / "key"), "db_key_command": command},
        {"db_key_command": command, "db_key_timeout_seconds": 121},
    ]:
        provider.write_text(json.dumps(bad))
        call(rotated, provider, "--check-all", fail=True)
        assert not marker.exists()
    credentials = dict(
        os.environ,
        CUTIE_DATA=str(rotated),
        CUTIE_SECURITY_FILE=str(new),
        CUTIE_BIND="127.0.0.1:0",
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=os.urandom(32).hex(),
    )
    for flags in ([], ["--serve-snapshot", digest]):
        result = subprocess.run(
            [release, *flags],
            env=credentials,
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert result.returncode and b"certificate" in result.stderr
    print(
        "Key-only provider, preflight without key invocation and live profile rejection passed"
    )
    previous = Path(os.environ.get("CUTIE_RECOVERY_PREVIOUS", release)).resolve(
        strict=True
    )
    for exe in dict.fromkeys((previous, release)):
        with (
            patch("recovery.release", exe),
            server(rotated, security=new.parent, error_log=subprocess.DEVNULL) as (
                s3,
                _,
            ),
        ):
            assert s3.get_object(**OBJ)["Body"].read() == b"latest"
            version = dict(**OBJ, VersionId=held["VersionId"])
            reply = s3.get_object(**version)
            assert (
                reply["ObjectLockLegalHoldStatus"] == "ON"
                and reply["Body"].read() == body
            )
            assert s3.get_part(**upload, PartNumber=1)["Body"].read() == part
            try:
                s3.delete_object(**version)
            except ClientError as e:
                assert e.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("missing legal hold")
    print(
        "Five recovery plans, WAL, low-space refusals, DB-only credentials, full and incremental restore, rekey, hold and pending part passed"
    )
