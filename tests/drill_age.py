"""Recovery age, measured restore limits, idle recapture and replay checks."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from provider_archive import ProviderArchive
from sealed_parts import setup

from recovery import release, server


def exercise(root, previous):
    live = root / "live"
    primary = setup(root / "live-key")
    backup = setup(root / "backup-key")
    settings = dict(os.environ, CUTIE_SECURITY_FILE=str(backup))
    obj = dict(Bucket="records", Key="held")
    data = os.urandom(256 * 1024 + 7)
    with server(live, security=primary.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
        version = s3.put_object(**obj, Body=data, ObjectLockLegalHoldStatus="ON")["VersionId"]
        archive = ProviderArchive(root, live, settings, primary=primary, resume=True)

    tool = [sys.executable, "tools/recovery_drill.py", *archive.tool[2:]]
    point = root / "capture-1.json"
    proof = root / "restore-1.json"
    pin = ["--generation", "1", "--sha256", archive.first]

    def invoke(args, *, code=0, packet=b""):
        result = subprocess.run(
            [*tool, *args], input=packet, env=settings, capture_output=True, timeout=45, check=False
        )
        assert result.returncode == code, (result.returncode, result.stderr)
        if code == 1:
            assert not result.stdout
        return result.stdout

    def check(capture=point, drill=proof, *, limits=(900, 300, 60), code=0, prom=False, replay=False):
        nonce = secrets.token_hex(32)
        receipt = subprocess.check_output(
            [*archive.tool, "receipt", "--root", archive.archive, "--challenge", nonce], timeout=20
        )
        options = [
            "check",
            *pin,
            "--capture-file",
            capture,
            "--drill-file",
            drill,
            "--max-point-age",
            str(limits[0]),
            "--max-drill-age",
            str(limits[1]),
            "--max-restore",
            str(limits[2]),
            "--challenge",
            secrets.token_hex(32) if replay else nonce,
        ]
        if prom:
            options.append("--prometheus")
        output = invoke(options, packet=receipt, code=code)
        if prom:
            return dict(line.split() for line in output.decode().splitlines())
        return json.loads(output) if output else None

    assert check()["healthy"]
    # An old receipt can authenticate the same tip, but cannot replace a trial restore.
    if previous:
        legacy = [sys.executable, previous, *archive.tool[2:]]
        nonce = secrets.token_hex(32)
        wire = subprocess.check_output(
            [*archive.tool, "receipt", "--root", archive.archive, "--challenge", nonce], timeout=15
        )
        verified = subprocess.check_output(
            [*legacy, "check-receipt", *pin, "--challenge", nonce], input=wire, timeout=15
        )
        assert json.loads(verified)["status"] == "current"
        with patch.object(archive, "tool", legacy):
            assert check()["healthy"]
        print("Prior receipt reader and producer matched the new recovery check")
    # Move only the checker clock. Never alter the machine clock.
    with patch.object(sys, "path", [str(Path("tools").resolve()), *sys.path]):
        from recovery_drill import evaluate

        limits = argparse.Namespace(
            capture_file=point,
            drill_file=proof,
            generation=1,
            sha256=archive.first,
            max_point_age=900,
            max_drill_age=300,
            max_restore=60,
        )
        import hashlib

        with patch("time.time_ns", return_value=json.loads(proof.read_bytes())["finished_ns"] - 1):
            try:
                evaluate(limits, (root / "transfer").read_bytes(), hashlib.sha256(b"provider").digest())
            except ValueError as exc:
                assert "clock mismatch" in str(exc)
            else:
                raise AssertionError("future restore passed")
    print("Future restore refused with a simulated clock rollback")
    metrics = check(prom=True)
    assert metrics["cutie_recovery_healthy"] == "1"
    assert (
        0
        < int(metrics["cutie_recovery_point_timestamp_seconds"])
        <= int(metrics["cutie_recovery_drill_timestamp_seconds"])
        <= int(metrics["cutie_recovery_checked_timestamp_seconds"])
    )
    check(replay=True, code=1)
    check(limits=(0, 5, 1), code=1)
    check(capture=proof, code=1)
    original = point.read_bytes()
    for bad in [
        original[:-5],
        original.replace(b'"bytes":', b'"bytes":3,"bytes":'),
        original.replace(b'"generation":1', b'"generation":2'),
        b"x" * 4097,
    ]:
        point.write_bytes(bad)
        check(code=1)
    point.write_bytes(original)
    link = root / "link"
    link.symlink_to(proof)
    check(drill=link, code=1)
    proof.chmod(0o644)
    check(code=1)
    proof.chmod(0o600)
    trial = root / "trial-1"
    with server(trial, security=backup.parent, error_log=subprocess.DEVNULL) as (reader, _):
        assert reader.get_object(**obj)["Body"].read() == data
        try:
            reader.delete_object(**obj, VersionId=version)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("lost legal hold")

    def restore(dest, capture=point, binary=release, code=0):
        return invoke(
            [
                "drill",
                *pin,
                "--root",
                archive.archive,
                "--dest",
                dest,
                "--binary",
                binary,
                "--capture-file",
                capture,
            ],
            code=code,
        )

    restore(trial, code=1)
    with patch.dict(settings, CUTIE_SECURITY_FILE=str(primary)):
        restore(root / "bad", code=1)
    assert not (root / "bad" / "cutie.db").exists()
    pending = archive.archive / ".incoming-resume"
    pending.mkdir(mode=0o700)
    assert check(code=3)["alarms"] == ["archive_pending"]
    restore(root / "unfinished", code=1)
    pending.rmdir()
    # Add real elapsed time in front of the actual native verification.
    wrapper = root / "pause"
    wrapper.write_text('#!/bin/sh\nsleep 1.1\nexec "$TRIAL_BINARY" "$@"\n')
    wrapper.chmod(0o700)
    slow = root / "slow.json"
    with patch.dict(settings, TRIAL_BINARY=str(release)):
        slow.write_bytes(restore(root / "slow", binary=wrapper))
    slow.chmod(0o600)
    assert check(drill=slow, limits=(900, 300, 1), code=3)["alarms"] == ["restore"]
    os.utime(point, None)
    os.utime(proof, None)
    stale = check(limits=(1, 1, 60), code=3)
    assert stale["alarms"] == ["point_age", "drill_age"], stale
    metrics = check(limits=(1, 1, 60), code=3, prom=True)
    assert metrics["cutie_recovery_healthy"] == "0" and float(metrics["cutie_recovery_point_age_seconds"]) > 1
    print("Age limits, elapsed restore, private evidence, pending, wrong key, WORM and Prometheus passed")

    idle = root / "idle.json"
    idle.write_bytes(
        invoke(
            [
                "capture",
                "--binary",
                release,
                "--source",
                live / "cutie.db",
                "--source-profile",
                primary,
                "--dest",
                root / "unchanged",
                "--base",
                root / "snapshot-1" / "cutie.db",
                "--previous",
                archive.first,
                "--generation",
                "2",
            ]
        )
    )
    idle.chmod(0o600)
    same = json.loads(idle.read_bytes())
    assert same["idle"] and same["generation"] == 1 and same["snapshot_sha256"] == archive.first
    check(capture=idle, code=1)
    repeated = root / "again.json"
    repeated.write_bytes(restore(root / "again", idle))
    repeated.chmod(0o600)
    assert check(idle, repeated)["healthy"]
    with server(live, security=primary.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.put_object(**obj, Body=b"changed")
        archive.advance(live, incremental=True)
    assert check(code=3)["alarms"] == ["archive_ahead"]
    restore(root / "stale", code=1)
    print(
        "Idle capture kept generation, refused previous drill, verified fresh restore and rejected stale tip"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-tool", type=Path)
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as temp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1"),
    ):
        exercise(Path(temp), args.previous_tool)
