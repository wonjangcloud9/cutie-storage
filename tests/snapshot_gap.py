"""Measure changes after a recovery point, before shipping the next encrypted generation."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from provider_archive import ProviderArchive
from sealed_parts import setup

from recovery import release, server


def exercise(root, previous):
    primary = setup(root / "primary")
    recovery = setup(root / "recovery")
    env = dict(os.environ, CUTIE_SECURITY_FILE=str(recovery))
    live = root / "live"
    obj = {"Bucket": "records", "Key": "private/보존"}
    file = {"Bucket": "attachments", "Key": "sensitive"}
    data = os.urandom(262145)
    updated = data[:-1] + bytes([data[-1] ^ 1])
    with server(live, security=primary.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="attachments")
        version = s3.put_object(**obj, Body=data)["VersionId"]
        marker = s3.delete_object(**obj)["VersionId"]
        s3.put_object(**file, Body=data)
        s3.put_object(Bucket="attachments", Key="removed", Body=b"old")
        upload = dict(**file, UploadId=s3.create_multipart_upload(**file)["UploadId"])
        s3.upload_part(**upload, PartNumber=1, Body=data)
        with patch("provider_archive.binary", previous or release):
            archive = ProviderArchive(root, live, env, primary=primary, resume=True)
        base = root / "snapshot-1" / "cutie.db"
        tool = [sys.executable, "tools/recovery_drill.py", *archive.tool[2:]]

        def capture(name, incremental=True, source=live):
            dest = root / name
            evidence = root / (name + ".json")
            args = ["--base", base] if incremental else []
            raw = subprocess.check_output(
                [
                    *tool,
                    "capture",
                    "--source",
                    source / "cutie.db",
                    "--source-profile",
                    primary,
                    "--binary",
                    release,
                    "--dest",
                    dest,
                    "--generation",
                    "2",
                    "--previous",
                    archive.first,
                    *args,
                ],
                env=env,
                timeout=40,
            )
            evidence.write_bytes(raw)
            evidence.chmod(0o600)
            return [
                *tool,
                "gap",
                "--capture-file",
                root / "capture-1.json",
                "--generation",
                "1",
                "--sha256",
                archive.first,
                "--binary",
                release,
                "--base",
                base,
                "--next-db",
                dest / "cutie.db",
                "--next-capture",
                evidence,
                "--next-sha256",
                json.loads(raw)["snapshot_sha256"],
            ]

        def gap(command, code, replay=False, **settings):
            nonce = os.urandom(32).hex()
            receipt = subprocess.check_output(
                [*archive.tool, "receipt", "--root", archive.archive, "--challenge", nonce], timeout=15
            )
            challenge = os.urandom(32).hex() if replay else nonce
            reply = subprocess.run(
                [*command, "--challenge", challenge],
                input=receipt,
                check=False,
                env=dict(env, **settings),
                capture_output=True,
                timeout=40,
            )
            assert reply.returncode == code, (reply.returncode, reply.stdout, reply.stderr)
            if code == 1:
                assert not reply.stdout
                return
            assert all(name not in reply.stdout for name in (b"private", b"sensitive", version.encode()))
            if "--prometheus" in command:
                assert archive.first.encode() not in reply.stdout
                return dict(line.split() for line in reply.stdout.decode().splitlines())
            return json.loads(reply.stdout)

        idle = capture("idle")
        assert gap(idle, 0)["generation"] == 1
        gap(idle, 1, replay=True)
        pending = archive.archive / ".incoming-resume"
        pending.mkdir(mode=0o700)
        gap(idle, 1)
        pending.rmdir()
        stable = gap([*idle, "--prometheus"], 0)
        assert stable["cutie_snapshot_gap_changed"] == "0"
        assert not gap(capture("independent", False), 0)["changes"]
        s3.put_object_legal_hold(**obj, VersionId=version, LegalHold={"Status": "ON"})
        hold_only = gap(capture("hold-only"), 3)["changes"]
        assert set(hold_only) == {"history", "sealed_history_v1"}, hold_only
        assert hold_only["history"]["protection_changed"] == 1
        assert hold_only["history"]["old_body_bytes"] == hold_only["history"]["new_body_bytes"] == 0
        s3.put_object_legal_hold(**obj, VersionId=version, LegalHold={"Status": "OFF"})
        s3.delete_object(**obj, VersionId=marker)
        s3.put_object_tagging(**obj, VersionId=version, Tagging={"TagSet": [{"Key": "a", "Value": "b"}]})
        s3.put_object_legal_hold(**obj, VersionId=version, LegalHold={"Status": "ON"})
        s3.put_object_retention(
            **obj,
            VersionId=version,
            Retention={
                "Mode": "COMPLIANCE",
                "RetainUntilDate": datetime.now(UTC) + timedelta(days=2),
            },
        )
        s3.put_object(**obj, Body=b"new", ObjectLockLegalHoldStatus="ON")
        s3.delete_object(**obj)
        s3.put_object(**file, Body=updated)
        s3.delete_object(Bucket="attachments", Key="removed")
        s3.put_object(Bucket="attachments", Key="empty", Body=b"")
        s3.upload_part(**upload, PartNumber=1, Body=updated)
        s3.upload_part(**upload, PartNumber=2, Body=b"part")
        changed = capture("next")
        s3.abort_multipart_upload(**upload)
        report = gap(changed, 3)
        metrics = gap([*changed, "--prometheus"], 3)
        assert metrics.keys() == stable.keys()
        assert metrics["cutie_snapshot_gap_protection_changed"] == "1"
        assert metrics['cutie_snapshot_gap_new_body_bytes{table="upload_parts"}'] == str(len(data) + 4)
        assert report["generation"] == 2
        delta = report["changes"]
        assert delta["history"]["protection_changed"] == delta["history"]["added"] == 1
        assert delta["history"]["content_changed"] == 0 and delta["history"]["new_body_bytes"] == 3
        assert delta["history"]["added_with_protection"] == 1
        assert delta["history_tags"]["added"] == 1
        assert delta["delete_markers"]["added"] == delta["delete_markers"]["removed"] == 1
        for table, extra in (("objects", 0), ("upload_parts", 4)):
            row = delta[table]
            assert row["added"] == row["content_changed"] == 1, row
            assert row["new_body_bytes"] == len(data) + extra
        assert delta["objects"]["old_body_bytes"] == len(data) + 3
        assert gap(capture("aborted"), 3)["changes"]["upload_parts"]["removed"] == 1
        next_point = root / "next.json"
        original = next_point.read_bytes()
        next_point.write_bytes(original.replace(b'"generation":2', b'"generation":3'))
        gap(changed, 1)
        next_point.write_bytes(original)
        with server(root / "foreign", security=primary.parent, error_log=subprocess.DEVNULL) as (other, _):
            other.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
            gap(capture("other", False, root / "foreign"), 1)
        gap(changed, 1, CUTIE_SECURITY_FILE=str(primary))
        gap([*changed, "--next-sha256", archive.first], 1)
        gap([*changed, "--next-capture", root / "idle.json"], 1)
        gap([*changed, "--generation", "2"], 1)
        sidecar = root / "next" / "cutie.db-wal"
        sidecar.touch()
        gap(changed, 1)
        sidecar.unlink()
        with (root / "next" / "cutie.db").open("r+b") as file_handle:
            file_handle.write(b"corrupt")
        gap(changed, 1)
        assert s3.get_object(**file)["Body"].read() == updated
        archive.advance(live, incremental=True)
        gap(idle, 1)
        archive.verify_source(live, refuse=True)
    archive.verify_source(live)
    with server(live, security=primary.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.put_object(**file, Body=b"late write")
    archive.verify_source(live, refuse=True)
    print("Stopped preflight passed once, refused a running writer and a later write")
    print("Encrypted idle/full and changed snapshots, lock, markers, tags, parts and corruption passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--previous-binary", type=Path, help="create the first snapshot with an older build"
    )
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as folder,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1"),
    ):
        exercise(Path(folder), args.previous_binary)
        if args.previous_binary:
            print("Prior binary full archive and current incremental comparison passed")
