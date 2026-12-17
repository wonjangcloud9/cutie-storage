"""Optional isolated replay boundary test. Run after building the release binary."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from replicate_versions import login, profile

from recovery import server

MIB = 1024**2


def exercise(root, extended):
    left, right = root / "origin", root / "target"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    journal = root / "state"
    journal.mkdir(mode=0o700)
    with (
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (source, _),
        server(root / "dst", security=right, error_log=subprocess.DEVNULL) as (target, _),
    ):
        for service in (source, target):
            service.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        env = dict(os.environ)
        for prefix, site, directory, role, password in [
            ("AWS_", source, left, "replica_reader", reader),
            ("CUTIE_REPLICA_", target, right, "replica_writer", writer),
        ]:
            env.update({prefix + k: v for k, v in login(site, directory, role, password).items()})
        command = [
            sys.executable,
            "tools/replicate_versions.py",
            "--endpoint",
            source.meta.endpoint_url,
            "--ca",
            left / "cert",
            "--bucket",
            "archive",
            "--replica-endpoint",
            target.meta.endpoint_url,
            "--replica-ca",
            right / "cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "test/",
            "--state-dir",
            journal,
        ]

        def invoke(*args, reason=None, code=0):
            started = time.monotonic()
            result = subprocess.run([*command, *args], env=env, capture_output=True, check=False, timeout=600)
            if reason:
                assert result.returncode == 1 and not result.stdout and reason in result.stderr, result.stderr
                return None
            assert result.returncode == code, result.stderr
            report = json.loads(result.stdout)
            print(report["scope"], "elapsed seconds", round(time.monotonic() - started, 2))
            return report

        obj = dict(Bucket="archive", Key="test/large")
        part = os.urandom(8 * MIB)
        upload = source.create_multipart_upload(
            **obj, Metadata={"origin": "multipart"}, ObjectLockLegalHoldStatus="ON"
        )
        session = dict(**obj, UploadId=upload["UploadId"])
        parts = []
        checksum = hashlib.sha256()
        for i in range(1, 9):
            result = source.upload_part(**session, PartNumber=i, Body=part)
            parts.append(dict(ETag=result["ETag"], PartNumber=i))
            checksum.update(part)
        source.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
        for i in range(127):
            source.delete_object(Bucket="archive", Key="test/deleted")
        invoke("--plan", reason=b"destination PUT limit exceeded")
        assert not list(journal.iterdir())
        assert not target.list_object_versions(Bucket="archive").get("DeleteMarkers")
        command.extend(["--put-mib", "64"])
        plan = invoke("--plan")
        assert plan["pending"] == 128 and plan["markers"] == 127 and plan["body_bytes"] == 64 * MIB
        report = invoke("--plan-sha256", plan["plan_sha256"])
        assert report["verified"] == 128 and report["markers"] == 127 and not report["remaining"]
        pinned = target.get_object(**obj)
        assert pinned["Metadata"] == {"origin": "multipart"} and pinned["ObjectLockLegalHoldStatus"] == "ON"
        actual = hashlib.sha256()
        for data in pinned["Body"].iter_chunks(chunk_size=MIB):
            actual.update(data)
        assert actual.digest() == checksum.digest()
        assert not invoke("--verify-only")["advanced"]
        state = (journal / "versions.json").read_bytes()
        excess = source.put_object(Bucket="archive", Key="test/overflow", Body=part * 8 + b"x")
        invoke(reason=b"destination PUT limit exceeded")
        source.delete_object(Bucket="archive", Key="test/overflow", VersionId=excess["VersionId"])
        for _ in range(897):
            source.delete_object(Bucket="archive", Key="test/before")
        invoke(reason=b"excessive history")
        assert (journal / "versions.json").read_bytes() == state
        assert not target.list_object_versions(Bucket="archive", Prefix="test/before").get("DeleteMarkers")
        assert not target.list_object_versions(Bucket="archive", Prefix="test/overflow").get("Versions")
        print(
            "128 versions, 64 MiB multipart and 127 consecutive markers verified. 64 MiB + 1 and 1025 rows refused without advancing"
        )

        if extended:
            for _ in range(1023):
                source.delete_object(Bucket="archive", Key="test/before")
            invoke("--history-limit", "2049", reason=b"invalid history limit")
            command.extend(["--history-limit", "2048"])
            plan = invoke("--plan")
            assert plan["pending"] == 1920 and plan["batch"] == 1024
            assert len(plan["capacity"]["sizes"]) == 1024
            first = invoke("--plan-sha256", plan["plan_sha256"], code=3)
            assert first["remaining"] == 896 and first["verified"] == 1152
            points = root / "points"
            points.mkdir(mode=0o700)
            finished = invoke("--follow-seconds", "1", "--passes", "1", "--points-dir", points)
            assert finished["verified"] == 2048 and finished["markers"] == 2047
            pin = finished["checkpoint_sha256"]
            assert invoke("--verify-only")["checkpoint_sha256"] == pin
            recovered = invoke("--replica-only", "--checkpoint-sha256", pin, "--state-dir", points / pin)
            assert recovered["confirmed_history_sha256"] == finished["confirmed_history_sha256"]
            source.delete_object(Bucket="archive", Key="test/before")
            invoke(reason=b"excessive history")
            assert (journal / "versions.json").read_bytes() == (points / pin / "versions.json").read_bytes()
            print(
                "Extended 2048 rows verified across bounded plan and follow passes, restored point matched, 2049 refused"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extended", action="store_true")
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_PUT_MIB="65"),
    ):
        exercise(Path(tmp), args.extended)
