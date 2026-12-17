"""Use the source S3 rule to control real encrypted replay, then restore the rule."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from replica_follow import HOOK
from replicate_versions import login, profile
from replication import ROLE, configuration
from sealed_parts import setup
from sealed_version import call

from recovery import server


def run(root, previous):
    left, right = root / "left", root / "right"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    journal, points, vault = root / "state", root / "points", root / "vault"
    setup(vault)
    for directory in journal, points:
        directory.mkdir(mode=0o700)
    bucket = dict(Bucket="archive")
    obj = dict(**bucket, Key="docs/alpha")
    if previous:
        with (
            patch("recovery.release", previous),
            server(root / "src", security=left, error_log=subprocess.DEVNULL) as (old, _),
        ):
            old.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
            old.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON")
        print("Previous encrypted release seeded held source before rule registration")
    with (
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (src, _),
        server(root / "dst", security=right, error_log=subprocess.DEVNULL) as (dst, _),
    ):
        if not previous:
            src.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
            src.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON")
        dst.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        src.put_object(**bucket, Key="outside/private", Body=b"outside")
        env = dict(os.environ)
        for client, keys, role, password, prefix in [
            (src, left, "replica_reader", reader, "AWS_"),
            (dst, right, "replica_writer", writer, "CUTIE_REPLICA_"),
        ]:
            env.update({prefix + k: v for k, v in login(client, keys, role, password).items()})
        follow = ["--follow-seconds", "1", "--passes", "1", "--points-dir", points]

        def invoke(*extra, role=ROLE, code=0, pause=None):
            gate = root / secrets.token_hex(8)
            cmd = [sys.executable]
            if pause:
                cmd.extend(["-c", HOOK, gate, "PutObject"])
            cmd.extend(
                [
                    "tools/replicate_versions.py",
                    "--endpoint",
                    src.meta.endpoint_url,
                    "--bucket",
                    "archive",
                    "--ca",
                    left / "cert",
                    "--replica-endpoint",
                    dst.meta.endpoint_url,
                    "--replica-bucket",
                    "archive",
                    "--replica-ca",
                    right / "cert",
                    "--prefix",
                    "docs/",
                    "--state-dir",
                    journal,
                    *extra,
                ]
            )
            if role:
                cmd.extend(["--replication-role", role])
            with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    if pause:
                        for _ in range(3000):
                            if gate.exists() or proc.poll() is not None:
                                break
                            time.sleep(0.01)
                        assert gate.exists()
                        pause()
                        gate.with_suffix(".go").touch()
                    out, err = proc.communicate(timeout=90)
                finally:
                    if proc.poll() is None:
                        proc.kill()
            assert proc.returncode == code, (proc.returncode, out, err)
            assert all(value.encode() not in out + err for value in (ROLE, "docs/alpha", reader, writer))
            if code:
                assert err and not out
                return None
            assert not err
            return json.loads(out)

        def put(*, status="Enabled", prefix="docs/", dest="archive", modern=False):
            cfg = configuration(prefix, status)
            rule = cfg["Rules"][0]
            rule["Destination"]["Bucket"] = "arn:aws:s3:::" + dest
            if modern:
                rule["Filter"] = {"Prefix": rule.pop("Prefix")}
                rule.update(Priority=5, DeleteMarkerReplication={"Status": "Enabled"})
            src.put_bucket_replication(**bucket, ReplicationConfiguration=cfg)
            return cfg

        invoke(*follow, code=1)
        put(status="Disabled")
        invoke(*follow, code=1)
        put(prefix="")
        invoke(*follow, code=1)
        put(dest="foreign")
        invoke(*follow, code=1)
        put()
        invoke(*follow, role=ROLE + "Other", code=1)
        assert not list(journal.iterdir()) and not dst.list_object_versions(**bucket).get("Versions")
        plan = invoke("--plan")
        put(modern=True)
        invoke("--plan-sha256", plan["plan_sha256"], code=1)
        put()
        initial = invoke("--plan-sha256", plan["plan_sha256"])
        assert (
            initial["verified"] == 1 and initial["replication_rule_sha256"] == plan["replication_rule_sha256"]
        )
        assert dst.get_object(**obj)["ObjectLockLegalHoldStatus"] == "ON"
        invoke(*follow, role=None, code=1)
        src.put_object(**obj, Body=b"beta")
        src.delete_object(**obj)
        src.put_object(**obj, Body=b"gamma")
        put(modern=True)
        invoke(*follow, code=1, pause=lambda: src.delete_bucket_replication(**bucket))
        partial = dst.list_object_versions(**bucket)
        assert len(partial["Versions"]) == 2 and not partial.get("DeleteMarkers")
        assert not list(points.iterdir())
        invoke(*follow, code=1)
        saved = put(modern=True)
        result = invoke(*follow)
        assert result["verified"] == 4 and result["markers"] == 1 and result["remaining"] == 0
        assert result["replication_rule_sha256"] != initial["replication_rule_sha256"]
        assert invoke("--check-backlog")["checkpoint_sha256"] == result["checkpoint_sha256"]
        assert dst.get_object(**obj)["Body"].read() == b"gamma"
        assert dst.list_objects_v2(**bucket)["KeyCount"] == 1
        assert len(dst.list_object_versions(**bucket)["Versions"]) == 3
        print(
            "Rule-bound V1 backfill, V2 marker, role, prefix, bucket and plan pins passed; deleted rule stopped next write"
        )
        hint = ["--points-dir", points, "--resume-from", result["checkpoint_sha256"]]
        src.put_object(**obj, Body=b"delta")
        approved = invoke("--plan", *hint)
        assert approved["anchor_sha256"] == hint[-1] and approved["pending"] == 1
        assert approved["plan_sha256"] != invoke("--plan")["plan_sha256"]
        approval = ["--plan-sha256", approved["plan_sha256"]]
        invoke(*approval, code=1)
        invoke(*hint, code=1)
        invoke(*approval, *hint, "--resume-from", "f" * 64, code=1)
        assert dst.get_object(**obj)["Body"].read() == b"gamma"
        assert invoke(*approval, *hint)["advanced"] == 1
        invoke(*approval, *hint, code=1)
        assert dst.get_object(**obj)["Body"].read() == b"delta"
        assert len(dst.list_object_versions(**bucket)["Versions"]) == 4
        print("Checkpoint-bound replay approval rejected omission, changed anchor and reuse")
        snap = call(root / "copy", vault / "key.json", "--snapshot", root / "src/cutie.db", left / "key.json")
    call(
        root / "restore",
        vault / "key.json",
        "--restore-snapshot",
        root / "copy/cutie.db",
        snap["snapshot_sha256"],
    )
    fresh = root / "fresh"
    setup(fresh)
    call(root / "rotated", fresh / "key.json", "--rotate-key", root / "restore/cutie.db", vault / "key.json")
    with server(root / "rotated", security=fresh, error_log=subprocess.DEVNULL) as (cold, _):
        assert cold.get_bucket_replication(**bucket)["ReplicationConfiguration"] == saved
        assert cold.get_object(**obj)["Body"].read() == b"delta"
    print("Replication rule survived encrypted restore and DB key rotation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        run(Path(tmp), args.previous)
