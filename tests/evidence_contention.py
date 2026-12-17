"""Opt-in mixed write trial with held body history, no pass/fail latency threshold."""

import argparse
import hashlib
import json
import os
import secrets
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import boto3
from botocore.exceptions import ClientError
from evidence_capacity import record
from sealed_parts import setup

from recovery import release, server


def exercise(root, previous):
    security = root / "keys"
    setup(security)
    profile = security / "profile.json"
    key = security / "publisher"
    key.write_text(secrets.token_hex(32))
    key.chmod(0o600)
    samples = 40
    bodies = 16
    size = 4 * 1024**2
    limit = bodies * size + samples * 96
    config = json.loads(profile.read_bytes())
    config["users"].append(
        dict(
            name="miyu",
            access_key="miyu",
            secret_file=str(key),
            role="evidence_publisher",
            buckets=["records"],
        )
    )
    config["evidence_limits"] = dict(
        max_versions=100000, max_bytes=limit, puts_per_minute=120, max_retention_days=14
    )
    profile.write_text(json.dumps(config))
    os.environ["CUTIE_SEAL_BODIES"] = "1"
    data = root / "db"
    obj = dict(Bucket="records", Key="retained")
    normal = dict(Bucket="ordinary", Key="live")
    with server(data, security=security, error_log=subprocess.DEVNULL) as (admin, _):
        admin.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
        admin.create_bucket(Bucket="ordinary")
        held = {}
        for _ in range(bodies):
            block = secrets.token_bytes(size)
            saved = admin.put_object(**obj, Body=block, ObjectLockLegalHoldStatus="ON")
            held[saved["VersionId"]] = (saved["ETag"], hashlib.sha256(block).digest())
        assert admin.delete_object(**obj)["DeleteMarker"]
        sync = Barrier(2, timeout=20)

        def measure(label, client, requests, concurrent):
            durations = []
            for params in requests:
                if concurrent:
                    sync.wait()
                start = time.monotonic_ns()
                result = client.put_object(**params)
                durations.append((time.monotonic_ns() - start) / 1e6)
                assert result["ETag"]
            print(
                f"{label}: {len(durations)} PUTs, median {statistics.median(durations):.2f} ms, p95 {sorted(durations)[(95 * samples - 1) // 100]:.2f} ms"
            )

        ordinary = [dict(normal, Body=secrets.token_bytes(4096)) for _ in range(samples)]
        measure("Ordinary alone", admin, ordinary, False)
        with closing(
            boto3.client(
                "s3",
                endpoint_url=admin.meta.endpoint_url,
                verify=str(security / "cert"),
                region_name="us-east-1",
                aws_access_key_id="miyu",
                aws_secret_access_key=key.read_text(),
            )
        ) as publisher:
            publisher.get_object_lock_configuration(Bucket="records")
            with ThreadPoolExecutor(max_workers=2) as pool:
                worker = pool.submit(
                    measure, "Concurrent evidence", publisher, [record() for _ in range(samples)], True
                )
                mixed = [dict(normal, Body=secrets.token_bytes(4096)) for _ in range(samples)]
                measure("Concurrent ordinary", admin, mixed, True)
                worker.result()
            try:
                publisher.put_object(**record())
            except ClientError as error:
                assert error.response["Error"]["Code"] == "InvalidRequest"
            else:
                raise AssertionError("held bodies excluded from quota")

    probe = subprocess.run(
        [release, "--check-evidence", "records", "1"],
        env=dict(os.environ, CUTIE_DATA=str(data), CUTIE_SECURITY_FILE=str(profile)),
        check=False,
        capture_output=True,
        timeout=30,
    )
    assert probe.returncode == 1
    usage = json.loads(probe.stdout)["evidence"]
    assert usage["versions"] == bodies + samples + 1 and usage["delete_markers"] == 1
    assert usage["body_bytes"] == limit and usage["remaining_bytes"] == 0
    assert usage["max_retention_days"] == 14
    if previous:
        command = [previous, "--check-evidence", "records", "1"]
        old_env = dict(os.environ, CUTIE_DATA=str(data), CUTIE_SECURITY_FILE=str(profile))
        rejected = subprocess.run(command, env=old_env, capture_output=True, check=False, timeout=30)
        assert (
            rejected.returncode
            and not rejected.stdout
            and any(field in rejected.stderr for field in (b"puts_per_minute", b"max_retention_days"))
        )
        legacy = root / "compatible.json"
        config["evidence_limits"].pop("max_retention_days")
        if b"puts_per_minute" in rejected.stderr:
            config["evidence_limits"].pop("puts_per_minute")
        legacy.write_text(json.dumps(config))
        old_env["CUTIE_SECURITY_FILE"] = str(legacy)
        report = subprocess.run(command, env=old_env, capture_output=True, check=False, timeout=30)
        assert report.returncode == 1
        before = json.loads(report.stdout)["evidence"]
        assert dict(before, puts_per_minute=120, max_retention_days=14) == usage
        print(
            "Previous binary refused the unsupported limits and matched all durable quota counts without it"
        )

    with server(data, security=security, error_log=subprocess.DEVNULL) as (admin, _):
        assert admin.get_object(**normal)["Body"].read() == mixed[-1]["Body"]
        for version, (etag, sha) in held.items():
            pinned = admin.get_object(**obj, VersionId=version)
            assert pinned["ObjectLockLegalHoldStatus"] == "ON" and pinned["ETag"] == etag
            assert hashlib.sha256(pinned["Body"].read()).digest() == sha
    print("64 MiB held history, exact limit and unrelated writes survived restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--previous",
        type=Path,
        help="trusted binary with quota support predating explicit publisher retention",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder), args.previous)
