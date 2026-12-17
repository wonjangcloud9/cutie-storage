"""Optional Encrypted upload and legal hold. Allow 8 GiB free with --extended."""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from botocore.exceptions import ReadTimeoutError
from check_bodies import check
from local_store import binary, test_certificate

from recovery import server

parser = argparse.ArgumentParser()
parser.add_argument("--extended", action="store_true")
parser.add_argument("--rss", action="store_true", help="sample server RSS via ps on macOS/Linux")
parser.add_argument("--max-rss-mib", type=int, help="fail if a sampled server peak exceeds this local budget")
args = parser.parse_args()
if args.max_rss_mib is not None:
    if args.max_rss_mib <= 0:
        parser.error("expected a positive RSS budget")
    args.rss = True
peaks = []
mib = 768 if args.extended else 300
os.environ.pop("CUTIE_MULTIPART_MIB", None)
if args.extended:
    os.environ["CUTIE_MULTIPART_MIB"] = str(mib)


@contextmanager
def monitor(proc, phase):
    if not args.rss:
        yield
        return
    stop = threading.Event()

    def sample():
        peak = 0
        while True:
            out = subprocess.check_output(["ps", "-p", str(proc.pid), "-o", "rss="], timeout=5)
            peak = max(peak, int(out))
            if stop.wait(0.25):
                return peak / 1024

    with ThreadPoolExecutor(max_workers=1) as pool:
        sampler = pool.submit(sample)
        try:
            yield
        finally:
            stop.set()
            peaks.append(sampler.result())
            print(f"{phase} peak sampled server RSS (MiB) {peaks[-1]:.1f}")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(json.dumps({
        "certificate": str(root / "cert"), "private_key": str(root / "private"), "db_key_file": str(root / "key"),
        "hybrid_only": True, "users": [], "protected_buckets": []}))
    obj = {"Bucket": "archive", "Key": "report.bin"}
    expected = hashlib.sha256()
    with (root / "report").open("wb") as out:
        for n in range(mib):
            block = os.urandom(1024 * 1024)
            expected.update(block)
            out.write(block)
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log,
            read_timeout=60 if args.extended else 15) as (s3, proc):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        attempt = os.urandom(16).hex()
        timed_out = False
        calls = []
        def attempt_started(**kwargs):
            calls.append(time.monotonic())
        s3.meta.events.register("before-call.s3.CompleteMultipartUpload", attempt_started)
        with monitor(proc, "Upload"):
            try:
                s3.upload_file(str(root / "report"), **obj, ExtraArgs={
                    "CacheControl": "private", "ContentDisposition": 'attachment; filename="report.bin"',
                    "Metadata": {"attempt": attempt}, "ObjectLockLegalHoldStatus": "ON"})
            except ReadTimeoutError:
                # Preserve the original failure even when the write is later visible.
                timed_out = True
                deadline = time.monotonic() + 30
                while not s3.list_object_versions(Bucket=obj["Bucket"], Prefix=obj["Key"]).get("Versions"):
                    if time.monotonic() >= deadline:
                        print("No version observed within 30 seconds after SDK timeout")
                        raise
                    time.sleep(0.25)
        assert len(calls)==1
        print(f"Client completion {time.monotonic()-calls[0]:.3f}s, timeout={timed_out}")
        head = s3.head_object(**obj)
        assert head["Metadata"]["attempt"] == attempt
        assert head["ContentLength"] == mib * 1024 * 1024
        version = head["VersionId"]
        start_write = time.monotonic()
        replacement = s3.put_object(**obj, Body=b"replacement")["VersionId"]
        print(f"Following PUT {time.monotonic()-start_write:.3f}s")
    # Read retained data on the original default limit after restart.
    os.environ.pop("CUTIE_MULTIPART_MIB", None)
    shutil.copytree(root / "db", root / "restore")
    env = dict(os.environ, CUTIE_DATA=str(root / "restore"), CUTIE_SECURITY_FILE=str(root / "profile.json"),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32))
    started = time.monotonic()
    compared = subprocess.check_output([binary, "--verify-copy", root / "db" / "cutie.db", root / "profile.json"],
                                       env=env, timeout=180)
    assert compared == b"Logical copy verified\n"
    elapsed = time.monotonic() - started
    summary = json.loads(subprocess.check_output([binary, "--check-all"], env=env, timeout=180))
    assert summary == {"verified": True, "buckets": 1, "failed_buckets": 0, "pending_uploads": 0,
                           "verified_bytes": mib * 1024**2 + 2 * len(b"replacement")}
    print(f"Logical comparison {elapsed:.2f}s, full body scan {time.monotonic() - started - elapsed:.2f}s")
    report = check(root / "restore", obj["Bucket"], profile=root / "profile.json")
    assert report["history"]["verified_bytes"] == mib * 1024 * 1024 + len(b"replacement")
    assert report["live"]["verified_bytes"] == len(b"replacement")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log, read_timeout=60) as (s3, proc):
        assert s3.get_object(**obj)["Body"].read() == b"replacement"
        old = s3.get_object(**obj, VersionId=version)
        assert old["CacheControl"] == "private" and old["ContentDisposition"] == 'attachment; filename="report.bin"'
        assert old["ObjectLockLegalHoldStatus"] == "ON" and old["Metadata"]["attempt"] == attempt
        actual = hashlib.sha256()
        for block in old["Body"].iter_chunks(1024 * 1024):
            actual.update(block)
        assert actual.digest() == expected.digest()
        with monitor(proc, "Retention update"):
            retained = {"Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(UTC).replace(microsecond=0) + timedelta(days=1)}
            s3.put_object_retention(**obj, VersionId=version, Retention=retained)
            assert s3.get_object_retention(**obj, VersionId=version)["Retention"] == retained
        with monitor(proc, "Reveal and GET"):
            s3.delete_object(**obj, VersionId=replacement)
            current = s3.get_object(**obj)
            assert current["ObjectLockMode"] == "COMPLIANCE"
            assert current["VersionId"] == version and current["ObjectLockLegalHoldStatus"] == "ON"
            actual = hashlib.sha256()
            for block in current["Body"].iter_chunks(1024 * 1024):
                actual.update(block)
            assert actual.digest() == expected.digest()
    summary = json.loads(subprocess.check_output([binary, "--check-all"], env=env, timeout=180))
    assert summary["verified"] and summary["verified_bytes"] == 2 * mib * 1024**2
    if args.max_rss_mib is not None:
        assert max(peaks) <= args.max_rss_mib, peaks
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    if timed_out:
        raise AssertionError("SDK timeout, but committed version, hold and SHA256 verified after restore")
    completion, = [e for e in events if (e["request"] or {}).get("operation") == "CompleteMultipartUpload"]
    if completion["result"].get("checkpoint_deferred"):
        checkpoint, = [line for line in (root / "audit").read_text().splitlines()
                       if line.startswith("multipart WAL checkpoint:")]
        print(checkpoint)
    times = completion["result"]["multipart_ms"]
    assert 0 <= times["total"] - sum(v for k, v in times.items() if k != "total") < 8
    print("Completion phases (ms)", times)
    print(f"{mib} MiB managed upload, offline body check, encrypted restart, retained version SHA256 and headers passed")
