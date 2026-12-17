"""Measure one direct PUT or one network part through an encrypted restart."""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import release, secret, server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--mib", type=int, default=33)
parser.add_argument("--part", action="store_true")
parser.add_argument("--previous", type=Path)
parser.add_argument("--max-rss-mib", type=int)
args = parser.parse_args()
if not 33 <= args.mib <= 768:
    parser.error("expected 33..768 MiB")
previous = args.previous.resolve(strict=True) if args.previous else release
mib = 1024**2
length = mib * args.mib
obj = {"Bucket": "streamed", "Key": "record"}
for var in ("CUTIE_PART_MIB", "CUTIE_PUT_MIB", "CUTIE_MULTIPART_MIB"):
    os.environ.pop(var, None)


def peak(proc, stop):
    values = []
    while True:
        values.append(
            int(
                subprocess.check_output(
                    ["ps", "-p", str(proc.pid), "-o", "rss="], timeout=5
                )
            )
        )
        if stop.wait(0.1):
            return max(values) / 1024


def verify(reply):
    assert reply["ContentLength"] == length
    h = hashlib.sha256()
    with closing(reply["Body"]) as data:
        for block in data.iter_chunks(mib):
            h.update(block)
    assert h.digest() == expected.digest()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    folder = root / "db"
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "users": [],
                "protected_buckets": [],
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            }
        )
    )
    env = dict(
        os.environ,
        CUTIE_DATA=str(folder),
        CUTIE_SECURITY_FILE=str(profile),
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
    )
    payload = root / "payload"
    expected = hashlib.sha256()
    with payload.open("wb") as out:
        for _ in range(args.mib):
            block = os.urandom(mib)
            expected.update(block)
            out.write(block)
    checksum = base64.b64encode(expected.digest()).decode()
    with (
        patch("recovery.release", previous),
        server(folder, security=root, error_log=subprocess.DEVNULL) as (s3, _),
    ):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        old = s3.put_object(**obj, Body=b"previous", ObjectLockLegalHoldStatus="ON")
        if args.part:
            init = s3.create_multipart_upload(
                **obj, ObjectLockLegalHoldStatus="ON", ChecksumAlgorithm="SHA256"
            )
            upload = dict(**obj, UploadId=init["UploadId"])
            s3.upload_part(
                **upload, PartNumber=1, Body=b"replace", ChecksumAlgorithm="SHA256"
            )
    required = json.loads(
        subprocess.check_output(
            [release, "--check-write", obj["Bucket"], str(length)], env=env
        )
    )
    assert required["scratch_bytes"] == length + args.mib * 4 * 16
    kind = "CUTIE_PART_MIB" if args.part else "CUTIE_PUT_MIB"
    settings = {kind: str(args.mib), "CUTIE_MULTIPART_MIB": str(args.mib)}
    with (
        patch.dict(os.environ, settings),
        server(
            folder, security=root, error_log=subprocess.DEVNULL, read_timeout=110
        ) as (s3, proc),
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        stop = threading.Event()
        sampler = pool.submit(peak, proc, stop)
        start = time.monotonic()
        try:
            with payload.open("rb") as stream:
                if args.part:
                    result = s3.upload_part(
                        **upload, PartNumber=1, Body=stream, ChecksumAlgorithm="SHA256"
                    )
                else:
                    result = s3.put_object(
                        **obj,
                        IfMatch=old["ETag"],
                        Body=stream,
                        ChecksumAlgorithm="SHA256",
                        ObjectLockLegalHoldStatus="ON",
                    )
        finally:
            stop.set()
            rss = sampler.result()
        print(
            f"{args.mib} MiB {kind} duration {time.monotonic() - start:.2f}s, peak sampled server RSS {rss:.1f} MiB",
            flush=True,
        )
        assert result["ChecksumSHA256"] == checksum
        assert not list(folder.glob(".upload-*"))
    payload.unlink()
    if args.part:
        with (
            patch.dict(os.environ, {"CUTIE_MULTIPART_MIB": str(args.mib)}),
            (root / "completion.log").open("wb") as log,
            server(folder, security=root, error_log=log, read_timeout=110) as (
                s3,
                worker,
            ),
        ):
            verify(s3.get_part(**upload, PartNumber=1))
            assert s3.head_object(**obj)["VersionId"] == old["VersionId"]
            part = {"PartNumber": 1, "ETag": result["ETag"], "ChecksumSHA256": checksum}
            result = s3.complete_multipart_upload(
                **upload, IfMatch=old["ETag"], MultipartUpload={"Parts": [part]}
            )
            if os.name == "posix":
                # Completion can acknowledge the WAL before the passive checkpoint.
                # Require a clean process exit and measure the drain separately.
                started = time.monotonic()
                worker.terminate()
                assert worker.wait(timeout=60) == 0
                print(
                    f"Post-completion shutdown {time.monotonic() - started:.2f}s",
                    flush=True,
                )
        for line in (root / "completion.log").read_text().splitlines():
            if line.startswith("multipart WAL checkpoint:"):
                print(line, flush=True)
    for version in dict.fromkeys((previous, release)):
        with (
            patch("recovery.release", version),
            server(
                folder, security=root, error_log=subprocess.DEVNULL, read_timeout=110
            ) as (s3, _),
        ):
            reply = s3.get_object(**obj)
            assert (
                reply["VersionId"] == result["VersionId"]
                and reply["ObjectLockLegalHoldStatus"] == "ON"
            )
            verify(reply)
            assert (
                s3.get_object(**obj, VersionId=old["VersionId"])["Body"].read()
                == b"previous"
            )
            try:
                s3.delete_object(**obj, VersionId=result["VersionId"])
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("lost hold")
    report = json.loads(
        subprocess.check_output([release, "--check-all"], env=env, timeout=180)
    )
    assert report["verified"] and report["verified_bytes"] == length * 2 + len(
        b"previous"
    )
    if args.max_rss_mib is not None:
        assert rss <= args.max_rss_mib, rss
    print(
        "Staged checksum, held restart, previous version, SHA256 and offline integrity passed"
    )
