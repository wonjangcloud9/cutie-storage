"""Cold-restart local acceptance. Operates on its own temporary DB and keys only."""

import hashlib
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from local_store import test_certificate

from recovery import secret, server

mib = 1024**2
os.environ.update(CUTIE_MULTIPART_MIB="768", CUTIE_RESERVE_MIB="512")
obj = {"Bucket": "range-bench", "Key": "fixture"}


def run(root):
    if shutil.disk_usage(root).free < 7 * 1024**3:
        raise RuntimeError(
            "Range acceptance requires at least 7 GiB temporary free space"
        )
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "hybrid_only": True,
                "users": [],
                "protected_buckets": [],
            }
        )
    )
    digest = hashlib.sha256()
    with (root / "audit").open("wb") as log:
        with server(root / "data", security=root, error_log=log, read_timeout=180) as (
            c,
            _,
        ):
            c.create_bucket(Bucket=obj["Bucket"])
            u = dict(
                **obj,
                UploadId=c.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")[
                    "UploadId"
                ],
            )
            parts = []
            for n in range(1, 25):
                data = bytes([n]) * (32 * mib)
                digest.update(data)
                slot = c.upload_part(**u, PartNumber=n, Body=data)
                parts.append(
                    {
                        "PartNumber": n,
                        "ETag": slot["ETag"],
                        "ChecksumCRC32": slot["ChecksumCRC32"],
                    }
                )
            tag = c.complete_multipart_upload(**u, MultipartUpload={"Parts": parts})[
                "ETag"
            ]
        with server(root / "data", security=root, error_log=log, read_timeout=180) as (
            c,
            _,
        ):
            total = 768 * mib
            assert c.head_object(**obj)["ContentLength"] == total
            cases = [
                (n, pos)
                for n in (1, 256 * 1024, 1024 * 1024, 8 * mib, 64 * mib)
                for pos in (0, 1, 2)
            ] * 3
            random.Random(102).shuffle(cases)
            records = []
            for n, pos in cases:
                start = [0, total // 2, total - n][pos]
                now = time.monotonic()
                response = c.get_object(
                    **obj, IfMatch=tag, Range=f"bytes={start}-{start + n - 1}"
                )
                headers = time.monotonic() - now
                with response["Body"] as stream:
                    payload = stream.read()
                elapsed = time.monotonic() - now
                assert (
                    response["ContentRange"] == f"bytes {start}-{start + n - 1}/{total}"
                    and response["ETag"] == tag
                )
                assert response["ResponseMetadata"]["HTTPStatusCode"] == 206
                # Reconstruct only the selected bytes from the original part numbers.
                expected = b"".join(
                    bytes([1 + p])
                    * (min(start + n, (p + 1) * 32 * mib) - max(start, p * 32 * mib))
                    for p in range(
                        start // (32 * mib), (start + n - 1) // (32 * mib) + 1
                    )
                )
                assert payload == expected
                records.append(
                    {
                        "length": n,
                        "position": pos,
                        "start": start,
                        "headers_ms": round(headers * 1000, 2),
                        "elapsed_ms": round(elapsed * 1000, 2),
                    }
                )
            for n in sorted({r["length"] for r in records}):
                print(
                    n,
                    "median ms",
                    *[
                        statistics.median(
                            r["elapsed_ms"]
                            for r in records
                            if r["length"] == n and r["position"] == pos
                        )
                        for pos in (0, 1, 2)
                    ],
                    file=sys.stderr,
                    flush=True,
                )
            durations = {}
            for step in (0, 64, 8):
                outfile = root / "output"
                args = [
                    sys.executable,
                    "tools/verified_download.py",
                    obj["Bucket"],
                    obj["Key"],
                    str(outfile),
                    "--ca",
                    str(root / "cert"),
                    "--port",
                    str(urllib.parse.urlsplit(c.meta.endpoint_url).port),
                    "--sha256",
                    digest.hexdigest(),
                ]
                if step:
                    args.extend(["--range-mib", str(step)])
                before = time.monotonic()
                subprocess.run(
                    args,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    env=dict(
                        os.environ,
                        CUTIE_ACCESS_KEY="test",
                        CUTIE_SECRET_KEY=secret,
                        CUTIE_SESSION_TOKEN="",
                    ),
                    timeout=300,
                )
                durations[str(step)] = round(time.monotonic() - before, 2)
                with outfile.open("rb") as raw:
                    assert (
                        hashlib.file_digest(raw, "sha256").digest() == digest.digest()
                    )
                outfile.unlink()
                print(
                    f"{step} MiB per GET" if step else "Single GET",
                    durations[str(step)],
                    "seconds",
                    file=sys.stderr,
                    flush=True,
                )
    events = [
        json.loads(l)
        for l in (root / "audit").read_text().splitlines()
        if l.startswith("{")
    ]
    assert all(e["tls_group"] == "X25519MLKEM768" and e["status"] < 300 for e in events)
    assert sum(e["status"] == 206 for e in events) == 45 + 96 + 12
    return {
        "ranges": records,
        "durations": durations,
        "events": len(events),
        "digest": digest.hexdigest(),
    }


with tempfile.TemporaryDirectory() as directory:
    result = run(Path(directory))
    print(json.dumps(result, indent=2))
