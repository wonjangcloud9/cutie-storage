"""Measure throughput and latency of a fresh local server, or of an endpoint you name.

    .venv/bin/python tools/bench.py                      # temporary server from target/release
    .venv/bin/python tools/bench.py --endpoint URL       # existing server; set CUTIE_ACCESS_KEY/SECRET_KEY

Prints one JSON document. Numbers depend on the disk and CPU: publish them with
the machine, the commit and the command line. Never point it at a server that
holds data you need: it creates and deletes a bucket named cutie-bench-<random>.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time

MIB = 1024 * 1024


def client(endpoint, key, secret):
    import boto3
    from botocore.config import Config

    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                        aws_access_key_id=key, aws_secret_access_key=secret,
                        config=Config(signature_version="s3v4", retries={"max_attempts": 0},
                                      max_pool_connections=64, s3={"addressing_style": "path"}))


def summary(samples):
    samples = sorted(samples)
    if not samples:
        return {}
    pick = lambda q: samples[min(len(samples) - 1, int(q * len(samples)))]
    return {"p50_ms": round(pick(0.5) * 1000, 2), "p99_ms": round(pick(0.99) * 1000, 2),
            "mean_ms": round(statistics.fmean(samples) * 1000, 2)}


def worker(args):
    endpoint, key, secret, bucket, op, index, seconds, size = args
    s3 = client(endpoint, key, secret)
    body = os.urandom(size)
    latencies, errors, n = [], {}, 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        name = f"small/{index}/{n % 200}"
        started = time.monotonic()
        try:
            if op == "put":
                s3.put_object(Bucket=bucket, Key=name, Body=body)
            else:
                s3.get_object(Bucket=bucket, Key=f"small/{index}/{n % 200}")["Body"].read()
            latencies.append(time.monotonic() - started)
        except Exception as exc:  # noqa: BLE001 - counted, not hidden
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            errors[code] = errors.get(code, 0) + 1
        n += 1
    return latencies, errors


def small(endpoint, key, secret, bucket, op, procs, seconds, size):
    jobs = [(endpoint, key, secret, bucket, op, i, seconds, size) for i in range(procs)]
    with ProcessPoolExecutor(procs) as pool:
        results = list(pool.map(worker, jobs))
    latencies = [x for r in results for x in r[0]]
    errors = {}
    for _, e in results:
        for k, v in e.items():
            errors[k] = errors.get(k, 0) + v
    return {"op": op, "processes": procs, "object_bytes": size, "seconds": seconds,
            "ops_per_second": round(len(latencies) / seconds, 1), **summary(latencies), "errors": errors}


def large(s3, bucket, mib, part_mib):
    from boto3.s3.transfer import TransferConfig

    data = os.urandom(mib * MIB)
    config = TransferConfig(multipart_threshold=part_mib * MIB, multipart_chunksize=part_mib * MIB,
                            max_concurrency=4)
    path = Path(tempfile.mkdtemp()) / "blob"
    path.write_bytes(data)
    try:
        started = time.monotonic()
        s3.upload_file(str(path), bucket, "large", Config=config)
        upload = time.monotonic() - started
        started = time.monotonic()
        digest = hashlib.sha256(s3.get_object(Bucket=bucket, Key="large")["Body"].read()).digest()
        download = time.monotonic() - started
    finally:
        path.unlink()
        path.parent.rmdir()
    assert digest == hashlib.sha256(data).digest(), "large object changed in transit"
    return {"mib": mib, "part_mib": part_mib, "upload_mib_s": round(mib / upload, 1),
            "download_mib_s": round(mib / download, 1)}


def listing(s3, bucket, count):
    keys = [f"list/{i // 100:04d}/{i:06d}" for i in range(count)]
    with ProcessPoolExecutor(8) as pool:
        list(pool.map(_put_many, [(s3.meta.endpoint_url, *_creds(s3), bucket, keys[i::8]) for i in range(8)]))
    first, prefix, delimiter = [], [], []
    for _ in range(20):
        t = time.monotonic(); s3.list_objects_v2(Bucket=bucket, Prefix="list/"); first.append(time.monotonic() - t)
        t = time.monotonic(); s3.list_objects_v2(Bucket=bucket, Prefix="list/0005/"); prefix.append(time.monotonic() - t)
        t = time.monotonic(); s3.list_objects_v2(Bucket=bucket, Prefix="list/", Delimiter="/"); delimiter.append(time.monotonic() - t)
    return {"objects": count, "first_page": summary(first), "prefix_page": summary(prefix),
            "delimiter_page": summary(delimiter)}


def _creds(s3):
    c = s3._request_signer._credentials  # noqa: SLF001 - reuse the same keys in workers
    return c.access_key, c.secret_key


def _put_many(args):
    endpoint, key, secret, bucket, keys = args
    s3 = client(endpoint, key, secret)
    for k in keys:
        s3.put_object(Bucket=bucket, Key=k, Body=b"x")


def run(endpoint, key, secret, a):
    s3 = client(endpoint, key, secret)
    bucket = "cutie-bench-" + secrets.token_hex(4)
    s3.create_bucket(Bucket=bucket)
    report = {"endpoint": endpoint, "small": [], "large": None, "listing": None}
    try:
        for procs in a.processes:
            report["small"].append(small(endpoint, key, secret, bucket, "put", procs, a.seconds, a.size))
            report["small"].append(small(endpoint, key, secret, bucket, "get", procs, a.seconds, a.size))
        if a.large_mib:
            report["large"] = large(s3, bucket, a.large_mib, a.part_mib)
        if a.list_objects:
            report["listing"] = listing(s3, bucket, a.list_objects)
    finally:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            items = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if items:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": items, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--endpoint")
    p.add_argument("--processes", type=int, nargs="+", default=[1, 8])
    p.add_argument("--seconds", type=int, default=10)
    p.add_argument("--size", type=int, default=4096, help="small object bytes")
    p.add_argument("--large-mib", type=int, default=256, help="0 skips the large object test")
    p.add_argument("--part-mib", type=int, default=16)
    p.add_argument("--list-objects", type=int, default=20000, help="0 skips the listing test")
    a = p.parse_args()
    meta = {"commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True,
                                     text=True).stdout.strip() or None,
            "machine": platform.machine(), "system": platform.platform(), "cpus": os.cpu_count(),
            "python": sys.version.split()[0]}
    if a.endpoint:
        report = run(a.endpoint, os.environ["CUTIE_ACCESS_KEY"], os.environ["CUTIE_SECRET_KEY"], a)
    else:
        binary = Path(os.environ.get("CUTIE_BIN", "target/release/cutie-storage")).resolve()
        secret = secrets.token_hex(32)
        with tempfile.TemporaryDirectory() as folder:
            env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=folder,
                       CUTIE_ACCESS_KEY="bench", CUTIE_SECRET_KEY=secret,
                       CUTIE_PUT_MIB="768", CUTIE_PART_MIB="768", CUTIE_MULTIPART_MIB="768")
            env.pop("CUTIE_SECURITY_FILE", None)
            proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                address = proc.stdout.readline().split("HTTP ")[1].split()[0]
                report = run("http://" + address, "bench", secret, a)
            finally:
                proc.terminate()
                proc.wait(timeout=15)
    print(json.dumps({"meta": meta, **report}, indent=2))


if __name__ == "__main__":
    main()
