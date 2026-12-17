"""Optional local encrypted multipart retry and sampled RSS acceptance test."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path
from threading import Barrier, Event

from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import release, secret, server, tls_workers

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--parts", type=int, choices=range(2, 17), default=4, help="8 MiB parts per upload"
)
parser.add_argument("--max-rss-mib", type=int, required=True)
args = parser.parse_args()
if args.max_rss_mib < 1:
    parser.error("expected positive RSS budget")
bucket = {"Bucket": "pressure"}
size = 8 * 1024**2
samples = []


def sample(pid, stop):
    while not stop.wait(0.1):
        out = subprocess.run(
            ["ps", "-p", str(pid), "-o", "rss="],
            capture_output=True,
            timeout=5,
            check=True,
        )
        samples.append(int(out.stdout))


def upload(pair):
    n, client = pair
    pending = uploads[n // 2]
    parts = []
    for number in range(1, args.parts + 1):
        payload = bodies[n // 2][number - 1]
        ready.wait(timeout=30)
        part = client.upload_part(
            **pending, PartNumber=number, Body=payload, ChecksumAlgorithm="SHA256"
        )
        parts.append(
            {
                "PartNumber": number,
                "ETag": part["ETag"],
                "ChecksumSHA256": part["ChecksumSHA256"],
            }
        )
    ready.wait(timeout=30)
    try:
        response = client.complete_multipart_upload(
            **pending, MultipartUpload={"Parts": parts}
        )
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "NoSuchUpload", exc
        return None
    return response["VersionId"]


with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
    root = Path(directory).resolve()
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
    folder = root / "db"
    bodies = [[os.urandom(size) for _ in range(args.parts)] for _ in range(2)]
    log = resources.enter_context((root / "audit").open("wb"))
    with (
        server(folder, security=root, error_log=log) as (admin, proc),
        ExitStack() as clients,
    ):
        workers = tls_workers(clients, admin, root, 4)
        ready = Barrier(len(workers))
        admin.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        uploads = []
        for key in ("a", "b"):
            obj = dict(**bucket, Key=key)
            init = admin.create_multipart_upload(
                **obj, ChecksumAlgorithm="SHA256", ObjectLockLegalHoldStatus="ON"
            )
            uploads.append(dict(**obj, UploadId=init["UploadId"]))
        stop = Event()
        with ThreadPoolExecutor(max_workers=5) as pool:
            sampler = pool.submit(sample, proc.pid, stop)
            try:
                winners = list(pool.map(upload, enumerate(workers)))
            finally:
                stop.set()
                sampler.result()
    env = dict(
        os.environ,
        CUTIE_SECURITY_FILE=str(profile),
        CUTIE_DATA=str(folder),
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
    )
    report = json.loads(subprocess.check_output([release, "--check-all"], env=env))
    assert report["verified"] and report["verified_bytes"] == 4 * size * args.parts
    with server(folder, security=root, error_log=log) as (admin, _):
        assert not admin.list_multipart_uploads(**bucket).get("Uploads")
        versions = admin.list_object_versions(**bucket)["Versions"]
        assert len(versions) == 2
        for i, pending in enumerate(uploads):
            (version,) = [v for v in winners[2 * i : 2 * i + 2] if v]
            key = pending["Key"]
            assert [
                (v["Key"], v["VersionId"]) for v in versions if v["Key"] == key
            ] == [(key, version)]
            reply = admin.get_object(**bucket, Key=key)
            assert reply["ObjectLockLegalHoldStatus"] == "ON"
            digest = hashlib.sha256()
            with closing(reply["Body"]) as body:
                for block in body.iter_chunks(1024**2):
                    digest.update(block)
            expected = hashlib.sha256()
            for block in bodies[i]:
                expected.update(block)
            assert digest.digest() == expected.digest()
    print(
        f"4 clients, 2 x {8 * args.parts} MiB, duplicate parts, one held version per upload after restart, peak sampled server RSS {max(samples) / 1024:.1f} MiB"
    )
    assert max(samples) <= args.max_rss_mib * 1024
