"""Large writers share slots and recheck conditions after competing uploads."""

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from boto3.s3.transfer import TransferConfig
from local_store import test_certificate

from recovery import release, secret, server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--headroom",
    action="store_true",
    help="simulate low disk space with a reserve on a quiet test volume",
)
parser.add_argument(
    "--previous", type=Path, help="also restart under a trusted prior binary"
)
args = parser.parse_args()
MIB = 1024**2
SIZE = 33 * MIB
bucket = {"Bucket": "shared"}
obj = dict(**bucket, Key="race")
settings = {
    "CUTIE_LARGE_WRITES": "4",
    "CUTIE_RESERVE_MIB": "16",
    "CUTIE_PUT_MIB": "33",
    "CUTIE_PART_MIB": "33",
}


def metrics():
    auth = base64.b64encode(f"test:{secret}".encode()).decode()
    request = Request(
        s3.meta.endpoint_url + "/_cutie/metrics",
        headers={"Authorization": "Basic " + auth},
    )
    with urlopen(request, context=context, timeout=5) as response:
        return {
            line.split()[0]: int(line.split()[1])
            for line in response.read().decode().splitlines()
            if line.startswith("cutie_large_write")
        }


def pending(stack, params, method="put_object"):
    target = urlsplit(s3.generate_presigned_url(method, Params=params))
    raw = stack.enter_context(
        socket.create_connection((target.hostname, target.port), timeout=30)
    )
    conn = stack.enter_context(
        context.wrap_socket(raw, server_hostname=target.hostname)
    )
    match = f"If-Match: {params['IfMatch']}\r\n" if "IfMatch" in params else ""
    conn.sendall(
        (
            f"PUT {target.path}?{target.query} HTTP/1.1\r\nHost: {target.netloc}\r\n"
            f"{match}Content-Length: {SIZE}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
        ).encode()
    )
    stream = stack.enter_context(conn.makefile("rb"))
    return conn, stream


def status(stream):
    code = int(stream.readline().split()[1])
    while stream.readline() not in (b"\r\n", b""):
        pass
    return code


def send(job):
    i, (conn, stream) = job
    block = bytes([i]) * MIB
    for _ in range(33):
        conn.sendall(block)
    return status(stream)


def verify(reply, digest):
    with closing(reply["Body"]) as body:
        actual = hashlib.sha256()
        for block in body.iter_chunks(MIB):
            actual.update(block)
        assert actual.digest() == digest


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    folder = root / "data"
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
                "users": [],
                "protected_buckets": [],
            }
        )
    )
    context = ssl.create_default_context(cafile=str(root / "cert"))
    env = dict(os.environ, CUTIE_DATA=str(folder), CUTIE_SECURITY_FILE=str(profile))
    for slots, reserve in [
        ("", "16"),
        ("0", "16"),
        ("5", "16"),
        ("+2", "16"),
        ("2", "0"),
    ]:
        invalid = dict(
            env,
            CUTIE_LARGE_WRITES=slots,
            CUTIE_RESERVE_MIB=reserve,
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=os.urandom(32).hex(),
        )
        failed = subprocess.run(
            [release], check=False, capture_output=True, timeout=5, env=invalid
        )
        assert failed.returncode and b"CUTIE_LARGE_WRITES" in failed.stderr, (
            failed.stderr
        )
    with (
        patch.dict(os.environ, settings),
        server(
            folder, security=root, error_log=subprocess.DEVNULL, read_timeout=60
        ) as (s3, _),
    ):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        old = s3.put_object(**obj, Body=b"prior", ObjectLockLegalHoldStatus="ON")
        upload = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        with ExitStack() as stack:
            group = [pending(stack, dict(**obj, IfMatch=old["ETag"])) for _ in range(4)]
            for _, stream in group:
                assert status(stream) == 100
            _, refused = pending(stack, dict(**upload, PartNumber=1), "upload_part")
            assert status(refused) == 503 and b"SlowDown" in refused.read()
            current = metrics()
            assert (
                current["cutie_large_write_limit"]
                == current["cutie_large_writes_active"]
                == 4
            )
            assert current["cutie_large_write_throttled_total"] == 1
            assert current["cutie_large_write_budget_bytes"] > 4 * SIZE
            assert s3.get_object(**obj)["Body"].read() == b"prior"
            s3.put_object(**bucket, Key="small", Body=b"ok")
            with ThreadPoolExecutor(max_workers=4) as pool:
                codes = list(pool.map(send, enumerate(group, 1)))
            assert sorted(codes) == [200, 412, 412, 412], codes
            winner = hashlib.sha256(bytes([codes.index(200) + 1]) * SIZE).digest()
        idle = metrics()
        assert (
            idle["cutie_large_writes_active"]
            == idle["cutie_large_write_budget_bytes"]
            == 0
        )
        assert not s3.list_parts(**upload).get("Parts")
        s3.abort_multipart_upload(**upload)
        assert len(s3.list_object_versions(**bucket, Prefix="race")["Versions"]) == 2
        print(
            "Four concurrent If-Match PUTs, shared UploadPart refusal, small write, one winner and three 412 passed"
        )
        src = root / "random"
        h = hashlib.sha256()
        with src.open("wb") as out:
            for _ in range(132):
                block = os.urandom(MIB)
                h.update(block)
                out.write(block)
        s3.upload_file(
            str(src),
            **bucket,
            Key="managed",
            ExtraArgs={"ObjectLockLegalHoldStatus": "ON"},
            Config=TransferConfig(
                multipart_chunksize=SIZE,
                max_concurrency=4,
                preferred_transfer_client="classic",
            ),
        )
        assert not list(folder.glob(".upload-*"))
    info = json.loads(
        subprocess.check_output(
            [release, "--check-write", "shared", str(SIZE)], env={**env, **settings}
        )
    )
    assert info["planned_writes"] == 4
    assert (
        info["parallel_required_bytes"]
        == 4 * info["estimated_required_bytes"] - 3 * 16 * MIB
    )
    assert info["parallel_sufficient"]
    if args.headroom:
        # Do not consume free disk space. Leave a margin for metadata changes.
        reserve = shutil.disk_usage(folder).free // MIB - 300
        assert reserve > 0
        limited = {**settings, "CUTIE_RESERVE_MIB": str(reserve)}
        plan = json.loads(
            subprocess.check_output(
                [release, "--check-write", "shared", str(SIZE)], env={**env, **limited}
            )
        )
        assert plan["sufficient"] and not plan["parallel_sufficient"]
        with (
            patch.dict(os.environ, limited),
            server(folder, security=root, error_log=subprocess.DEVNULL) as (s3, _),
        ):
            with ExitStack() as stack:
                conn, first = pending(stack, obj)
                assert status(first) == 100
                conn.sendall(b"x" * MIB)
                _, second = pending(stack, obj)
                assert status(second) == 503 and b"ServiceUnavailable" in second.read()
                current = metrics()
                assert current["cutie_large_write_throttled_total"] == 0
                assert current["cutie_large_writes_active"] == 1
            for _ in range(100):
                if metrics()["cutie_large_writes_active"] == 0:
                    break
                time.sleep(0.05)
            assert metrics()["cutie_large_write_budget_bytes"] == 0
            with ExitStack() as stack:
                _, retry = pending(stack, obj)
                assert status(retry) == 100
            assert (
                len(s3.list_object_versions(**bucket, Prefix="race")["Versions"]) == 2
            )
        print("Shared headroom denial before body, disconnect release and retry passed")
    for binary in (
        [args.previous.resolve(strict=True), release] if args.previous else [release]
    ):
        with (
            patch("recovery.release", binary),
            server(
                folder, security=root, error_log=subprocess.DEVNULL, read_timeout=60
            ) as (s3, _),
        ):
            verify(s3.get_object(**obj), winner)
            prior = s3.get_object(**obj, VersionId=old["VersionId"])
            assert (
                prior["ObjectLockLegalHoldStatus"] == "ON"
                and prior["Body"].read() == b"prior"
            )
            reply = s3.get_object(**bucket, Key="managed")
            assert reply["ObjectLockLegalHoldStatus"] == "ON" and reply[
                "ETag"
            ].endswith('-4"')
            verify(reply, h.digest())
    assert json.loads(subprocess.check_output([release, "--check-all"], env=env))[
        "verified"
    ]
    print(
        "Managed 4 x 33 MiB parts, holds, restart, SHA256, capacity estimate and cold integrity passed"
    )
