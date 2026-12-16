"""Race conditional completions and restore their test-only encrypted mirrors."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from threading import Barrier
from contextlib import nullcontext
from unittest.mock import patch

from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import test_certificate
from recovery import server, test_binary
from external_rotation import check_range, destination, rotate

obj = dict(Bucket="evidence", Key="private")
expected = {}


def compete(s3, names, condition):
    gate = Barrier(2, timeout=15)

    def prepare(name):
        target = dict(**obj, UploadId=s3.create_multipart_upload(
            **obj, ChecksumAlgorithm="SHA256", ObjectLockLegalHoldStatus="ON",
            Tagging=f"batch={name}", Metadata={"batch": name})["UploadId"])
        data = [os.urandom(5 * 1024**2 + 13), name.encode()]
        parts = []
        for n, block in enumerate(data, 1):
            reply = s3.upload_part(**target, PartNumber=n, Body=block, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=n, ETag=reply["ETag"], ChecksumSHA256=reply["ChecksumSHA256"]))

        def complete():
            gate.wait()
            try:
                res = s3.complete_multipart_upload(**target, MultipartUpload={"Parts": parts}, **condition)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "PreconditionFailed", exc
                assert len(s3.list_parts(**target)["Parts"]) == 2
                s3.abort_multipart_upload(**target)
                return None
            return res, name, b"".join(data)

        return complete

    requests = [prepare(name) for name in names]
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda call: call(), requests))
    (reply, name, body), = [result for result in outcomes if result]
    expected[reply["VersionId"]] = (name, body)
    assert s3.head_object(**obj)["VersionId"] == reply["VersionId"]
    return reply["ETag"]


def check_mirrors(root, status=0):
    env = dict(os.environ, CUTIE_EXPERIMENT_MODE="mirror", CUTIE_EXPERIMENT_DIR=str(root))
    run = subprocess.run([test_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"],
                         capture_output=True, env=env, timeout=45)
    assert run.returncode == status, run.stderr
    if status == 0:
        rows = re.findall(r"mirror (\w+) (\d+) ([0-9a-f]{64})", run.stdout.decode())
        assert rows == [(v, str(len(body)), hashlib.sha256(body).hexdigest())
                        for v, (_, body) in expected.items()]


def inventory(root, references, **issues):
    env = dict(os.environ, CUTIE_EXPERIMENT_MODE="inventory", CUTIE_EXPERIMENT_DIR=str(root))

    def snapshot():
        return {p.name: (p.readlink() if p.is_symlink() else hashlib.sha256(p.read_bytes()).digest())
                for p in (root / "db").iterdir() if p.suffix in (".body", ".partial", ".db")}

    before = snapshot()
    result = subprocess.run([test_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"],
                            capture_output=True, env=env, timeout=45)
    assert snapshot() == before
    counts = dict(referenced=references, held=references, missing=0, unverifiable=0,
                  invalid_reference=0, unreferenced=0, partial=0, unexpected=0, pending_uploads=0)
    counts.update(issues)
    assert result.returncode == (87 if any(v for k, v in issues.items() if k != "pending_uploads") else 0), result.stderr
    assert b"private" not in result.stdout + result.stderr
    assert not any(name.encode() in result.stdout + result.stderr for name in before)
    line, = [s for s in result.stdout.splitlines() if s.startswith(b"inventory ")]
    assert json.loads(line.split(b" ", 1)[1]) == counts, line


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).resolve()
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                   db_key_file=str(root / "key"), users=[], protected_buckets=[],
                   hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1")
    (root / "profile.json").write_text(json.dumps(profile))
    previous = os.getenv("CUTIE_PRE_EXTERNAL_TEST")
    origin = patch("recovery.test_binary", return_value=previous) if previous else nullcontext()
    with origin, server(root / "db", fault="mirror", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        tag = compete(s3, ["spring", "summer"], {"IfNoneMatch": "*"})
        compete(s3, ["autumn", "winter"], {"IfMatch": tag})
        assert len(s3.list_object_versions(Bucket=obj["Bucket"])["Versions"]) == 2
    initial_files = list((root / "db").glob("*.body"))
    assert len(initial_files) == 2
    assert all(path.stem.startswith("v2-") == (not previous) for path in initial_files)
    restored = destination(root, root / "restored")
    rotate(root, restored, mirrors=True, size=sum(len(body) for _, body in expected.values()))
    rotate(root, restored, mirrors=True, status=87)
    check_mirrors(root)
    assert (restored / "db" / "cutie.db").read_bytes() != (root / "db" / "cutie.db").read_bytes()
    check_mirrors(restored)
    inventory(restored, 2)
    for seq, (_, body) in enumerate(expected.values(), 1):
        start = 5 * 1024**2 - 4
        check_range(root, seq, start, len(body), body[start:], mirror=True, legacy=bool(previous))
        check_range(restored, seq, start, len(body), body[start:], mirror=True)
    assert len(list((restored / "db").glob("v2-*.body"))) == 2
    with server(restored / "db", security=restored, error_log=subprocess.DEVNULL) as (s3, _):
        for version, (name, body) in expected.items():
            target = dict(**obj, VersionId=version)
            result = s3.get_object(**target)
            assert result["Body"].read() == body and result["Metadata"] == {"batch": name}
            assert result["ObjectLockLegalHoldStatus"] == "ON"
            assert s3.get_object_tagging(**target)["TagSet"] == [dict(Key="batch", Value=name)]
            try:
                s3.delete_object(**target)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("held version deleted")
    # Stop after the file and transaction-local reference exist but before
    # commit. Recovery must expose the old head and preserve the pending upload.
    with server(root / "db", fault="mirror-rollback", security=root,
                error_log=subprocess.DEVNULL) as (s3, proc):
        current = s3.head_object(**obj)
        pending = dict(**obj, UploadId=s3.create_multipart_upload(
            **obj, ChecksumAlgorithm="CRC32", ObjectLockLegalHoldStatus="ON")["UploadId"])
        part = s3.upload_part(**pending, Body=b"retry", PartNumber=1, ChecksumAlgorithm="CRC32")
        request = dict(**pending, IfMatch=current["ETag"], MultipartUpload={"Parts": [
            dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]})
        try:
            s3.complete_multipart_upload(**request)
        except ConnectionClosedError:
            assert proc.wait(timeout=5) == 86
        else:
            raise AssertionError("expected interrupted completion")
    assert len(list((root / "db").glob("*.body"))) == 3
    with server(root / "db", fault="mirror-pause", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.head_object(**obj)["VersionId"] == current["VersionId"]
        assert len(s3.list_object_versions(Bucket=obj["Bucket"])["Versions"]) == 2
        assert len(s3.list_parts(**pending)["Parts"]) == 1
        check_mirrors(root)
        inventory(root, 2, unreferenced=1, pending_uploads=1)
        marker = root / "db" / "awaiting-commit"
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(s3.complete_multipart_upload, **request)
            deadline = time.monotonic() + 10
            while not marker.exists():
                assert time.monotonic() < deadline and not future.done()
                time.sleep(0.01)
            try:
                inventory(root, 2, unreferenced=2, pending_uploads=1)
            finally:
                marker.unlink()
            retry = future.result()
        expected[retry["VersionId"]] = ("retry", b"retry")
        assert s3.head_object(**obj)["ObjectLockLegalHoldStatus"] == "ON"
    check_mirrors(root)
    assert len(list((root / "db").glob("*.body"))) == 4
    inventory(root, 3, unreferenced=1)
    cold = destination(root, root / "clean")
    rotate(root, cold, mirrors=True)
    inventory(cold, 3)
    check_mirrors(cold)
    inventory(root, 3, unreferenced=1)
    db = restored / "db"
    with server(db, security=restored, error_log=subprocess.DEVNULL) as (s3, _):
        s3.delete_object(**obj)
    inventory(restored, 2)
    first, second = db.glob("*.body")
    first.unlink()
    inventory(restored, 2, missing=1)
    refused = destination(restored, root / "missing")
    rotate(restored, refused, mirrors=True, status=87)
    assert not (refused / "db").exists()
    first.symlink_to(second)
    inventory(restored, 2, unverifiable=1, unexpected=1)
    first.unlink()
    shutil.copyfile(second, first)
    (db / ("a" * 48 + ".partial")).write_bytes(b"unfinished")
    (db / "not-an-id.body").write_bytes(b"unrelated")
    inventory(restored, 2, unverifiable=1, partial=1, unexpected=1)
    first.unlink()
    print("Read-only external inventory distinguished held, missing, swapped, linked, partial and unreferenced files")
    check_mirrors(restored, status=87)
    print("Conditional S3 multipart races, encrypted mirrors, version tags, rollback, retry and held restore passed")
