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
from threading import Barrier

from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import test_certificate
from recovery import server, test_binary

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


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).resolve()
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                   db_key_file=str(root / "key"), users=[], protected_buckets=[],
                   hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1")
    (root / "profile.json").write_text(json.dumps(profile))
    with server(root / "db", fault="mirror", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        tag = compete(s3, ["spring", "summer"], {"IfNoneMatch": "*"})
        compete(s3, ["autumn", "winter"], {"IfMatch": tag})
        assert len(s3.list_object_versions(Bucket=obj["Bucket"])["Versions"]) == 2
    assert len(list((root / "db").glob("*.body"))) == 2
    restored = root / "restored"
    shutil.copytree(root / "db", restored / "db")
    (restored / "profile.json").write_text(json.dumps(profile))
    check_mirrors(restored)
    with server(restored / "db", security=root, error_log=subprocess.DEVNULL) as (s3, _):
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
    with server(root / "db", fault="mirror", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.head_object(**obj)["VersionId"] == current["VersionId"]
        assert len(s3.list_object_versions(Bucket=obj["Bucket"])["Versions"]) == 2
        assert len(s3.list_parts(**pending)["Parts"]) == 1
        check_mirrors(root)
        retry = s3.complete_multipart_upload(**request)
        expected[retry["VersionId"]] = ("retry", b"retry")
        assert s3.head_object(**obj)["ObjectLockLegalHoldStatus"] == "ON"
    check_mirrors(root)
    assert len(list((root / "db").glob("*.body"))) == 4
    next((restored / "db").glob("*.body")).unlink()
    check_mirrors(restored, status=87)
    print("Conditional S3 multipart races, encrypted mirrors, version tags, rollback, retry and held restore passed")
