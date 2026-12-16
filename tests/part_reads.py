"""Completed-part boundaries must survive restarts, version changes and upgrades."""
import base64
import hashlib
import json
import os
import secrets
import subprocess
from pathlib import Path
import sqlite3
import tempfile

from botocore.exceptions import ClientError
from local_store import binary, start

bucket = dict(Bucket="part-reads")
obj = dict(**bucket, Key="archive")
blocks = [os.urandom(5 * 1024 * 1024 + 29), b"last"]


def coverage(root, ready=True, strict=False):
    env = dict(os.environ, CUTIE_DATA=str(root), CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32))
    env.pop("CUTIE_SECURITY_FILE", None)
    flags = ["--require-fixed-stride"] if strict else []
    run = subprocess.run([binary, "--check-parts", bucket["Bucket"], *flags], env=env, capture_output=True, timeout=10)
    assert (run.returncode == 0) == ready and b"archive" not in run.stdout, run.stderr
    report = json.loads(run.stdout)
    assert report["ready"] is ready and report["require_fixed_stride"] is strict
    return report


def complete(client, data):
    upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
    session = dict(**obj, UploadId=upload["UploadId"])
    parts = []
    for number, body in enumerate(data, 1):
        part = client.upload_part(**session, Body=body, PartNumber=number, ChecksumAlgorithm="SHA256")
        parts.append(dict(PartNumber=number, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
    return client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})


def check(client, data, **version):
    offset = 0
    for number, body in enumerate(data, 1):
        args = dict(**obj, **version, PartNumber=number, ChecksumMode="ENABLED")
        for method in (client.get_object, client.head_object):
            result = method(**args)
            assert result["PartsCount"] == len(data) and result["ContentLength"] == len(body)
            assert result["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
            assert result["ContentRange"] == f"bytes {offset}-{offset + len(body) - 1}/{sum(map(len, data))}"
            if "Body" in result:
                assert result["ResponseMetadata"]["HTTPStatusCode"] == 206
                assert result["Body"].read() == body
        offset += len(body)


def reject(client, status, **opts):
    for method in (client.get_object, client.head_object):
        try:
            method(**obj, **opts)
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == status, exc
        else:
            raise AssertionError((method.__name__, opts))


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root) as (client, _, _):
        client.create_bucket(**bucket)
        complete(client, blocks)
        check(client, blocks)
        assert coverage(root)["current"]["multipart"] == 1
        assert coverage(root, strict=True)["current"]["variable_nonfinal"] == 0
        reject(client, 400, PartNumber=1, Range="bytes=0-3")
        reject(client, 400, PartNumber=0)
        reject(client, 416, PartNumber=3)
        reject(client, 412, PartNumber=1, IfMatch='"stale"')
        assert "PartsCount" not in client.head_object(**obj)
        complete(client, [blocks[0], blocks[0], blocks[1]])
        assert coverage(root, strict=True)["current"]["variable_nonfinal"] == 0
        complete(client, [blocks[0], blocks[0][:-1], blocks[1]])
        assert coverage(root)["current"]["variable_nonfinal"] == 1
        assert coverage(root, False, strict=True)["current"]["variable_nonfinal"] == 1
        complete(client, blocks)
        client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        replacement = [b"new version"]
        version = complete(client, replacement)["VersionId"]
        marker = client.delete_object(**obj)["VersionId"]
    with start(root) as (client, _, _):
        stats = coverage(root)
        assert stats["current"]["multipart"] == 0 and stats["noncurrent"]["multipart"] == 2
        reject(client, 404, PartNumber=1)
        check(client, blocks, VersionId="null")
        check(client, replacement, VersionId=version)
        client.delete_object(**obj, VersionId=marker)
        check(client, replacement)
        stats = coverage(root)
        assert stats["current"]["multipart"] == stats["noncurrent"]["multipart"] == 1
        client.delete_object(**obj, VersionId=version)
        check(client, blocks)
        client.put_object(**obj, Body=b"single")
        assert client.get_object(**obj, PartNumber=1)["Body"].read() == b"single"
        reject(client, 416, PartNumber=2)
        client.delete_object(**obj, VersionId="null")
    assert coverage(root)["noncurrent"]["multipart"] == 0
    with sqlite3.connect(root / "cutie.db") as db:
        for table in ("object_parts", "history_parts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    print("GET/HEAD part checksums, version recovery, overwrite and cleanup passed")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root, Path(os.getenv("CUTIE_PRE_LAYOUT_BIN", binary))) as (client, _, _):
        client.create_bucket(**bucket)
        complete(client, blocks)
    if not os.getenv("CUTIE_PRE_LAYOUT_BIN"):
        # Simulate a database from before the layout tables existed.
        with sqlite3.connect(root / "cutie.db") as db:
            db.execute("DROP TABLE completed_parts")
            db.execute("DROP TABLE object_parts")
            db.execute("DROP TABLE history_parts")
    before = hashlib.sha256((root / "cutie.db").read_bytes()).digest()
    assert coverage(root, False)["current"]["missing"] == 1
    assert before == hashlib.sha256((root / "cutie.db").read_bytes()).digest()
    with start(root) as (client, _, _):
        reject(client, 501, PartNumber=1)
        assert client.get_object(**obj)["Body"].read() == b"".join(blocks)
        assert client.get_object(**obj, Range="bytes=-4")["Body"].read() == blocks[1]
        complete(client, blocks)
        check(client, blocks)
    print("Legacy multipart GET and Range retained, unknown boundaries rejected")
    with sqlite3.connect(root / "cutie.db") as db:
        assert coverage(root)["current"]["multipart"] == 1
        db.execute("UPDATE object_parts SET number=3 WHERE number=2")
    assert coverage(root, False)["current"]["sparse"] == 1
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("UPDATE object_parts SET number=2,start=start+1 WHERE number=3")
    assert coverage(root, False)["current"]["invalid"] == 1
    with start(root) as (client, _, _):
        reject(client, 500, PartNumber=1)
        assert client.get_object(**obj)["Body"].read() == b"".join(blocks)
    print("Inconsistent part layout rejected before streaming")
