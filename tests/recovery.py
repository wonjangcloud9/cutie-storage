"""Interrupt real multipart transactions on private, temporary stores only."""
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
from contextlib import closing, contextmanager

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectionClosedError


@cache
def test_binary(*, optimized=False):
    profile = ["--release"] if optimized else []
    output = subprocess.check_output(
        ["cargo", "test", "--locked", *profile, "--no-run", "--message-format=json"], text=True)
    for line in output.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item["profile"]["test"]
                and item["target"]["name"] == "cutie-storage" and item.get("executable")):
            return item["executable"]
    raise RuntimeError("Missing recovery harness")


release = Path(os.getenv("CUTIE_BIN", "target/release/cutie-storage")).resolve()
secret = secrets.token_hex(32)
obj = {"Bucket": "recovery", "Key": "archive"}
old = b"previous version"
blocks = [b"A" * (5 * 1024 * 1024), b"B" * (3 * 1024 * 1024)]


def tls_workers(stack, admin, root, count):
    """Construct independent sessions before parallel use to isolate TLS contexts."""
    clients = []
    for _ in range(count):
        client = boto3.session.Session().client(
            "s3", endpoint_url=admin.meta.endpoint_url, verify=str(root / "cert"),
            region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key=secret,
            config=Config(signature_version="s3v4", read_timeout=15, retries={"max_attempts": 0}))
        clients.append(stack.enter_context(closing(client)))
    return clients


@contextmanager
def server(folder, fault=None, *, capture_errors=False, security=None, error_log=None, snapshot=None, read_timeout=15, port=0, inject_host_prefix=True):
    env = dict(os.environ, CUTIE_BIND=f"127.0.0.1:{port}", CUTIE_DATA=folder,
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    env.pop("CUTIE_SECURITY_FILE", None)
    # Tests disable SDK retries, so a pause near the keep-alive limit can race the
    # server closing a pooled connection (an HTTP/1.1 property, not a server fault).
    env.setdefault("CUTIE_KEEPALIVE_SECONDS", "600")
    scheme = "http"
    verify = True
    if security:
        env["CUTIE_SECURITY_FILE"] = str(security / "profile.json")
        scheme = "https"
        verify = str(security / "cert")
    args = [release]
    if snapshot is not None:
        args.extend(["--serve-snapshot",snapshot])
    if fault:
        args = [test_binary(), "--ignored", "--exact", "recovery::server", "--nocapture"]
        env["CUTIE_TEST_FAULT"] = fault
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, text=True,
                            stderr=subprocess.PIPE if capture_errors or fault == "full" else error_log)
    try:
        for line in proc.stdout:
            address = re.search(scheme.upper() + r" (127\.0\.0\.1:\d+)", line)
            if address:
                break
        else:
            raise RuntimeError("Server did not start")
        client = boto3.client("s3", endpoint_url=scheme + "://" + address[1], verify=verify,
                              region_name="us-east-1", aws_access_key_id="test",
                              aws_secret_access_key=secret,
                              config=Config(signature_version="s3v4", inject_host_prefix=inject_host_prefix, read_timeout=read_timeout,
                                            retries={"max_attempts": 0}))
        yield client, proc
        # The server waits a second for a connection that was just in use.
        client.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def prepare(client):
    client.create_bucket(Bucket=obj["Bucket"])
    previous = client.put_object(**obj, Body=old, Metadata={"generation": "old"})
    upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256",
                                            Metadata={"generation": "new"})
    session = dict(**obj, UploadId=upload["UploadId"])
    parts = []
    for number, data in enumerate(blocks, 1):
        part = client.upload_part(**session, PartNumber=number, Body=data, ChecksumAlgorithm="SHA256")
        parts.append(dict(PartNumber=number, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
    return session, parts, previous


def expect_full(operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "InternalError", exc
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 500
        assert "SQLITE_FULL" not in exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"{operation.__name__} unexpectedly succeeded")


def assert_original(client, session, parts, previous):
    result = client.get_object(**obj, ChecksumMode="ENABLED")
    assert result["Body"].read() == old and result["Metadata"]["generation"] == "old"
    assert result["ETag"] == previous["ETag"]
    assert result["ChecksumCRC32"] == previous["ChecksumCRC32"]
    remaining = client.list_parts(**session)["Parts"]
    assert [{key: part[key] for key in parts[0]} for part in remaining] == parts


def check(folder, fault):
    with server(folder) as (client, _):
        session, parts, previous = prepare(client)
    completion = dict(**session, MultipartUpload={"Parts": parts}, IfMatch=previous["ETag"])
    with server(folder, fault) as (client, proc):
        if fault == "full":
            # Larger than either the old object or the space freed by replacing part 2.
            payload = b"Z" * (8 * 1024 * 1024)
            expect_full(client.put_object, **obj, Body=payload, IfMatch=previous["ETag"],
                        Metadata={"generation": "rejected"}, ChecksumAlgorithm="SHA256")
            assert_original(client, session, parts, previous)
            for number in (2, 3):
                expect_full(client.upload_part, **session, PartNumber=number,
                            Body=payload, ChecksumAlgorithm="SHA256")
                assert_original(client, session, parts, previous)
            expect_full(client.complete_multipart_upload, **completion)
            assert_original(client, session, parts, previous)
        else:
            try:
                client.complete_multipart_upload(**completion)
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError(f"{fault} did not interrupt completion")

    if fault == "full":
        diagnostics = proc.stderr.read()
        assert diagnostics.count("storage error: SQLITE_FULL") == 4, diagnostics

    with server(folder) as (client, _):
        if fault != "after-commit":
            assert_original(client, session, parts, previous)
            client.complete_multipart_upload(**completion)
        # A missing upload ID alone does not establish whether the previous commit succeeded.
        try:
            client.complete_multipart_upload(**completion)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "NoSuchUpload", exc
        else:
            raise AssertionError("Completed upload still available")
        assert_completed(client)

    check_integrity(folder)
    print(f"Multipart recovery passed: {fault}")


def assert_completed(client):
    result = client.get_object(**obj, ChecksumMode="ENABLED")
    assert result["Metadata"]["generation"] == "new"
    assert result["ChecksumType"] == "COMPOSITE"
    assert hashlib.sha256(result["Body"].read()).digest() == hashlib.sha256(b"".join(blocks)).digest()
    part = client.get_object(**obj, PartNumber=2, ChecksumMode="ENABLED")
    assert part["PartsCount"] == 2 and part["Body"].read() == blocks[1]
    assert not client.list_multipart_uploads(Bucket=obj["Bucket"]).get("Uploads")


def check_integrity(folder):
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT count(*) FROM upload_parts").fetchone() == (0,)


def check_copy(folder, fault):
    source = dict(Bucket=obj["Bucket"], Key="source")
    with server(folder) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_bucket_versioning(Bucket=obj["Bucket"], VersioningConfiguration={"Status": "Enabled"})
        client.put_object(**source, Body=blocks[0])
        previous = client.put_object(**obj, Body=old)
    request = dict(**obj, CopySource=source, IfMatch=previous["ETag"])
    with server(folder, fault) as (client, proc):
        if fault == "full":
            expect_full(client.copy_object, **request)
        else:
            try:
                client.copy_object(**request)
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("copy was not interrupted")
    with server(folder) as (client, _):
        versions = client.list_object_versions(Bucket=obj["Bucket"], Prefix=obj["Key"])["Versions"]
        assert [v["VersionId"] for v in versions] == [previous["VersionId"]]
        assert client.get_object(**obj)["Body"].read() == old
        client.copy_object(**request)
        assert client.get_object(**obj)["Body"].read() == blocks[0]
        assert client.get_object(**obj, VersionId=previous["VersionId"])["Body"].read() == old
    check_integrity(folder)
    print(f"CopyObject recovery passed: {fault}")


def check_part_copy(folder, fault):
    source = dict(Bucket=obj["Bucket"], Key="source")
    with server(folder) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_object(**source, Body=blocks[0])
        upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")
        session = dict(**obj, UploadId=upload["UploadId"])
        prior = client.upload_part(**session, PartNumber=1, Body=b"prior")
    request = dict(**session, CopySource=source, PartNumber=1)
    with server(folder, fault) as (client, proc):
        if fault == "full":
            expect_full(client.upload_part_copy, **request)
        else:
            try:
                client.upload_part_copy(**request)
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("part copy was not interrupted")
    with server(folder) as (client, _):
        part, = client.list_parts(**session)["Parts"]
        assert part["ETag"] == prior["ETag"] and part["Size"] == 5
        result = client.upload_part_copy(**request)["CopyPartResult"]
        part = dict(PartNumber=1, ETag=result["ETag"], ChecksumCRC32=result["ChecksumCRC32"])
        client.complete_multipart_upload(**session, MultipartUpload={"Parts": [part]})
        assert client.get_object(**obj)["Body"].read() == blocks[0]
    check_integrity(folder)
    print(f"UploadPartCopy recovery passed: {fault}")


def check_batch(folder):
    bucket = obj["Bucket"]
    keys = [obj["Key"], "second"]
    with server(folder) as (client, _):
        client.create_bucket(Bucket=bucket)
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        items = [dict(Key=k, VersionId=client.put_object(Bucket=bucket, Key=k, Body=old)["VersionId"])
                 for k in keys]
    # Start with a permanent delete, then exhaust pages creating markers.
    # A storage error must roll back even the first successful mutation.
    with server(folder, "full") as (client, _):
        markers = [{"Key": f"unseen-{n}"} for n in range(999)]
        expect_full(client.delete_objects, Bucket=bucket, Delete={"Objects": items[:1] + markers})
    with server(folder, "batch-delete") as (client, proc):
        assert not client.list_object_versions(Bucket=bucket).get("DeleteMarkers")
        try:
            client.delete_objects(Bucket=bucket, Delete={"Objects": items})
        except ConnectionClosedError:
            assert proc.wait(timeout=5) == 86
        else:
            raise AssertionError("batch deletion was not interrupted")
    with server(folder) as (client, _):
        for item in items:
            assert client.get_object(Bucket=bucket, **item)["Body"].read() == old
        result = client.delete_objects(Bucket=bucket, Delete={"Objects": items})
        assert result["Deleted"] == items
        assert not client.list_object_versions(Bucket=bucket).get("Versions")
    check_integrity(folder)
    print("DeleteObjects disk full, crash rollback and retry passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check_batch(directory)
    for point in ("part-copy-chunk", "part-copy", "full"):
        with tempfile.TemporaryDirectory() as directory:
            check_part_copy(directory, point)
    for point in ("copy-object", "full"):
        with tempfile.TemporaryDirectory() as directory:
            check_copy(directory, point)
    for point in ("mid-copy", "before-commit", "after-commit", "full"):
        with tempfile.TemporaryDirectory() as directory:
            check(directory, point)
