"""Exercise opt-in single PUT capacity, admission, checksum and commit boundaries."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import binary, test_certificate

from recovery import server

MIB = 1024**2
bucket = dict(Bucket="put-limit")
obj = dict(**bucket, Key="held")
hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"


def reject(code, call, **params):
    try:
        call(**params)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
        if code == "PreconditionFailed" and "IfNoneMatch" in params:
            assert exc.response["Error"]["Condition"] == "If-None-Match"
    else:
        raise AssertionError(f"missing {code}")


def stalled(client, length, part=None):
    # 100 Continue is emitted when the handler actually polls the upload.
    url = urlsplit(client.generate_presigned_url("upload_part" if part else "put_object", Params=part or obj))
    raw = socket.create_connection((url.hostname, url.port), timeout=5)
    conn = context.wrap_socket(raw, server_hostname=url.hostname)
    conn.sendall((f"PUT {url.path}?{url.query} HTTP/1.1\r\nHost: {url.netloc}\r\n"
                  f"Content-Length: {length}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").encode())
    return conn


def status(conn):
    with conn.makefile("rb") as stream:
        return int(stream.readline().split()[1])


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    test_certificate(root / "cert", root / "private")
    context = ssl.create_default_context(cafile=str(root / "cert"))
    (root / "key").write_bytes(secrets.token_bytes(32))
    password = secrets.token_hex(32)
    (root / "writer").write_text(password)
    (root / "writer").chmod(0o600)
    writer = {"name": "writer", "access_key": "writer", "role": "writer",
              "secret_file": str(root / "writer"), "buckets": [bucket["Bucket"]]}
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=hybrid, users=[writer], protected_buckets=[])))
    folder = root / "db"
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32),
               CUTIE_DATA=str(folder), CUTIE_SECURITY_FILE=str(profile), CUTIE_BIND="127.0.0.1:0")
    for bad in ("", "31", "769", "256MB"):
        result = subprocess.run([binary], env=dict(env, CUTIE_PUT_MIB=bad), capture_output=True, timeout=5)
        assert result.returncode and b"CUTIE_PUT_MIB" in result.stderr

    for bad in ("", "31", "769", "64MB"):
        result = subprocess.run([binary], env=dict(env, CUTIE_PART_MIB=bad), capture_output=True, timeout=5)
        assert result.returncode and b"CUTIE_PART_MIB" in result.stderr

    for bad in ("", "31", "769", "128MB"):
        result = subprocess.run([binary], env=dict(env, CUTIE_COPY_PART_MIB=bad), capture_output=True, timeout=5)
        assert result.returncode and b"CUTIE_COPY_PART_MIB" in result.stderr

    os.environ["CUTIE_PUT_MIB"] = "33"
    data = os.urandom(33 * MIB)
    checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
    params = dict(**obj, Body=data, ObjectLockLegalHoldStatus="ON", ChecksumAlgorithm="SHA256",
                  Metadata={"attempt": "new"})
    with (root / "audit").open("wb") as log:
        with server(folder, security=root, error_log=log) as (s3, _):
            s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
            prior = s3.put_object(**obj, Body=b"old", ObjectLockLegalHoldStatus="ON")
            with stalled(s3, len(data)) as active:
                assert status(active) == 100
                active.sendall(data[:MIB])
                rule = {"Effect":"Deny","Principal":"*", "Action":"s3:PutObject",
                        "Resource":f"arn:aws:s3:::{obj['Bucket']}/{obj['Key']}"}
                s3.put_bucket_policy(**bucket, Policy=json.dumps({"Version":"2012-10-17", "Statement":[rule]}))
                active.sendall(data[MIB:])
                assert status(active) == 403
            with stalled(s3, len(data)) as denied:
                assert status(denied) == 403
            assert s3.head_object(**obj)["VersionId"] == prior["VersionId"]
            s3.delete_bucket_policy(**bucket)
            with stalled(s3, len(data)) as first:
                assert status(first) == 100
                with stalled(s3, len(data)) as second:
                    assert status(second) == 503
                assert s3.get_object(**obj)["Body"].read() == b"old"
                s3.put_object(**bucket, Key="small", Body=b"ok")
            session = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
            reject("EntityTooLarge", s3.upload_part, **session, PartNumber=1, Body=data)
            s3.abort_multipart_upload(**session)
            reject("EntityTooLarge", s3.put_object, **obj, Body=data + b"x")
            reject("BadDigest", s3.put_object, **params, ChecksumSHA256=base64.b64encode(bytes(32)).decode())
            reject("PreconditionFailed", s3.put_object, **params, IfNoneMatch="*")
            assert s3.head_object(**obj)["VersionId"] == prior["VersionId"]
        with server(folder, "ingest-sealed", security=root, error_log=log) as (s3, proc):
            with stalled(s3, len(data)) as conn:
                assert status(conn) == 100
                conn.sendall(data[:256 * 1024])
                assert proc.wait(timeout=10) == 86
        assert not list(folder.glob(".upload-*"))
        with server(folder, "ingest-corrupt", security=root, error_log=log) as (s3, _):
            reject("InternalError", s3.put_object, **params, IfMatch=prior["ETag"])
            assert s3.get_object(**obj)["Body"].read() == b"old"
            assert s3.head_object(**obj)["VersionId"] == prior["VersionId"]
        with server(folder, "large-put", security=root, error_log=log) as (s3, proc):
            try:
                s3.put_object(**params, IfMatch=prior["ETag"])
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("write did not stop at injected interruption")
        with server(folder, security=root, error_log=log) as (s3, _):
            assert s3.get_object(**obj)["Body"].read() == b"old"
            result = s3.put_object(**params, IfMatch=prior["ETag"])
            assert result["ChecksumSHA256"] == checksum
            assert result["ETag"] == '"' + hashlib.md5(data).hexdigest() + '"'
            source = dict(Bucket="live-source", Key="plain")
            s3.create_bucket(Bucket=source["Bucket"])
            # No checksum header on a presigned request, with a partial last frame.
            unsigned = dict(Bucket=source["Bucket"], Key="partial")
            url = urlsplit(s3.generate_presigned_url("put_object", Params=unsigned))
            conn = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=30)
            try:
                conn.request("PUT", f"{url.path}?{url.query}", body=data[:-17])
                response = conn.getresponse()
                assert response.status == 200
                crc = response.getheader("x-amz-checksum-crc64nvme")
                assert crc
                response.read()
            finally:
                conn.close()
            saved = s3.get_object(**unsigned, ChecksumMode="ENABLED")
            assert saved["ChecksumCRC64NVME"] == crc and saved["Body"].read() == data[:-17]
            src = s3.put_object(**source, Body=data, ChecksumAlgorithm="SHA256")
            copy = dict(**bucket, Key="restore", CopySource=source, CopySourceIfMatch=src["ETag"],
                        ObjectLockLegalHoldStatus="ON")
            previous = s3.put_object(**bucket, Key="restore", Body=b"original", ObjectLockLegalHoldStatus="ON")
        del os.environ["CUTIE_PUT_MIB"]
        with server(folder, "copy-object", security=root, error_log=log) as (s3, proc):
            try:
                s3.copy_object(**copy)
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("copy did not stop at injected interruption")
        with server(folder, security=root, error_log=log) as (s3, _):
            dest = dict(**bucket, Key=copy["Key"])
            assert s3.get_object(**dest)["Body"].read() == b"original"
            reject("PreconditionFailed", s3.copy_object, **dict(copy, CopySourceIfMatch=previous["ETag"]))
            restored = s3.copy_object(**copy)
            assert restored["CopyObjectResult"]["ETag"] == src["ETag"]
            assert s3.get_object(**dest)["Body"].read() == data
            assert len(s3.list_object_versions(**bucket, Prefix=dest["Key"])["Versions"]) == 2
            for version in (restored, previous):
                reject("AccessDenied", s3.delete_object, **dest, VersionId=version["VersionId"])
            reject("EntityTooLarge", s3.put_object, **params)
            saved = s3.get_object(**obj, ChecksumMode="ENABLED")
            assert saved["Body"].read() == data and saved["ChecksumSHA256"] == checksum
            assert saved["Metadata"] == {"attempt": "new"}
            assert len(s3.list_object_versions(**bucket, Prefix=obj["Key"])["Versions"]) == 2
            for version in (result, prior):
                reject("AccessDenied", s3.delete_object, **obj, VersionId=version["VersionId"])
        os.environ.update(CUTIE_PART_MIB="33", CUTIE_PUT_MIB="33")
        with server(folder, security=root, error_log=log) as (s3, _):
            session = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")["UploadId"])
            part = dict(**session, PartNumber=1)
            with closing(boto3.client("s3", region_name="us-east-1", endpoint_url=s3.meta.endpoint_url,
                              verify=str(root / "cert"), aws_access_key_id="writer",
                              aws_secret_access_key=password, config=Config(signature_version="s3v4"))) as other:
                with stalled(other, len(data), part) as denied:
                    assert status(denied) == 404
            canceled = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
            with stalled(s3, len(data), dict(**canceled, PartNumber=1)) as active:
                assert status(active) == 100
                active.sendall(data[:MIB])
                s3.abort_multipart_upload(**canceled)
                active.sendall(data[MIB:])
                assert status(active) == 404
            with stalled(s3, len(data), part) as first:
                assert status(first) == 100
                with stalled(s3, len(data)) as second:
                    assert status(second) == 503
            assert not s3.list_parts(**session).get("Parts")
        del os.environ["CUTIE_PUT_MIB"]
        with server(folder, security=root, error_log=log) as (s3, _):
            reject("EntityTooLarge", s3.put_object, **params)
            copied = s3.upload_part_copy(**part, CopySource=source, CopySourceIfMatch=src["ETag"])
            assert copied["CopyPartResult"]["ChecksumSHA256"] == checksum
            reject("EntityTooLarge", s3.upload_part, **part, Body=data + b"x", ChecksumAlgorithm="SHA256")
        with server(folder, "ingest-corrupt", security=root, error_log=log) as (s3, _):
            reject("InternalError", s3.upload_part, **part, Body=bytes(len(data)), ChecksumAlgorithm="SHA256")
            assert s3.get_part(**part)["Body"].read() == data
        with server(folder, "large-part", security=root, error_log=log) as (s3, proc):
            try:
                s3.upload_part(**part, Body=bytes(len(data)), ChecksumAlgorithm="SHA256")
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("large part replacement was not interrupted")
        del os.environ["CUTIE_PART_MIB"]
        with server(folder, security=root, error_log=log) as (s3, _):
            reject("EntityTooLarge", s3.upload_part_copy, **part, CopySource=source)
            assert s3.get_part(**part)["Body"].read() == data
            s3.abort_multipart_upload(**session)
    assert json.loads(subprocess.check_output([binary, "--check-all"], env=env))["verified"]
    print("Large PUT admission, part limit, checksum, preconditions, crash rollback and retained restart passed")
