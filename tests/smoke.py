"""Run against a private temporary store, never a configured endpoint."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import http.client
import io
import hashlib
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.config import Config
from botocore.exceptions import ClientError

binary = Path(os.environ.get("CUTIE_BIN", "target/debug/cutie-storage")).resolve()
secret = secrets.token_hex(32)
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    bind = "127.0.0.1:%s" % sock.getsockname()[1]
url = "http://" + bind


def start(directory, executable=binary):
    proc = subprocess.Popen([executable], env=dict(os.environ, CUTIE_BIND=bind,
        CUTIE_DATA=directory, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret))
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("Startup failed")
        try:
            if urllib.request.urlopen(url + "/_health", timeout=1).read() == b"ok":
                return proc
        except OSError:
            time.sleep(.05)
    proc.kill()
    raise RuntimeError("Startup timeout")


def client(password):
    return boto3.client("s3", endpoint_url=url, region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key=password,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      retries={"max_attempts": 0}))


def expect(code, fn, **kwargs):
    try:
        fn(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
        return
    raise AssertionError(code)


def conditional_reads(obj, payload):
    head = s3.head_object(**obj)
    tag, modified = head["ETag"], head["LastModified"]
    earlier = modified - timedelta(seconds=1)
    for read in (s3.get_object, s3.head_object):
        for status, conditions in [
            (200, dict(IfMatch="*")),
            (200, dict(IfModifiedSince=earlier)),
            (200, dict(IfUnmodifiedSince=modified)),
            (200, dict(IfMatch=tag, IfUnmodifiedSince=earlier)),
            (200, dict(IfNoneMatch='"different"', IfModifiedSince=modified)),
            (304, dict(IfNoneMatch="*")),
            (304, dict(IfNoneMatch="W/" + tag)),
            (304, dict(IfModifiedSince=modified)),
            (304, dict(IfNoneMatch=tag, IfModifiedSince=earlier)),
            (304, dict(IfNoneMatch=tag, Range="bytes=99999999-")),
            (412, dict(IfMatch="W/" + tag)),
            (412, dict(IfUnmodifiedSince=earlier)),
            (412, dict(IfMatch='"different"', IfNoneMatch=tag)),
        ]:
            try:
                result = read(**obj, **conditions)
            except ClientError as exc:
                meta = exc.response["ResponseMetadata"]
                assert status != 200 and meta["HTTPStatusCode"] == status, (conditions, exc)
                if status == 304:
                    headers = meta["HTTPHeaders"]
                    assert headers.get("content-length", str(len(payload))) == str(len(payload)), headers
                    assert headers["etag"] == tag
                    assert headers["last-modified"] == head["ResponseMetadata"]["HTTPHeaders"]["last-modified"]
                elif read == s3.get_object:
                    assert exc.response["Error"]["Code"] == "PreconditionFailed"
            else:
                assert status == result["ResponseMetadata"]["HTTPStatusCode"] == 200
                assert result["ETag"] == tag
                if read == s3.get_object:
                    assert result["Body"].read() == payload


def corrupt_trailer(path, algorithm):
    # Sign a request with a syntactically valid but incorrect CRC trailer.
    method = "PUT"
    name = "x-amz-checksum-" + algorithm
    digest = "AAAAAAAAAAA=" if algorithm == "crc64nvme" else "AAAAAA=="
    body = f"3\r\nbad\r\n0\r\n{name}:{digest}\r\n\r\n".encode()
    req = AWSRequest(method=method, url=url + path, data=body, headers={
        "Content-Encoding": "aws-chunked",
        "X-Amz-Decoded-Content-Length": "3",
        "X-Amz-Trailer": name,
        "X-Amz-Content-SHA256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    })
    SigV4Auth(Credentials("test", secret), "s3", "us-east-1").add_auth(req)
    conn = http.client.HTTPConnection(bind, timeout=3)
    try:
        conn.request(method, path, body, dict(req.headers))
        res = conn.getresponse()
        error = res.read()
        assert res.status == 400 and b"<Code>BadDigest</Code>" in error, (res.status, error)
    finally:
        conn.close()


s3 = client(secret)
b = dict(Bucket="test-docs")
obj = dict(**b, Key="docs/파일 + <img>.bin")
payload = os.urandom(131072)
with tempfile.TemporaryDirectory() as directory:
    prior = os.environ.get("CUTIE_PREVIOUS_BIN")
    proc = start(directory, Path(prior).resolve() if prior else binary)
    try:
        for path, status in [("/", 403), ("/_cutie/", 401)]:
            try:
                urllib.request.urlopen(url + path)
                raise AssertionError("anonymous access")
            except urllib.error.HTTPError as e:
                assert e.code == status, e
        expect("SignatureDoesNotMatch", client("invalid").list_buckets)
        s3.create_bucket(**b)
        s3.head_bucket(**b)
        assert s3.list_buckets()["Buckets"][0]["Name"] == b["Bucket"]
        put = s3.put_object(**obj, Body=payload, Metadata={"author":"test"}, ContentType="image/png")
        expect("BucketNotEmpty", s3.delete_bucket, **b)
        expect("BadDigest", s3.put_object, **obj, Body=b"bad", ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        proc.kill()
        proc.wait()
        proc = start(directory)
        restored = Path(directory) / "restore"
        restored.mkdir()
        with sqlite3.connect(Path(directory)/"cutie.db") as source, sqlite3.connect(restored/"cutie.db") as dest:
            source.backup(dest)
            assert dest.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        checked = s3.head_object(**obj, ChecksumMode="ENABLED")
        if prior:
            assert "ChecksumCRC32" not in checked
        else:
            assert checked["ChecksumCRC32"] == put["ChecksumCRC32"]
        head = s3.head_object(**obj)
        assert head["Metadata"]["author"] == "test" and head["ContentType"] == "image/png"
        assert head["ETag"] == put["ETag"] and head["ContentLength"] == len(payload)
        assert s3.get_object(**obj)["Body"].read() == payload
        # Deliver the final byte only after SIGTERM closes the listening socket.
        pending = dict(**b, Key="in-flight")
        upload = s3.generate_presigned_url("put_object", Params=pending, ExpiresIn=60)
        conn = http.client.HTTPConnection(bind, timeout=3)
        conn.putrequest("PUT", upload.removeprefix(url))
        conn.putheader("Content-Length", "2")
        conn.endheaders(b"a")
        assert urllib.request.urlopen(url + "/_health", timeout=2).read() == b"ok"
        proc.terminate()
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", conn.port), timeout=.2):
                    time.sleep(.01)
            except ConnectionResetError:
                # Linux can reset a probe queued just as the listener closes.
                # Retry until a fresh connection is explicitly refused.
                time.sleep(.01)
            except ConnectionRefusedError:
                break
        else:
            raise AssertionError("Listener is still open")
        conn.send(b"b")
        response = conn.getresponse()
        assert response.status == 200, response.read()
        response.read()
        conn.close()
        assert proc.wait(timeout=5) == 0
        proc = start(directory)
        assert s3.get_object(**pending)["Body"].read() == b"ab"
        proc.terminate()
        assert proc.wait(timeout=5) == 0
        proc = start(restored)
        if not prior:
            assert s3.head_object(**obj, ChecksumMode="ENABLED")["ChecksumCRC32"] == put["ChecksumCRC32"]
        assert s3.get_object(**obj)["Body"].read() == payload
        conditional_reads(obj, payload)
        part = s3.get_object(**obj, IfMatch=put["ETag"], Range="bytes=5-15")
        assert part["ResponseMetadata"]["HTTPStatusCode"] == 206 and part["Body"].read() == payload[5:16]
        signed = s3.generate_presigned_url("get_object", Params=obj, ExpiresIn=60)
        assert urllib.request.urlopen(signed).read() == payload
        req = urllib.request.Request(url+"/_cutie/", headers={"Authorization":"Basic "+base64.b64encode(("test:"+secret).encode()).decode()})
        def console():
            return urllib.request.urlopen(req, timeout=5).read().decode()
        html = console()
        assert "No incomplete uploads." in html
        assert "&lt;img&gt;" in html and "<img>" not in html
        # Competing writers must never expose mixed bytes and metadata.
        race = dict(**b, Key="race")
        expect("NoSuchKey", s3.put_object, **race, Body=b"missing", IfMatch=put["ETag"])

        writers = ("aika", "risa", "kana", "emiru", "ayano", "nagisa", "miyu", "haruka")
        assert all(f"var(--{name})" in html for name in writers)

        def compete(condition):
            def claim(writer):
                try:
                    body = f"{generation}/{writer}".encode()
                    s3.put_object(**race, Body=body, **condition)
                    return body
                except ClientError as e:
                    assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 412, e
                    assert e.response["Error"]["Code"] == "PreconditionFailed", e
            generation = "update" if "IfMatch" in condition else "create"
            with ThreadPoolExecutor(max_workers=len(writers)) as workers:
                results = list(workers.map(claim, writers))
            winners = [v for v in results if v is not None]
            assert len(winners) == 1, results
            result = s3.get_object(**race)
            assert result["Body"].read() == winners[0]
            return result["ETag"]

        previous = compete({"IfNoneMatch": "*"})
        updated = compete({"IfMatch": previous})
        expect("PreconditionFailed", s3.put_object, **race, Body=b"stale", IfMatch=previous)
        assert s3.head_object(**race)["ETag"] == updated

        def write(index):
            s3.put_object(**race, Body=bytes([index])*65536, Metadata={"id":str(index)})
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(write, range(12)))
        result = s3.get_object(**race)
        assert result["Body"].read() == bytes([int(result["Metadata"]["id"])])*65536
        original = s3.head_object(**race)["ETag"]
        for algorithm in ("crc32", "crc32c", "crc64nvme"):
            corrupt_trailer("/test-docs/race", algorithm)
            assert s3.head_object(**race)["ETag"] == original
        limit = 32 * 1024 * 1024
        s3.put_object(**race, Body=bytes(limit))
        expect("EntityTooLarge", s3.put_object, **race, Body=bytes(limit+1))
        assert s3.head_object(**race)["ContentLength"] == limit
        s3.delete_object(**race)
        # Managed SDK transfer above the single PUT ceiling.
        big = dict(**b, Key="large.bin")
        content = os.urandom(33 * 1024 * 1024 + 123)
        s3.upload_fileobj(io.BytesIO(content), b["Bucket"], big["Key"],
                          ExtraArgs={"Metadata": {"source":"managed"}})
        head = s3.head_object(**big, ChecksumMode="ENABLED")
        assert head["ContentLength"] == len(content) and head["Metadata"]["source"] == "managed"
        assert head["ETag"].endswith('-5"'), head
        assert s3.get_object(**big)["Body"].read() == content
        assert s3.get_object(**big, Range="bytes=8388604-8388611")["Body"].read() == content[8388604:8388612]
        s3.delete_object(**big)

        # Preserve the old object until the complete transaction succeeds.
        old = s3.put_object(**big, Body=b"original")
        upload = s3.create_multipart_upload(**big, ContentType="text/plain", ChecksumAlgorithm="SHA256")
        session = dict(**big, UploadId=upload["UploadId"])
        assert s3.list_multipart_uploads(**b, Prefix="large")["Uploads"][0]["UploadId"] == session["UploadId"]
        def send(number, body):
            reply = s3.upload_part(**session, PartNumber=number, Body=body, ChecksumAlgorithm="SHA256")
            return dict(PartNumber=number, ETag=reply["ETag"], ChecksumSHA256=reply["ChecksumSHA256"])
        def finish(parts, **kwargs):
            return s3.complete_multipart_upload(**session, MultipartUpload={"Parts": parts}, **kwargs)
        tail = send(2, b"end")
        small = send(1, b"small")
        expect("EntityTooSmall", finish, parts=[small, tail])
        first = send(1, content[:5*1024*1024])
        expect("InvalidPart", finish, parts=[small, tail])
        expect("InvalidPartOrder", finish, parts=[tail, first])
        expect("PreconditionFailed", finish, parts=[first, tail], IfNoneMatch="*")
        expect("NoSuchUpload", s3.abort_multipart_upload, **dict(session, Key="wrong"))
        proc.kill()
        proc.wait()
        proc = start(restored)
        assert s3.get_object(**big)["Body"].read() == b"original"
        html = console()
        assert session["UploadId"] in html and "5.0 MiB in stored parts" in html
        page = s3.list_parts(**session, MaxParts=1)
        assert page["IsTruncated"] and page["Parts"][0]["ETag"] == first["ETag"]
        assert s3.list_parts(**session, PartNumberMarker=page["NextPartNumberMarker"])["Parts"][0]["PartNumber"] == 2
        # Fail after staging all bytes, then retry the same upload.
        expect("BadDigest", finish, parts=[first, tail], ChecksumSHA256="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=-2")
        assert s3.get_object(**big)["Body"].read() == b"original"
        done = finish([first, tail], IfMatch=old["ETag"])
        composite = hashlib.sha256(b"".join(base64.b64decode(p["ChecksumSHA256"]) for p in [first, tail]))
        assert done["ChecksumSHA256"] == base64.b64encode(composite.digest()).decode() + "-2"
        assert s3.head_object(**big, ChecksumMode="ENABLED")["ChecksumSHA256"] == done["ChecksumSHA256"]
        expect("PreconditionFailed", s3.get_object, **big, IfMatch=old["ETag"], Range="bytes=0-2")
        size = 5*1024*1024 + 3
        for call in (s3.get_object, s3.head_object):
            for span in (f"bytes={size}-", "bytes=-0"):
                try:
                    call(**big, Range=span)
                except ClientError as exc:
                    meta = exc.response["ResponseMetadata"]
                    assert meta["HTTPStatusCode"] == 416
                    assert meta["HTTPHeaders"]["content-range"] == f"bytes */{size}"
                else:
                    raise AssertionError("unsatisfiable range accepted")
        tail_read = s3.get_object(**big, IfMatch=done["ETag"], Range="bytes=-3")
        assert tail_read["Body"].read() == b"end"
        digests = b"".join(hashlib.md5(chunk, usedforsecurity=False).digest()
                           for chunk in [content[:5*1024*1024], b"end"])
        tag = hashlib.md5(digests, usedforsecurity=False).hexdigest()
        assert done["ETag"] == f'"{tag}-2"'
        assert s3.get_object(**big)["Body"].read() == content[:5*1024*1024] + b"end"
        expect("NoSuchUpload", s3.list_parts, **session)
        s3.put_object(**big, Body=b"")
        for call in (s3.get_object, s3.head_object):
            try:
                call(**big, Range="bytes=-1")
            except ClientError as exc:
                meta = exc.response["ResponseMetadata"]
                assert meta["HTTPStatusCode"] == 416
                assert meta["HTTPHeaders"]["content-range"] == "bytes */0"
            else:
                raise AssertionError("empty suffix accepted")
        s3.delete_object(**big)
        assert session["UploadId"] not in console()
        big = dict(**b, Key="<script>hidden</script>")
        cancelled = s3.create_multipart_upload(**big)
        session = dict(**big, UploadId=cancelled["UploadId"])
        html = console()
        assert "No parts yet" in html and "&lt;script&gt;hidden" in html and "<script>" not in html
        s3.upload_part(**session, PartNumber=1, Body=b"temporary")
        assert "9 B in stored parts" in console()
        s3.upload_part(**session, PartNumber=1, Body=b"new")
        assert "3 B in stored parts" in console()
        s3.abort_multipart_upload(**session)
        expect("NoSuchUpload", s3.list_parts, **session)
        assert not s3.list_multipart_uploads(**b).get("Uploads")
        assert "No incomplete uploads." in console()
        with sqlite3.connect(restored/"cutie.db") as check:
            assert check.execute("SELECT count(*) FROM upload_parts").fetchone() == (0,)
        for key in ["docs/one", "empty"]:
            s3.put_object(**b, Key=key, Body=b"")
        page = s3.list_objects_v2(**b, Delimiter="/", MaxKeys=1)
        assert page["CommonPrefixes"] == [{"Prefix":"docs/"}]
        page = s3.list_objects_v2(**b, Delimiter="/", ContinuationToken=page["NextContinuationToken"])
        assert page["Contents"][0]["Key"] == "empty" and not page["IsTruncated"]
        keys = [e["Key"] for e in s3.list_objects_v2(**b, Prefix="docs/")["Contents"]]
        assert keys == ["docs/one",obj["Key"]], keys
        for key in keys + ["empty"]:
            s3.delete_object(**b, Key=key)
        expect("NoSuchKey", s3.get_object, **obj)
        pending = s3.create_multipart_upload(**big)
        expect("BucketNotEmpty", s3.delete_bucket, **b)
        s3.abort_multipart_upload(**big, UploadId=pending["UploadId"])
        s3.delete_bucket(**b)
    finally:
        proc.terminate()
        proc.wait()
    with sqlite3.connect(Path(directory)/"cutie.db") as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
print("Smoke test passed")
