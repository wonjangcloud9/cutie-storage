"""HTTPS non-seekable requests, integrity failures and pending part recovery."""

import http.client
import io
import json
import os
import secrets
import ssl
import subprocess
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from sealed_parts import setup
from sealed_version import call

from recovery import secret, server


class Source:
    def __init__(self, data):
        self.source = io.BytesIO(data)

    def read(self, n=-1):
        return self.source.read(n)


def negative(s3, cert):
    path = "/streams/held"
    url = s3.meta.endpoint_url
    context = ssl.create_default_context(cafile=str(cert))
    length = "X-Amz-Decoded-Content-Length"
    name = "x-amz-checksum-crc32"
    good = b"3\r\nabc\r\n0\r\nx-amz-checksum-crc32:NSRBwg==\r\n\r\n"
    for mode in ("digest", "suffix", "truncated", "injected", "removed", "wrong-key", "copy"):
        req = AWSRequest(
            method="PUT",
            url=url + path,
            headers={
                "Content-Encoding": "aws-chunked",
                "X-Amz-Trailer": name,
                "X-Amz-Content-SHA256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            },
        )
        if mode == "removed":
            req.headers[length] = "3"
        SigV4Auth(
            Credentials("test", secret if mode != "wrong-key" else "incorrect"), "s3", "us-east-1"
        ).add_auth(req)
        headers = dict(req.headers)
        if mode == "removed":
            del headers[length]
        if mode == "injected":
            headers[length] = "3"
        if mode == "copy":
            headers["X-Amz-Copy-Source"] = "/streams/empty"
        wire = {"digest": good.replace(b"abc", b"abd"), "suffix": good + b"junk", "truncated": good[:-2]}.get(
            mode, good
        )
        conn = http.client.HTTPSConnection(urlsplit(url).netloc, context=context, timeout=5)
        try:
            conn.request("PUT", path, [wire[:4], wire[4:]], headers, encode_chunked=True)
            res = conn.getresponse()
            body = res.read()
            assert res.status in (400, 403, 411), (mode, res.status, body)
            if mode == "digest":
                assert b"<Code>BadDigest</Code>" in body, body
            if mode in ("wrong-key", "injected", "copy"):
                assert res.status == 403, (mode, body)
        finally:
            conn.close()


def slow_clients(s3, cert):
    endpoint = urlsplit(s3.meta.endpoint_url)
    context = ssl.create_default_context(cafile=str(cert))
    with ExitStack() as stack:
        for i in range(2):
            path = f"/streams/slow-{i}"
            req = AWSRequest(
                method="PUT",
                url=s3.meta.endpoint_url + path,
                headers={
                    "X-Amz-Content-SHA256": "UNSIGNED-PAYLOAD",
                    "Expect": "100-continue",
                },
            )
            SigV4Auth(Credentials("test", secret), "s3", "us-east-1").add_auth(req)
            conn = http.client.HTTPSConnection(endpoint.netloc, context=context, timeout=5)
            stack.callback(conn.close)
            conn.putrequest("PUT", path)
            for name, value in req.headers.items():
                conn.putheader(name, value)
            conn.putheader("Transfer-Encoding", "chunked")
            conn.endheaders()
            assert stack.enter_context(conn.sock.makefile("rb")).read(25) == b"HTTP/1.1 100 Continue\r\n\r\n"
        conn = http.client.HTTPSConnection(endpoint.netloc, context=context, timeout=5)
        stack.callback(conn.close)
        conn.request("GET", "/_health")
        assert conn.getresponse().read() == b"ok"
        assert s3.head_object(Bucket="streams", Key="held")["ContentLength"] > 0
        conn = http.client.HTTPSConnection(endpoint.netloc, context=context, timeout=5)
        stack.callback(conn.close)
        conn.request("PUT", path, [b"abc"], dict(req.headers), encode_chunked=True)
        res = conn.getresponse()
        assert res.status == 503 and b"SlowDown" in res.read()


def reader_denied(s3, cert, password, pending):
    with closing(
        boto3.client(
            "s3",
            endpoint_url=s3.meta.endpoint_url,
            region_name="us-east-1",
            verify=str(cert),
            aws_access_key_id="reader",
            aws_secret_access_key=password,
            config=Config(signature_version="s3v4", retries={"max_attempts": 0}),
        )
    ) as client:
        for method, args in [
            (client.put_object, dict(Bucket="streams", Key="held")),
            (client.upload_part, dict(**pending, PartNumber=1)),
        ]:
            try:
                method(**args, Body=Source(b"blocked"))
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied", exc
            else:
                raise AssertionError("reader wrote data")


def exercise(root):
    key, backup, rotated = [setup(root / d) for d in ("source", "backup", "rotate")]
    live, vault, cold, recovered = [root / d for d in ("live", "vault", "cold", "recovered")]
    password = secrets.token_hex(32)
    credentials = key.parent / "reader"
    credentials.write_text(password)
    credentials.chmod(0o600)
    config = key.parent / "profile.json"
    policy = json.loads(config.read_text())
    policy["users"] = [
        dict(
            name="reader",
            access_key="reader",
            secret_file=str(credentials),
            buckets=["streams"],
            role="reader",
        )
    ]
    config.write_text(json.dumps(policy))
    b = dict(Bucket="streams")
    held = dict(**b, Key="held")
    data = os.urandom(11 * 1024**2 + 3)
    pending = dict(**b, Key="pending")
    audit = root / "audit"
    with audit.open("wb") as sink, server(live, security=key.parent, error_log=sink) as (s3, _):
        s3.create_bucket(**b, ObjectLockEnabledForBucket=True)
        seen = []

        def trace(request, **kw):
            seen.append(
                (
                    request.headers.get("Transfer-Encoding"),
                    request.headers.get("X-Amz-Decoded-Content-Length"),
                )
            )

        for op in ("PutObject", "UploadPart"):
            s3.meta.events.register("before-send.s3." + op, trace)
        s3.put_object(**b, Key="empty", Body=Source(b""))
        assert s3.get_object(**b, Key="empty")["Body"].read() == b""
        result = s3.put_object(
            **held,
            Body=Source(data),
            ObjectLockLegalHoldStatus="ON",
            ChecksumAlgorithm="SHA256",
            ContentLanguage="ko",
        )
        assert s3.get_object(**held)["Body"].read() == data
        negative(s3, key.parent / "cert")
        assert len(s3.list_object_versions(**b, Prefix="held")["Versions"]) == 1
        pending["UploadId"] = s3.create_multipart_upload(**pending, ChecksumAlgorithm="CRC32")["UploadId"]
        part = s3.upload_part(**pending, PartNumber=1, Body=Source(data), ChecksumAlgorithm="CRC32")
        assert seen == [(b"chunked", None)] * 3, seen
        reader_denied(s3, key.parent / "cert", password, pending)
        try:
            s3.put_object(**held, Body=Source(bytes(32 * 1024**2 + 1)))
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "EntityTooLarge", exc
        else:
            raise AssertionError("unknown stream exceeded cap")
        assert len(s3.list_object_versions(**b, Prefix="held")["Versions"]) == 1
        slow_clients(s3, key.parent / "cert")
        pin = call(vault, backup, "--snapshot", live / "cutie.db", key)["snapshot_sha256"]
    events = [json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")]
    denied = {(e.get("request") or {}).get("operation") for e in events if e.get("status") == 403}
    assert {"PutObject", "UploadPart"} <= denied, denied
    assert any(e.get("status") == 503 and not e.get("request") for e in events)
    assert password not in audit.read_text() and secret not in audit.read_text()
    if previous := os.getenv("CUTIE_PRE_UNKNOWN_BIN"):
        with (
            patch("recovery.release", previous),
            server(vault, security=backup.parent, snapshot=pin, error_log=subprocess.DEVNULL) as (reader, _),
        ):
            assert reader.get_object(**held)["Body"].read() == data
            assert reader.list_parts(**pending)["Parts"][0]["ETag"] == part["ETag"]
        print("Previous server read the held object and pending part metadata")
    call(cold, backup, "--restore-snapshot", vault / "cutie.db", pin)
    call(recovered, rotated, "--rotate-key", cold / "cutie.db", backup)
    assert call(recovered, rotated, "--check-all")["verified"]
    with server(recovered, security=rotated.parent, error_log=subprocess.DEVNULL) as (s3, _):
        obj = s3.get_object(**held)
        assert obj["ContentLanguage"] == "ko" and obj["Body"].read() == data
        try:
            s3.delete_object(**held, VersionId=result["VersionId"])
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("legal hold lost")
        s3.complete_multipart_upload(
            **pending,
            MultipartUpload={
                "Parts": [dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]
            },
        )
        assert s3.get_object(**b, Key="pending")["Body"].read() == data
        if os.getenv("CUTIE_TEST_UNKNOWN_JS") == "1":
            subprocess.run(
                ["node", "tests/js/unknown.mjs"],
                check=True,
                timeout=60,
                text=True,
                env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(rotated.parent / "cert")),
                input=json.dumps(dict(endpoint=s3.meta.endpoint_url, secretAccessKey=secret)),
            )
    print("Unknown-length HTTPS PUT and part, digest, signature, hold and encrypted recovery passed")


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1"),
    ):
        exercise(Path(tmp))
