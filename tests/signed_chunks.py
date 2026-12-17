"""Real SigV4 per-chunk authentication, with no checksum trailer."""

import gzip
import hashlib
import secrets
import subprocess
import tempfile
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from local_store import start


def upload(endpoint, secret, payload, failure=None, session=None):
    key = "/records/archive.json.gz"
    if session:
        key += "?" + urlencode(dict(partNumber=1, uploadId=session))
    request = AWSRequest(
        method="PUT",
        url=endpoint + key,
        headers={
            "Content-Encoding": "aws-chunked,gzip",
            "X-Amz-Decoded-Content-Length": str(len(payload)),
            "X-Amz-Content-SHA256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        },
    )
    signer = SigV4Auth(Credentials("test", secret), "s3", "us-east-1")
    signer.add_auth(request)
    seed = request.headers["Authorization"].split("Signature=")[1]
    stamp = request.context["timestamp"]
    scope = stamp[:8] + "/us-east-1/s3/aws4_request"
    chunks = [payload[i : i + 8192] for i in range(0, len(payload), 8192)]
    if failure != "incomplete":
        chunks.append(b"")
    wire = bytearray()
    for n, block in enumerate(chunks):
        string = "\n".join(
            [
                "AWS4-HMAC-SHA256-PAYLOAD",
                stamp,
                scope,
                seed,
                hashlib.sha256(b"").hexdigest(),
                hashlib.sha256(block).hexdigest(),
            ]
        )
        seed = signer.signature(string, request)
        signature = "0" * 64 if failure == "terminal" and not block else seed
        wire.extend(f"{len(block):x};chunk-signature={signature}\r\n".encode())
        if failure == "data" and n == 1:
            block = bytes([block[0] ^ 1]) + block[1:]
        wire.extend(block + b"\r\n")
    if failure == "extra":
        wire.extend(b"extra")
    del request.headers["Content-Encoding"]
    with closing(HTTPConnection(urlsplit(endpoint).netloc, timeout=12)) as connection:
        connection.putrequest("PUT", key)
        for name, value in request.headers.items():
            connection.putheader(name, value)
        for coding in ("gzip", "aws-chunked") if failure == "order" else ("aws-chunked", "gzip"):
            connection.putheader("Content-Encoding", coding)
        connection.putheader("Content-Length", str(len(wire)))
        connection.endheaders(wire)
        response = connection.getresponse()
        err = response.read()
        if failure:
            assert response.status in (400, 403), (failure, response.status, err[:150])
        else:
            assert response.status == 200, (response.status, err[:150])


def run(root):
    secret = secrets.token_hex(32)
    with start(root, secret=secret, error_log=subprocess.DEVNULL) as (s3, _, _):
        s3.create_bucket(Bucket="records")
        item = dict(Bucket="records", Key="archive.json.gz")
        data = gzip.compress(secrets.token_bytes(65557))
        upload(s3.meta.endpoint_url, secret, data)
        original = s3.head_object(**item)
        assert original["ContentEncoding"] == "gzip" and original["ContentLength"] == len(data)
        for case in ("order", "data", "terminal", "incomplete", "extra"):
            upload(s3.meta.endpoint_url, secret, gzip.compress(secrets.token_bytes(20001)), case)
            assert s3.get_object(**item)["Body"].read() == data
        session = s3.create_multipart_upload(**item, ContentEncoding="gzip")["UploadId"]
        upload(s3.meta.endpoint_url, secret, data, session=session)
        part = dict(item, UploadId=session, PartNumber=1)
        for case in ("terminal", "incomplete"):
            upload(s3.meta.endpoint_url, secret, b"replacement", case, session)
            assert s3.get_part(**part)["Body"].read() == data
        chosen = s3.list_parts(**item, UploadId=session)["Parts"][0]
        s3.complete_multipart_upload(
            **item, UploadId=session, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=chosen["ETag"])]}
        )
        assert s3.get_object(**item)["Body"].read() == data
        assert s3.head_object(**item)["ContentEncoding"] == "gzip"
        for case in ("incomplete", "terminal"):
            upload(s3.meta.endpoint_url, secret, b"", case)
            assert s3.get_object(**item)["Body"].read() == data
        upload(s3.meta.endpoint_url, secret, b"")
        assert s3.head_object(**item)["ContentLength"] == 0
    print("Signed PUT and UploadPart preserved gzip. Reordered, damaged, truncated and extra frames refused")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))
