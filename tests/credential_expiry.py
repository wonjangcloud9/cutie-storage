"""Verify scheduled credential cutovers on one TLS process, then restart."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import binary, test_certificate
from recovery import server


def client(name):
    return boto3.client("s3", endpoint_url=endpoint, verify=str(root / "cert"), region_name="us-east-1",
                        aws_access_key_id=name, aws_secret_access_key=(root / name).read_text(),
                        config=Config(signature_version="s3v4", retries={"max_attempts": 0}))


def fetch(url, expected, token=None):
    headers = {} if token is None else {"Authorization": "Bearer " + (root / token).read_text()}
    try:
        response = urlopen(Request(url, headers=headers), context=context, timeout=5)
    except HTTPError as exc:
        response = exc
    with response:
        assert response.status == expected, response.status
        return response.read()


def denied(action, **kwargs):
    try:
        action(**kwargs)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        assert exc.response["Error"]["Code"] == "AccessDenied"
    else:
        raise AssertionError(action.__name__)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    test_certificate(root / "cert", root / "private")
    context = ssl.create_default_context(cafile=str(root / "cert"))
    (root / "key").write_bytes(secrets.token_bytes(32))
    names = ("former", "replacement", "unrelated", "first", "second")
    for name in names:
        (root / name).write_text(secrets.token_hex(32))
    users = [dict(name="peer" if name == "unrelated" else "worker", role="writer",
                  buckets=["archive"], access_key=name, secret_file=str(root / name)) for name in names[:3]]
    cfg = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
               db_key_file=str(root / "key"), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
               users=users, protected_buckets=[])
    profile = root / "profile.json"
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "reject"),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_SECURITY_FILE=str(profile))

    def invalid(**updates):
        profile.write_text(json.dumps({**cfg, **updates}))
        result = subprocess.run([binary], capture_output=True, env=env, timeout=6)
        assert result.returncode and b"HTTPS" not in result.stdout

    for bad in (None, -1, 0, 253402300800, "never", 1.2, True):
        invalid(users=[dict(users[0], expires_at_unix=bad)])
    previous = dict(token_file=str(root / "first"), expires_at_unix=1)
    invalid(previous_metrics_token=previous)
    invalid(metrics_token_expires_at_unix=1)
    cfg["metrics_token_file"] = str(root / "second")
    invalid(previous_metrics_token=None)
    invalid(previous_metrics_token=dict(token_file=str(root / "first")))
    invalid(previous_metrics_token=dict(previous, token_file=cfg["metrics_token_file"]))
    invalid(previous_metrics_token=previous, metrics_token_expires_at_unix=1)
    invalid(metrics_token_expires_at_unix=None)

    deadline = int(time.time()) + 6
    users[0]["expires_at_unix"] = deadline
    cfg["previous_metrics_token"] = dict(previous, expires_at_unix=deadline)
    profile.write_text(json.dumps(cfg))
    obj = dict(Bucket="archive", Key="evidence")
    data = b"preserved after rotation"
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        metrics = endpoint + "/_cutie/metrics"
        admin.create_bucket(Bucket=obj["Bucket"])
        old, new, other = map(client, names[:3])
        old.put_object(**obj, Body=data)
        signed = old.generate_presigned_url("get_object", Params=obj, ExpiresIn=3600)
        assert fetch(signed, 200) == data
        session = dict(**obj, UploadId=old.create_multipart_upload(**obj)["UploadId"])
        part = dict(**session, PartNumber=1)
        receipt = old.upload_part(**part, Body=data)
        assert old.get_part(**part)["Body"].read() == data
        assert new.get_part(**part)["Body"].read() == data
        for name in ("first", "second"):
            fetch(metrics, 200, name)
            fetch(endpoint + "/_cutie/", 401, name)
        assert time.time() < deadline
        time.sleep(max(0, deadline + .1 - time.time()))
        fetch(signed, 403)
        denied(old.get_object, **obj)
        denied(old.get_part, **part)
        denied(old.upload_part, **part, Body=b"replace")
        denied(old.abort_multipart_upload, **session)
        denied(old.copy_object, **obj, CopySource=obj)
        fetch(metrics, 401, "first")
        fetch(metrics, 200, "second")
        assert new.get_part(**part)["Body"].read() == data
        assert not other.list_multipart_uploads(Bucket=obj["Bucket"]).get("Uploads")
        hidden = other.list_multipart_uploads(Bucket=obj["Bucket"], Delimiter="v", MaxUploads=1)
        assert not hidden.get("CommonPrefixes") and not hidden["IsTruncated"] and not hidden.get("NextKeyMarker")
        assert not hidden.get("Uploads")
        new.complete_multipart_upload(**session, MultipartUpload={"Parts": [
            dict(PartNumber=1, ETag=receipt["ETag"], ChecksumCRC32=receipt["ChecksumCRC32"])]})
        assert new.get_object(**obj)["Body"].read() == data
    cfg.pop("previous_metrics_token")
    cfg["metrics_token_expires_at_unix"] = deadline
    profile.write_text(json.dumps(cfg))
    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        denied(client("former").get_object, **obj)
        fetch(endpoint + "/_cutie/metrics", 401, "second")
        assert client("replacement").get_object(**obj)["Body"].read() == data
    text = (root / "audit").read_text()
    assert all((root / name).read_text() not in text for name in names)
    events = [json.loads(line) for line in text.splitlines() if line.startswith("{")]
    rejected = [row["request"]["operation"] for row in events if row["status"] == 403 and
                row["request"].get("access_key_sha256") == hashlib.sha256(b"former").hexdigest()]
    assert rejected.count("GetObject") == 3 and {"GetPart", "UploadPart", "AbortMultipartUpload", "CopyObject"} <= set(rejected)
    print("S3, presigned URL, staged part and metrics expiry, owner continuity and restart passed")
