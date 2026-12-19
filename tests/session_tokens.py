"""Local AWS Query STS, temporary S3 access and session cutovers over TLS."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
from unittest.mock import patch
from urllib.error import HTTPError
import ssl
import tempfile
import time
from urllib.request import urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server, secret


def sdk(service, name, password, token=None):
    return boto3.client(service, endpoint_url=endpoint, verify=str(root / "cert"), region_name="us-east-1",
                        aws_access_key_id=name, aws_secret_access_key=password, aws_session_token=token,
                        config=Config(signature_version="s3v4" if service == "s3" else "v4",
                                      retries={"max_attempts": 0}))


def parent(service, name="issuer"):
    return sdk(service, name, (root / name).read_text())


def temporary(bundle, service="s3"):
    return sdk(service, bundle["AccessKeyId"], bundle["SecretAccessKey"], bundle["SessionToken"])


def deny(call, code=403, **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == code, (call.__name__, exc.response["ResponseMetadata"]["HTTPStatusCode"])
        return
    raise AssertionError(call.__name__)


hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for name, role in (("issuer", "writer"), ("other", "writer"), ("limited", "reader"), ("static", "writer")):
        (root / name).write_text(secrets.token_hex(32))
        users.append(dict(name="worker" if name in ("issuer", "static") else name, role=role,
                          buckets=["archive"], access_key=name, secret_file=str(root / name),
                          session_tokens=name != "static"))
    cfg = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
               db_key_file=str(root / "key"), hybrid_only=hybrid, bucket_owner_id="123456789012",
               users=users, protected_buckets=[])
    profile = root / "profile.json"
    profile.write_text(json.dumps(cfg))
    obj = dict(Bucket="archive", Key="receipt")
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        admin.create_bucket(Bucket="archive")
        admin.create_bucket(Bucket="outside")
        sts = parent("sts")
        started = int(time.time())
        issued = sts.get_session_token(DurationSeconds=900)
        assert issued["ResponseMetadata"]["HTTPHeaders"]["cache-control"] == "no-store"
        first = issued["Credentials"]
        assert started + 900 <= first["Expiration"].timestamp() <= time.time() + 900
        writer = temporary(first)
        writer.put_object(**obj, Body=b"one")
        assert writer.get_object(**obj)["Body"].read() == b"one"
        who = temporary(first, "sts").get_caller_identity()
        assert who["Account"] == "123456789012" and who["Arn"] == "arn:aws:iam::123456789012:user/worker"
        assert who["UserId"] == sts.get_caller_identity()["UserId"] == "worker"
        deny(temporary(first, "sts").get_session_token)
        deny(parent("sts", "static").get_session_token)
        deny(sdk("sts", "test", secret).get_session_token)
        deny(sts.get_session_token, 400, DurationSeconds=129601)
        deny(sts.get_session_token, 400, SerialNumber="unsupported", TokenCode="123456")
        deny(writer.get_object, Bucket="outside", Key="receipt")
        for token in (None, "invalid", sts.get_session_token()["Credentials"]["SessionToken"]):
            deny(sdk("s3", first["AccessKeyId"], first["SecretAccessKey"], token).get_object, **obj)
        deny(sdk("s3", "issuer", (root / "issuer").read_text(), first["SessionToken"]).get_object, **obj)
        signed = writer.generate_presigned_url("get_object", Params=obj)
        with urlopen(signed, context=ssl.create_default_context(cafile=str(root / "cert")), timeout=5) as response:
            assert response.read() == b"one"
        reader = temporary(parent("sts", "limited").get_session_token()["Credentials"])
        assert reader.get_object(**obj)["Body"].read() == b"one"
        deny(reader.put_object, **obj, Body=b"no")
        admin.put_object(Bucket="outside", Key="receipt", Body=b"private")
        copied = dict(Bucket="archive", Key="copied")
        writer.copy_object(**copied, CopySource=obj)
        deny(writer.copy_object, **copied, CopySource=dict(Bucket="outside", Key="receipt"))
        assert writer.get_object(**copied)["Body"].read() == b"one"
        staged = dict(Bucket="archive", Key="pending")
        upload = dict(**staged, UploadId=writer.create_multipart_upload(**staged)["UploadId"])
        part = dict(**upload, PartNumber=1)
        receipt = writer.upload_part(**part, Body=b"pending")
        completion = dict(Parts=[dict(PartNumber=1, ETag=receipt["ETag"], ChecksumCRC32=receipt["ChecksumCRC32"])])
        assert writer.get_part(**part)["Body"].read() == b"pending"
        nxt = temporary(sts.get_session_token()["Credentials"])
        assert nxt.list_parts(**upload)["Parts"][0]["ETag"] == receipt["ETag"]
        other_sts = parent("sts", "other")
        outsider = temporary(other_sts.get_session_token()["Credentials"])
        deny(outsider.get_part, 404, **part)
        deny(outsider.list_parts, 404, **upload)
        deny(outsider.abort_multipart_upload, 404, **upload)
        deny(outsider.complete_multipart_upload, 404, **upload, MultipartUpload=completion)
        for _ in range(63):
            other_sts.get_session_token()
        deny(other_sts.get_session_token, 503)
        assert outsider.get_object(**obj)["Body"].read() == b"one"

        command = [sys.executable, str(Path("tools/session_credentials.py").resolve()),
                   "--endpoint", endpoint, "--ca-file", str(root / "cert"), "--access-key", "issuer",
                   "--secret-file", str(root / "issuer")]
        (root / "issuer").chmod(0o644)
        for args in ([], ["--endpoint", endpoint.replace("https:", "http:")],
                     ["--secret-file", str(root / "bad-link")], ["--ca-file", str(root / "key")],
                     ["--access-key", "other"]):
            failure = subprocess.run(command + args, capture_output=True, timeout=20)
            assert failure.returncode and not failure.stdout and (root / "issuer").read_bytes() not in failure.stderr
            if not args:
                (root / "issuer").chmod(0o600)
                (root / "bad-link").symlink_to(root / "issuer")
        config = root / "config"
        config.write_text("[profile reports]\nregion = us-east-1\ncredential_process = " + shlex.join(command) + "\n")
        clean = dict(PATH=os.environ["PATH"], HOME=folder, AWS_CONFIG_FILE=str(config),
                     AWS_DEFAULT_PROFILE="reports",
                     AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_EC2_METADATA_DISABLED="true", AWS_PAGER="")
        with patch.dict(os.environ, clean, clear=True):
            reports = boto3.Session()
            assert reports.get_credentials().method == "custom-process"
            process = reports.client("s3", endpoint_url=endpoint, verify=str(root / "cert"))
            assert process.get_object(**obj)["Body"].read() == b"one"
        if os.getenv("CUTIE_SESSION_CLI") == "1":
            subprocess.run(["aws", "--profile", "reports", "--endpoint-url", endpoint, "--ca-bundle",
                            str(root / "cert"), "s3api", "head-object", "--bucket", "archive", "--key", "receipt"],
                           env=clean, stdout=subprocess.DEVNULL, timeout=30, check=True)
            print("AWS CLI credential_process passed")
    raw = (root / "audit").read_text()
    assert all(first[field] not in raw for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"))
    assert (root / "issuer").read_text() not in raw

    deadline = int(time.time()) + 6
    users[0]["expires_at_unix"] = deadline
    profile.write_text(json.dumps(cfg))
    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        # Sessions are stored, so the earlier key still works after the restart.
        restored = temporary(first)
        assert restored.get_object(**obj)["Body"].read() == b"one"
        sts = parent("sts")
        fresh = sts.get_session_token(DurationSeconds=900)["Credentials"]
        assert fresh["Expiration"].timestamp() == deadline
        writer = temporary(fresh)
        assert writer.get_part(**part)["Body"].read() == b"pending"
        signed = writer.generate_presigned_url("get_object", Params=obj)
        context = ssl.create_default_context(cafile=str(root / "cert"))
        with urlopen(signed, context=context, timeout=5) as response:
            assert response.read() == b"one"
        time.sleep(max(0, deadline + 0.1 - time.time()))
        deny(writer.get_part, **part)
        deny(writer.get_object, **obj)
        # The shortened profile deadline also ends the restored session.
        deny(restored.get_object, **obj)
        deny(temporary(fresh, "sts").get_caller_identity)
        deny(sts.get_session_token)
        try:
            urlopen(signed, context=context, timeout=5)
        except HTTPError as err:
            assert err.code == 403
        else:
            raise AssertionError("expired URL accepted")
        replacement = parent("s3", "static")
        replacement.complete_multipart_upload(**upload, MultipartUpload=completion)
        assert replacement.get_object(**staged)["Body"].read() == b"pending"
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    receipts = [event["result"] for event in events
                if (event["request"] or {}).get("operation") == "GetSessionToken" and event["status"] == 200]
    assert receipts[-1] == dict(issued_access_key_sha256=hashlib.sha256(fresh["AccessKeyId"].encode()).hexdigest(),
                                expires_at_unix=deadline)
    if hybrid:
        assert all(event["tls_group"] == "X25519MLKEM768" for event in events)

    for user in users:
        user.pop("session_tokens")
        user.pop("expires_at_unix", None)
    profile.write_text(json.dumps(cfg))
    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        assert parent("s3").get_object(**staged)["Body"].read() == b"pending"
        deny(parent("sts").get_session_token, 501)
    print("STS expiry, restart, role scope, session limits, process credentials and multipart rotation passed")
