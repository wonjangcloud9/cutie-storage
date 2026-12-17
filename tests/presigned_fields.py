"""Signed query semantics on disposable SQLCipher buckets, including denied mutations."""

import base64
import hashlib
import json
import os
import secrets
import ssl
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from botocore.auth import S3SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import secret, server


def sign(fields, *, method="PUT", principal="test", headers=None, key="record"):
    url = f"{s3.meta.endpoint_url}/reports/{key}?{urlencode(fields)}"
    req = AWSRequest(method=method, url=url, headers=headers or {})
    S3SigV4QueryAuth(credentials[principal], "s3", "us-east-1", expires=60).add_auth(
        req
    )
    return req.url


def send(url, expected, *, method="PUT", data=b"written", headers=None):
    req = Request(url, method=method, headers=headers or {}, data=data)
    try:
        with urlopen(req, context=tls, timeout=10) as response:
            assert response.status == expected, response.status
            return response.headers
    except HTTPError as error:
        assert error.code == expected, (error.code, expected, error.read()[:100])
        return error.headers


def denied_delete(held):
    try:
        s3.delete_object(**held, BypassGovernanceRetention=True)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "AccessDenied", exc
    else:
        raise AssertionError("lost protection")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    tls = ssl.create_default_context(cafile=str(root / "cert"))
    (root / "key").write_bytes(os.urandom(32))
    users = []
    credentials = {"test": Credentials("test", secret)}
    for name in ("writer", "reader"):
        password = secrets.token_hex(32)
        (root / name).write_text(password)
        credentials[name] = Credentials(name, password)
        users.append(
            {
                "name": name,
                "role": name,
                "access_key": name,
                "secret_file": str(root / name),
                "buckets": ["reports"],
            }
        )
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "bucket_owner_id": "123456789012",
                "db_key_file": str(root / "key"),
                "users": users,
                "protected_buckets": [],
                "hybrid_only": hybrid,
            }
        )
    )
    obj = {"Bucket": "reports", "Key": "record"}
    fields = {"x-amz-meta-review": "reviewer + 1", "x-amz-tagging": "cost=team%2B1"}
    sha = base64.b64encode(hashlib.sha256(b"written").digest()).decode()
    checksum = {"x-amz-checksum-sha256": sha, "x-amz-sdk-checksum-algorithm": "SHA256"}
    until = (datetime.now(UTC) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lock = {
        "x-amz-object-lock-mode": "COMPLIANCE",
        "x-amz-object-lock-retain-until-date": until,
        "x-amz-object-lock-legal-hold": "ON",
    }
    sensitive = secrets.token_hex(16)
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        (root / "audit").open("wb") as log,
        server(root / "db", security=root, error_log=log) as (s3, _),
    ):
        s3.create_bucket(Bucket="reports", ObjectLockEnabledForBucket=True)
        s3.put_object(**obj, Body=b"original")
        send(sign({"X-Amz-Server-Side-Encryption-Customer-Key": sensitive}), 403)
        for field in (
            "x-amz-server-side-encryption",
            "x-amz-copy-source",
            "x-amz-bypass-governance-retention",
            "x-amz-storage-class",
        ):
            send(sign({field: sensitive}), 501)
        send(sign({"x-amz-acl": "public-read"}), 400)
        send(sign({"x-amz-expected-bucket-owner": "999999999999"}), 403)
        send(sign(fields, principal="reader"), 403)
        send(sign(lock, principal="writer"), 403)
        send(sign({"x-amz-object-lock-mode": "COMPLIANCE"}), 400)
        send(sign({**fields, "X-Amz-Tagging": "cost=two"}), 400)
        send(sign({"x-amz-meta-review": "line\nbreak"}), 400)
        send(sign(fields).replace("reviewer", "changed"), 403)
        send(sign({**fields, **checksum}), 400, data=b"different")
        send(sign({**checksum, "x-amz-sdk-checksum-algorithm": "CRC32"}), 400)
        header = {"x-amz-tagging": "cost=two"}
        send(sign(fields, headers=header), 400, headers=header)
        s3.put_bucket_policy(
            Bucket="reports",
            Policy=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:PutObjectTagging",
                            "Resource": "arn:aws:s3:::reports/*",
                        }
                    ],
                }
            ),
        )
        send(sign(fields, principal="writer"), 403)
        send(
            sign({**fields, "uploads": ""}, method="POST"), 403, method="POST", data=b""
        )
        assert "Uploads" not in s3.list_multipart_uploads(Bucket="reports")
        s3.delete_bucket_policy(Bucket="reports")
        assert s3.get_object(**obj)["Body"].read() == b"original"
        assert len(s3.list_object_versions(Bucket="reports")["Versions"]) == 1
        aes = {"x-amz-server-side-encryption": "AES256"}
        send(sign(aes, headers=aes), 400, headers=aes)
        send(sign(aes).replace("AES256", "AES128"), 403)
        rule = {
            "Effect": "Deny",
            "Principal": "*",
            "Resource": "arn:aws:s3:::reports/*",
            "Action": "s3:PutObject",
            "Condition": {"Null": {"s3:x-amz-server-side-encryption": "true"}},
        }
        s3.put_bucket_policy(
            Bucket="reports",
            Policy=json.dumps({"Version": "2012-10-17", "Statement": [rule]}),
        )
        send(sign(fields, principal="writer"), 403)
        send(sign(fields, principal="writer"), 403, headers=aes)
        private = {
            **aes,
            "x-amz-acl": "bucket-owner-full-control",
            "x-amz-storage-class": "STANDARD",
            "x-amz-expected-bucket-owner": "123456789012",
        }
        saved = send(sign({**fields, **checksum, **private}, principal="writer"), 200)
        assert saved["x-amz-server-side-encryption"] == "AES256"
        response = send(sign({**fields, **aes, **checksum, **lock}), 200)
        held = {**obj, "VersionId": response["x-amz-version-id"]}
        denied_delete(held)
        # Multipart fields must survive the upload session and a restart.
        init = sign(
            {
                "uploads": "",
                **aes,
                **lock,
                **fields,
                "x-amz-checksum-algorithm": "SHA256",
            },
            method="POST",
            key="assembled",
        )
        opened = send(init, 200, method="POST", data=b"")
        assert opened["x-amz-server-side-encryption"] == "AES256"
        uploads = s3.list_multipart_uploads(Bucket="reports")["Uploads"]
        assert len(uploads) == 1
        pending = {
            "Bucket": "reports",
            "Key": "assembled",
            "UploadId": uploads[0]["UploadId"],
        }
        part = s3.upload_part(
            **pending, PartNumber=1, Body=b"written", ChecksumSHA256=sha
        )
    with (
        (root / "audit").open("ab") as log,
        server(root / "db", security=root, error_log=log) as (s3, _),
    ):
        final = s3.complete_multipart_upload(
            **pending,
            MultipartUpload={
                "Parts": [
                    {"PartNumber": 1, "ChecksumSHA256": sha, "ETag": part["ETag"]}
                ]
            },
        )
        assembled = {
            "Bucket": "reports",
            "Key": "assembled",
            "VersionId": final["VersionId"],
        }
        assert s3.get_object_legal_hold(**assembled)["LegalHold"]["Status"] == "ON"
        assert s3.get_object_retention(**assembled)["Retention"]["Mode"] == "COMPLIANCE"
        assert s3.head_object(**assembled)["Metadata"] == {"review": "reviewer + 1"}
        assert s3.get_object_tagging(**assembled)["TagSet"] == [
            {"Key": "cost", "Value": "team+1"}
        ]
        denied_delete(assembled)
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        assert s3.get_object_retention(**held)["Retention"]["Mode"] == "COMPLIANCE"
        assert s3.get_object_tagging(**held)["TagSet"] == [
            {"Key": "cost", "Value": "team+1"}
        ]
        assert s3.head_object(**held)["Metadata"] == {"review": "reviewer + 1"}
        head = sign({"x-amz-checksum-mode": "ENABLED"}, method="HEAD")
        assert send(head, 200, method="HEAD", data=None)["x-amz-checksum-sha256"] == sha
        denied_delete(held)
    raw = (root / "audit").read_text()
    assert all(
        value not in raw
        for value in [sensitive, "reviewer", "team%2B1", "X-Amz-Signature", secret]
    )
    events = [json.loads(line) for line in raw.splitlines() if line.startswith("{")]
    tag_hash = hashlib.sha256(fields["x-amz-tagging"].encode()).hexdigest()
    assert any(
        e["status"] == 200
        and (e["request"] or {}).get("tagging_header_sha256") == tag_hash
        for e in events
    )
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print(
        "Signed PUT fields, checksum, duplicate refusal, role and policy denial, retention, hold and restart passed"
    )
