"""Exercise low-space admission without allocating or filling a real data volume."""

import base64
import json
import os
import secrets
import ssl
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import release, secret, server

MIB = 1024 * 1024
HIGH = str((2**64 - 1) // MIB)
bucket = {"Bucket": "archive"}
obj = dict(**bucket, Key="receipt")
pending = dict(**bucket, Key="upload")
plain = {"Bucket": "staging"}
versioning = {"VersioningConfiguration": {"Status": "Enabled"}}


def expect(call, status=503, code="ServiceUnavailable", **kw):
    try:
        call(**kw)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == status, exc
        assert exc.response["Error"]["Code"] == code, exc
        if status == 503:
            assert "storage headroom" in exc.response["Error"]["Message"]
            assert str(root) not in str(exc)
    else:
        raise AssertionError(call.__name__)


def inspect(client, path):
    auth = base64.b64encode(f"test:{secret}".encode()).decode()
    request = Request(
        client.meta.endpoint_url + path, headers={"Authorization": "Basic " + auth}
    )
    with urlopen(request, context=context, timeout=5) as response:
        return response.read().decode()


def report(name, reserve, enough):
    env = dict(
        os.environ,
        CUTIE_DATA=str(folder),
        CUTIE_SECURITY_FILE=str(profile),
        CUTIE_RESERVE_MIB=reserve,
    )
    env.pop("CUTIE_ACCESS_KEY", None)
    env.pop("CUTIE_SECRET_KEY", None)
    result = subprocess.run(
        [release, "--check-write", name, str(MIB)],
        env=env,
        check=False,
        capture_output=True,
        timeout=10,
    )
    assert (result.returncode == 0) == enough, result.stderr
    info = json.loads(result.stdout)
    assert info["sufficient"] == enough and info["reserve_bytes"] == int(reserve) * MIB
    assert info["versioned"] == (name == "archive")
    growth = (5 * MIB if info["versioned"] else 5 * MIB // 2) + 4 * MIB
    need = min(
        2**64 - 1, growth + int(reserve) * MIB + info["space"]["pending_growth_bytes"]
    )
    assert info["estimated_required_bytes"] == need
    assert info["shortfall_bytes"] == max(0, need - info["space"]["available_bytes"])


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    folder = root / "data"
    test_certificate(root / "cert", root / "private")
    context = ssl.create_default_context(cafile=str(root / "cert"))
    (root / "key").write_bytes(secrets.token_bytes(32))
    (root / "reader").write_text(secrets.token_hex(32))
    (root / "reader").chmod(0o600)
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
                "protected_buckets": [],
                "users": [
                    {
                        "name": "reader",
                        "access_key": "reader",
                        "secret_file": str(root / "reader"),
                        "role": "reader",
                        "buckets": ["archive"],
                    }
                ],
            }
        )
    )
    for bad in ("", "-1", "+1", "1.5", "1 ", str(2**44)):
        env = dict(
            os.environ,
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=secret,
            CUTIE_DATA=str(folder),
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_RESERVE_MIB=bad,
        )
        result = subprocess.run(
            [release], env=env, check=False, capture_output=True, timeout=5
        )
        assert result.returncode and b"CUTIE_RESERVE_MIB" in result.stderr
    assert not folder.exists()
    with (
        patch.dict(os.environ, CUTIE_RESERVE_MIB="0"),
        patch(
            "recovery.release", Path(os.getenv("CUTIE_PREVIOUS_BIN", release)).resolve()
        ),
        server(folder, security=root) as (client, _),
    ):
        client.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        client.create_bucket(**plain)
        held = client.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON")[
            "VersionId"
        ]
        upload = dict(
            **pending, UploadId=client.create_multipart_upload(**pending)["UploadId"]
        )
        part = dict(**upload, PartNumber=1)
        receipt = client.upload_part(**part, Body=b"resume")
        manifest = {
            "Parts": [
                {
                    "PartNumber": 1,
                    "ETag": receipt["ETag"],
                    "ChecksumCRC32": receipt["ChecksumCRC32"],
                }
            ]
        }
        cancel = dict(**obj, UploadId=client.create_multipart_upload(**obj)["UploadId"])
        assert "cutie_write_reserve" not in inspect(client, "/_cutie/metrics")
    report("archive", "1", True)
    report("staging", "1", True)
    report("archive", HIGH, False)
    log = root / "audit"
    with (
        patch.dict(os.environ, CUTIE_RESERVE_MIB=HIGH, CUTIE_HEALTH_BIND="127.0.0.1:0"),
        log.open("wb") as audit,
        server(folder, security=root, error_log=audit) as (client, _),
    ):
        reader = boto3.client(
            "s3",
            endpoint_url=client.meta.endpoint_url,
            verify=str(root / "cert"),
            region_name="us-east-1",
            aws_access_key_id="reader",
            aws_secret_access_key=(root / "reader").read_text(),
            config=Config(signature_version="s3v4", retries={"max_attempts": 0}),
        )
        expect(reader.put_object, 403, "AccessDenied", **obj, Body=b"no")
        expect(
            client.put_object,
            412,
            "PreconditionFailed",
            **obj,
            IfNoneMatch="*",
            Body=b"no",
        )
        expect(client.put_object, **obj, Body=b"no")
        expect(client.copy_object, **pending, CopySource=obj)
        expect(client.create_multipart_upload, **pending)
        expect(client.upload_part, **part, Body=b"new")
        expect(client.upload_part_copy, **part, CopySource=obj)
        expect(client.complete_multipart_upload, **upload, MultipartUpload=manifest)
        expect(client.put_bucket_versioning, **plain, **versioning)
        expect(
            client.create_bucket, Bucket="new-locked", ObjectLockEnabledForBucket=True
        )
        assert "Status" not in client.get_bucket_versioning(**plain)
        assert {b["Name"] for b in client.list_buckets()["Buckets"]} == {
            "archive",
            "staging",
        }
        assert client.get_part(**part)["Body"].read() == b"resume"
        assert reader.get_object(**obj)["Body"].read() == b"held"
        assert (
            client.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"]
            == "ON"
        )
        assert [
            v["VersionId"] for v in client.list_object_versions(**bucket)["Versions"]
        ] == [held]
        client.abort_multipart_upload(**cancel)
        assert [
            v["UploadId"] for v in client.list_multipart_uploads(**bucket)["Uploads"]
        ] == [upload["UploadId"]]
        line = next(
            s for s in log.read_text().splitlines() if s.startswith("Health HTTP ")
        )
        with urlopen("http://" + line.split()[-1] + "/_health", timeout=2) as response:
            assert response.read() == b"ok"
        assert "Low space" in inspect(client, "/_cutie/")
        metrics = inspect(client, "/_cutie/metrics").splitlines()
        assert "cutie_write_reserve_rejections_total 8" in metrics
        assert f"cutie_write_reserve_bytes {int(HIGH) * MIB}" in metrics
        assert (
            int(
                next(
                    s.split()[1]
                    for s in metrics
                    if s.startswith("cutie_data_available_bytes ")
                )
            )
            > 0
        )
    events = [json.loads(s) for s in log.read_text().splitlines() if s.startswith("{")]
    assert len([e for e in events if e.get("status") == 503]) == 8
    with (
        patch.dict(os.environ, CUTIE_RESERVE_MIB="1"),
        server(folder, security=root) as (client, _),
    ):
        client.complete_multipart_upload(**upload, MultipartUpload=manifest)
        assert client.get_object(**pending)["Body"].read() == b"resume"
        client.put_bucket_versioning(**plain, **versioning)
        client.copy_object(**plain, Key="saved", CopySource=obj)
        assert client.get_object(**plain, Key="saved")["Body"].read() == b"held"
        assert (
            client.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"]
            == "ON"
        )
        assert "cutie_write_reserve_rejections_total 0" in inspect(
            client, "/_cutie/metrics"
        )
    print(
        "Eight admission refusals, auth precedence, health, metrics, WORM, abort and cold multipart retry passed"
    )
