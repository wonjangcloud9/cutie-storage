"""Verify SSE-S3 requests on an opt-in SQLCipher store across restart."""

import os
import ssl
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen

from botocore.exceptions import ClientError

from recovery import release, secret, server
from sealed_parts import setup
from sealed_version import call


def aes(response):
    assert response["ServerSideEncryption"] == "AES256"
    assert "SSEKMSKeyId" not in response
    return response


def denied(api, *, expected="NotImplemented", **kwargs):
    try:
        api(**kwargs)
    except ClientError as error:
        assert error.response["Error"]["Code"] == expected, error
    else:
        raise AssertionError("unsupported encryption request accepted")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cfg = setup(root / "secure")
    data = root / "data"
    bucket = {"Bucket": "sealed"}
    obj = dict(bucket, Key="source")
    copy = dict(bucket, Key="copy")
    dest = dict(bucket, Key="combined")
    explicit = {"ServerSideEncryption": "AES256"}
    rules = {
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
    }
    config = dict(bucket, ServerSideEncryptionConfiguration=rules)
    baseline = dict(
        rules["Rules"][0], BlockedEncryptionTypes={"EncryptionType": ["SSE-C"]}
    )
    selected = {"Rules": [dict(baseline, BucketKeyEnabled=False)]}
    legacy = root / "legacy"
    with server(legacy, security=cfg.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(**bucket)
        denied(s3.get_bucket_encryption, **bucket)
        denied(s3.put_bucket_encryption, **config)
        denied(s3.delete_bucket_encryption, **bucket)
        denied(s3.put_object, **obj, Body=b"bad", **explicit)
        assert "ServerSideEncryption" not in s3.put_object(**obj, Body=b"keep")
    env = dict(
        os.environ,
        CUTIE_DATA=str(legacy),
        CUTIE_BIND="127.0.0.1:0",
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
        CUTIE_SECURITY_FILE=str(cfg.parent / "profile.json"),
        CUTIE_SEAL_BODIES="1",
    )
    refused = subprocess.run([release], env=env, capture_output=True, timeout=10)
    assert refused.returncode and b"--rotate-body-keys" in refused.stderr
    with server(legacy, security=cfg.parent, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == b"keep"
    with (
        (root / "audit").open("wb") as log,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        server(data, security=cfg.parent, error_log=log) as (s3, _),
    ):
        s3.create_bucket(**bucket)
        settings = s3.get_bucket_encryption(**bucket)[
            "ServerSideEncryptionConfiguration"
        ]
        assert settings["Rules"] == [baseline]
        s3.put_bucket_encryption(**bucket, ServerSideEncryptionConfiguration=settings)
        s3.put_bucket_encryption(**config)
        assert (
            s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"]
            == selected
        )
        denied(
            s3.put_bucket_encryption,
            **config,
            ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==",
            expected="BadDigest",
        )
        denied(
            s3.put_bucket_encryption,
            **bucket,
            ServerSideEncryptionConfiguration={"Rules": [baseline, baseline]},
            expected="MalformedXML",
        )
        denied(
            s3.delete_bucket_encryption,
            **bucket,
            ExpectedBucketOwner="012345678901",
            expected="AccessDenied",
        )
        for unsupported in [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}},
            dict(rules["Rules"][0], BucketKeyEnabled=True),
            # NONE now allows SSE-C writes; tests/sse_c.py covers it.
            dict(
                rules["Rules"][0], BlockedEncryptionTypes={"EncryptionType": ["AES256"]}
            ),
            {
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "AES256",
                    "KMSMasterKeyID": "not-a-key",
                }
            },
        ]:
            denied(
                s3.put_bucket_encryption,
                **bucket,
                ServerSideEncryptionConfiguration={"Rules": [unsupported]},
            )
        assert (
            s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"]
            == selected
        )
        aes(s3.put_object(**obj, Body=b"original", **explicit))
        aes(s3.copy_object(**copy, CopySource=obj, **explicit))
        aes(s3.put_object(**obj, Body=b"automatic"))
        assert aes(s3.get_object(**obj))["Body"].read() == b"automatic"
        denied(s3.put_object, **obj, Body=b"bad", ServerSideEncryption="aws:kms")
        denied(s3.copy_object, **copy, CopySource=obj, **explicit, SSEKMSKeyId="bad")
        denied(s3.create_multipart_upload, **obj, ServerSideEncryption="aws:kms:dsse")
        # Incomplete SSE-C headers are an argument error, as in S3; a full key
        # for an object stored without one is an invalid request.
        denied(s3.get_object, **obj, SSECustomerKey="x" * 32, expected="InvalidArgument")
        denied(s3.get_object, **obj, SSECustomerAlgorithm="AES256", SSECustomerKey="x" * 32,
               expected="InvalidRequest")
        assert aes(s3.get_object(**copy))["Body"].read() == b"original"
        upload = aes(s3.create_multipart_upload(**dest, **explicit))
        stage = dict(dest, UploadId=upload["UploadId"])
        part = aes(s3.upload_part_copy(**stage, PartNumber=1, CopySource=copy))[
            "CopyPartResult"
        ]
        aes(
            s3.complete_multipart_upload(
                **stage,
                MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
            )
        )
        other = aes(s3.create_multipart_upload(**dest))
        stage = dict(dest, UploadId=other["UploadId"])
        aes(s3.upload_part(**stage, PartNumber=1, Body=b"later"))
        s3.abort_multipart_upload(**stage)
        url = s3.generate_presigned_url("put_object", Params=dict(obj, **explicit))
        context = ssl.create_default_context(cafile=str(cfg.parent / "cert"))
        req = Request(
            url,
            method="PUT",
            data=b"signed",
            headers={"x-amz-server-side-encryption": "AES256"},
        )
        with urlopen(req, context=context, timeout=10) as reply:
            assert reply.headers["x-amz-server-side-encryption"] == "AES256"
    assert call(data, cfg, "--check-all")["sealed_live_v1"] == 3
    with (
        (root / "audit").open("ab") as log,
        server(data, security=cfg.parent, error_log=log) as (s3, _),
    ):
        assert (
            s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"]
            == selected
        )
        s3.delete_bucket_encryption(**bucket)
        s3.delete_bucket_encryption(**bucket)
        assert s3.get_bucket_encryption(**bucket)[
            "ServerSideEncryptionConfiguration"
        ] == {"Rules": [baseline]}
        aes(s3.put_object(**copy, Body=b"after-reset"))
        aes(s3.head_object(**dest))
        assert aes(s3.get_object(**dest))["Body"].read() == b"original"
        assert aes(s3.get_object(**obj, Range="bytes=0-2"))["Body"].read() == b"sig"
    print(
        "SSE-S3 defaults, explicit AES256, signed PUT, multipart, copy, KMS refusal and restart passed"
    )
