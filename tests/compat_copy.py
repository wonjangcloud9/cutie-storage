"""Verify that a rejected copy never creates a readable destination."""

import base64
import hashlib
import os
from pathlib import Path
import sys
import tempfile

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ceph_extended import KEY_IDS, server, launch


def denied(action, *codes):
    try:
        action()
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] in codes, error
    else:
        raise AssertionError("unexpected success")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder) / "primary"
    saved = {}
    with server(root, sealed=True, restart_env=saved) as cfg:
        client = boto3.client(
            "s3",
            endpoint_url="https://127.0.0.1:" + cfg["port"],
            region_name="us-east-1",
            aws_access_key_id=cfg["access_key"],
            aws_secret_access_key=cfg["secret_key"],
            verify=str(root / "cert"),
        )
        bucket = "sealed-copy"
        client.create_bucket(Bucket=bucket)
        source = dict(Bucket=bucket, Key="source")
        dest = dict(Bucket=bucket, Key="target")
        a, b = os.urandom(32), os.urandom(32)
        client.put_object(
            **source, SSECustomerAlgorithm="AES256", SSECustomerKey=a, Body=b"private"
        )

        def copy(key):
            client.copy_object(
                **dest,
                CopySource=source,
                CopySourceSSECustomerAlgorithm="AES256",
                CopySourceSSECustomerKey=key,
                SSECustomerAlgorithm="AES256",
                SSECustomerKey=b,
            )

        denied(lambda: copy(b), 400, 403)
        denied(lambda: client.head_object(**dest), 404)
        denied(
            lambda: client.put_object(
                **dest,
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=KEY_IDS[0].replace("00000001-", "00000009-"),
                Body=b"missing",
            ),
            400,
            403,
        )
        denied(lambda: client.head_object(**dest), 404)
        copy(a)

        def read(key):
            return client.get_object(
                **dest, SSECustomerAlgorithm="AES256", SSECustomerKey=key
            )["Body"].read()

        denied(lambda: read(a), 400, 403)
        assert read(b) == b"private"
        defaults = dict(Bucket="kms-defaults")
        client.create_bucket(**defaults)

        def set_default(arn):
            client.put_bucket_encryption(
                **defaults,
                ServerSideEncryptionConfiguration=dict(
                    Rules=[
                        dict(
                            ApplyServerSideEncryptionByDefault=dict(
                                SSEAlgorithm="aws:kms", KMSMasterKeyID=arn
                            )
                        )
                    ]
                ),
            )

        set_default(KEY_IDS[0])
        denied(lambda: set_default(KEY_IDS[0].replace("00000001-", "00000009-")), 403)
        assert (
            client.put_object(**defaults, Key="wrapped", Body=b"data")["SSEKMSKeyId"]
            == KEY_IDS[0]
        )
        client.copy_object(
            **defaults, Key="copy", CopySource=dict(**defaults, Key="wrapped")
        )
        denied(
            lambda: client.put_object(
                **defaults, Key="bypass", ServerSideEncryption="AES256", Body=b"bad"
            ),
            403,
        )
        denied(lambda: client.head_object(**defaults, Key="bypass"), 404)

        def multipart(bucket, key, options, wrong):
            target = dict(Bucket=bucket, Key=key)
            session = client.create_multipart_upload(**target, **options)
            upload = dict(**target, UploadId=session["UploadId"])
            assert upload["UploadId"].endswith("-enc1")
            denied(
                lambda: client.upload_part(
                    **upload, **wrong, PartNumber=1, Body=b"bad"
                ),
                400,
                403,
            )
            part = client.upload_part(
                **upload, **options, PartNumber=1, Body=b"payload"
            )
            manifest = dict(Parts=[dict(ETag=part["ETag"], PartNumber=1)])
            denied(
                lambda: client.complete_multipart_upload(
                    **upload, **wrong, MultipartUpload=manifest
                ),
                400,
                403,
            )
            denied(lambda: client.head_object(**target), 404)
            completed = client.complete_multipart_upload(
                **upload, **options, MultipartUpload=manifest
            )
            headers = completed["ResponseMetadata"]["HTTPHeaders"]
            prefix = "x-amz-server-side-encryption-customer-"
            assert prefix + "key" not in headers
            if options:
                assert headers[prefix + "algorithm"] == "AES256"
                digest = hashlib.md5(options["SSECustomerKey"], usedforsecurity=False)
                assert headers[prefix + "key-md5"] == base64.b64encode(digest.digest()).decode()
            else:
                assert prefix + "key-md5" not in headers
            response = client.get_object(**target, **options)
            assert response["Body"].read() == b"payload"
            if not options:
                assert response["SSEKMSKeyId"] == KEY_IDS[0]

        multipart(
            bucket,
            "customer-parts",
            dict(SSECustomerAlgorithm="AES256", SSECustomerKey=a),
            dict(SSECustomerAlgorithm="AES256", SSECustomerKey=b),
        )
        multipart(
            defaults["Bucket"],
            "parts",
            {},
            dict(SSECustomerAlgorithm="AES256", SSECustomerKey=b),
        )
        client.delete_bucket_encryption(**defaults)
        assert client.head_object(**defaults, Key="copy")["SSEKMSKeyId"] == KEY_IDS[0]
        assert client.get_object(**defaults, Key="wrapped")["Body"].read() == b"data"
        assert (
            client.put_object(**defaults, Key="normal", Body=b"plain")[
                "ServerSideEncryption"
            ]
            == "AES256"
        )
        pending = dict(Bucket=bucket, Key="resume")
        options = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=a)
        stage = dict(
            **pending,
            UploadId=client.create_multipart_upload(**pending, **options)["UploadId"],
        )
        first = client.upload_part(**stage, PartNumber=1, Body=b"resume", **options)
        parts = dict(Parts=[dict(ETag=first["ETag"], PartNumber=1)])
    with launch(saved) as cfg:
        client = boto3.client(
            "s3",
            endpoint_url="https://127.0.0.1:" + cfg["port"],
            region_name="us-east-1",
            aws_access_key_id=cfg["access_key"],
            aws_secret_access_key=cfg["secret_key"],
            verify=str(root / "cert"),
        )
        denied(
            lambda: client.complete_multipart_upload(**stage, MultipartUpload=parts),
            400,
            403,
        )
        client.complete_multipart_upload(**stage, MultipartUpload=parts, **options)
        assert client.get_object(**pending, **options)["Body"].read() == b"resume"
print(
    "Sealed copy, multipart key separation, restart and rejected write rollback passed"
)
