"""Verify that a rejected copy never creates a readable destination."""

import os
from pathlib import Path
import sys
import tempfile

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ceph_extended import KEY_IDS, server


def denied(action, *codes):
    try:
        action()
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] in codes, error
    else:
        raise AssertionError("unexpected success")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder) / "primary"
    with server(root, sealed=True) as cfg:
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
print("Sealed copy key separation and rejected write rollback passed")
