"""Optional local capacity check. Allow at least 7 GiB temporary disk space."""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


options = argparse.ArgumentParser()
options.add_argument("--extended", action="store_true")
extended = options.parse_args().extended
mib = 768 if extended else 512
count = mib // 32


def check(client):
    obj = {"Bucket": "limit-check", "Key": "limit.bin"}
    client.create_bucket(Bucket=obj["Bucket"])
    upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")
    session = dict(**obj, UploadId=upload["UploadId"])
    parts = []
    expected = hashlib.sha256()
    for number in range(1, count + 1):
        block = bytes([number]) * (32 * 1024 * 1024)
        expected.update(block)
        result = client.upload_part(**session, PartNumber=number, Body=block)
        parts.append(dict(PartNumber=number, ETag=result["ETag"], ChecksumCRC32=result["ChecksumCRC32"]))
    try:
        client.upload_part(**session, PartNumber=count + 1, Body=b"x")
    except ClientError as err:
        assert err.response["Error"]["Code"] == "EntityTooLarge", err
    else:
        raise AssertionError("Accepted an extra byte")
    client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
    assert client.head_object(**obj)["ContentLength"] == mib * 1024 * 1024
    actual = hashlib.sha256()
    for chunk in client.get_object(**obj)["Body"].iter_chunks(1024 * 1024):
        actual.update(chunk)
    assert actual.digest() == expected.digest()
    dst = dict(Bucket=obj["Bucket"], Key="copy")
    upload = client.create_multipart_upload(**dst, ChecksumAlgorithm="SHA256")
    session = dict(**dst, UploadId=upload["UploadId"])
    step = len(block)
    parts = []
    for number in [*range(1, count + 1), count]:
        span = f"bytes={(number-1)*step}-{number*step-1}"
        result = client.upload_part_copy(**session, PartNumber=number, CopySource=obj,
                                         CopySourceRange=span)["CopyPartResult"]
        if len(parts) == count:
            assert result["ETag"] == parts[-1]["ETag"]
        else:
            parts.append(dict(PartNumber=number, ETag=result["ETag"], ChecksumSHA256=result["ChecksumSHA256"]))
    for args in ({}, {"CopySourceRange": f"bytes=0-{step}"}, {"CopySourceRange": "bytes=0-0"}):
        try:
            client.upload_part_copy(**session, PartNumber=count + 1, CopySource=obj, **args)
        except ClientError as err:
            assert err.response["Error"]["Code"] == "EntityTooLarge", err
        else:
            raise AssertionError("Accepted oversized part copy")
    client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
    actual = hashlib.sha256()
    for chunk in client.get_object(**dst)["Body"].iter_chunks(1024 * 1024):
        actual.update(chunk)
    assert actual.digest() == expected.digest()
    print(f"{mib} MiB SHA256 verified and extra byte rejected")


with tempfile.TemporaryDirectory() as directory:
    binary = Path(os.getenv("CUTIE_BIN", "target/release/cutie-storage")).resolve()
    secret = secrets.token_hex(32)
    os.environ.pop("CUTIE_MULTIPART_MIB", None)
    if extended:
        os.environ["CUTIE_MULTIPART_MIB"] = str(mib)
    server = subprocess.Popen([binary], stdout=subprocess.PIPE, env=dict(
        os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=directory,
        CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret))
    try:
        address = server.stdout.readline().decode().split("HTTP ")[1].split()[0]
        check(boto3.client("s3", region_name="us-east-1", endpoint_url="http://" + address,
                           aws_access_key_id="test", aws_secret_access_key=secret,
                           config=Config(signature_version="s3v4", retries={"max_attempts": 0},
                                         s3={"addressing_style": "path"})))
    finally:
        server.terminate()
        server.wait()
