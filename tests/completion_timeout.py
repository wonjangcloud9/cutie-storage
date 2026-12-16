"""A missing completion response does not prove the transaction rolled back."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ReadTimeoutError
from local_store import test_certificate
from recovery import server, secret


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).resolve()
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", users=[], protected_buckets=[])))
    bucket = dict(Bucket="timeout")
    obj = dict(**bucket, Key="archive")
    marker = root / "db" / "awaiting-commit"
    with server(root / "db", fault="mirror-pause", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        original = s3.put_object(**obj, Body=b"old", ObjectLockLegalHoldStatus="ON")
        attempt = os.urandom(16).hex()
        upload = s3.create_multipart_upload(**obj, Metadata={"attempt": attempt},
                                            ObjectLockLegalHoldStatus="ON", ChecksumAlgorithm="SHA256")
        pending = dict(**obj, UploadId=upload["UploadId"])
        data = os.urandom(256 * 1024 + 7)
        part = s3.upload_part(**pending, PartNumber=1, Body=data, ChecksumAlgorithm="SHA256")
        request = dict(**pending, IfMatch=original["ETag"], MultipartUpload={"Parts": [
            dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])]})
        short = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                             aws_access_key_id="test", aws_secret_access_key=secret,
                             verify=str(root / "cert"), config=Config(signature_version="s3v4", read_timeout=2,
                             retries={"max_attempts": 0}))
        try:
            short.complete_multipart_upload(**request)
        except ReadTimeoutError:
            assert marker.exists()
            assert s3.head_object(**obj)["VersionId"] == original["VersionId"]
        else:
            raise AssertionError("expected client timeout before commit")
        finally:
            marker.unlink(missing_ok=True)
            short.close()
        deadline = time.monotonic() + 10
        while True:
            current = s3.head_object(**obj)
            if current["Metadata"].get("attempt") == attempt:
                break
            assert time.monotonic() < deadline
            time.sleep(0.05)
        assert current["VersionId"] != original["VersionId"]
        try:
            s3.complete_multipart_upload(**request)
        except ClientError as error:
            assert error.response["Error"]["Code"] == "NoSuchUpload"
        else:
            raise AssertionError("completion was applied twice")
    with server(root / "db", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        versions = s3.list_object_versions(**bucket)["Versions"]
        assert [v["VersionId"] for v in versions] == [current["VersionId"], original["VersionId"]]
        for version, body in zip(versions, [data, b"old"]):
            result = s3.get_object(**obj, VersionId=version["VersionId"])
            assert result["Body"].read() == body and result["ObjectLockLegalHoldStatus"] == "ON"
        assert not s3.list_multipart_uploads(**bucket).get("Uploads")
    print("Timed-out S3 completion committed once, retained both versions and survived restart")
