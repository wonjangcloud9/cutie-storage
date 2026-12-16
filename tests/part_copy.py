"""Exercise UploadPartCopy and managed copies on private temporary stores."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError
from s3transfer.exceptions import S3CopyFailedError
from local_store import start, test_certificate
from recovery import server


def reject(code, operation, **args):
    try:
        operation(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"Expected {code}")


mib = 1024 * 1024
src = dict(Bucket="source", Key="폴더/report + ?%23.bin")
dst = dict(Bucket="target", Key="result")
data = os.urandom(17 * mib + 19)

with tempfile.TemporaryDirectory() as folder, start(folder) as (s3, _, _):
    for name in ("source", "target"):
        s3.create_bucket(Bucket=name)
    s3.put_object(**src, Body=data, Metadata={"revision": "first"})
    s3.copy(src, dst["Bucket"], dst["Key"])
    result = s3.get_object(**dst)
    assert result["Body"].read() == data and result["ETag"].endswith('-3"')
    assert result["Metadata"] == {"revision": "first"}

    # Change the source after the first part. The manager must keep the HEAD
    # ETag for all remaining ranges and abort only the failing transfer.
    other = s3.create_multipart_upload(**dst)["UploadId"]
    # Whole-part copy of a multipart source validates the original composite.
    whole = s3.upload_part_copy(**dst, UploadId=other, PartNumber=1, CopySource=dst)
    assert whole["CopyPartResult"]["ETag"] == '"' + hashlib.md5(data).hexdigest() + '"'
    sizes = []

    def change_source(size):
        sizes.append(size)
        if len(sizes) == 1:
            s3.put_object(**src, Body=b"X" * len(data))

    try:
        s3.copy(src, dst["Bucket"], dst["Key"], Config=TransferConfig(use_threads=False), Callback=change_source)
    except S3CopyFailedError:
        assert sizes == [8 * mib]
    else:
        raise AssertionError("managed copy mixed object versions")
    assert s3.get_object(**dst)["Body"].read() == data
    assert [u["UploadId"] for u in s3.list_multipart_uploads(Bucket="target")["Uploads"]] == [other]
    s3.abort_multipart_upload(**dst, UploadId=other)
    print("Managed three-part copy, source change, destination preservation and isolated abort passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for name, buckets in [("writer", ["source", "target"]), ("peer", ["source", "target"]),
                          ("limited", ["target"]), ("origin", ["source"]), ("reader", ["source", "target"])]:
        path = root / name
        path.write_text(secrets.token_hex(32))
        users.append(dict(name=name, access_key=name, secret_file=str(path), buckets=buckets,
                          role="reader" if name == "reader" else "writer"))
    owner = "012345678901"
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        bucket_owner_id=owner, users=users, protected_buckets=["target"], hybrid_only=hybrid)))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        def sdk(name):
            return boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                                verify=str(cert), aws_access_key_id=name, aws_secret_access_key=(root / name).read_text())

        for name in ("source", "target"):
            s3.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
        s3.put_object_lock_configuration(Bucket="target", ObjectLockConfiguration=dict(
            ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=1))))
        writer = sdk("writer")
        original = s3.put_object(**src, Body=data, ObjectLockLegalHoldStatus="ON")
        old = dict(**src, VersionId=original["VersionId"])
        session = dict(**dst, UploadId=writer.create_multipart_upload(**dst, ChecksumAlgorithm="SHA256")["UploadId"])
        part = dict(**session, CopySource=src, PartNumber=1)
        for user in ("origin", "limited", "reader"):
            reject("AccessDenied", sdk(user).upload_part_copy, **part)
        reject("NoSuchUpload", sdk("peer").upload_part_copy, **part)
        reject("AccessDenied", writer.upload_part_copy, **session, CopySource=old, PartNumber=1)
        reject("AccessDenied", writer.upload_part_copy, **part, ExpectedSourceBucketOwner="000000000000")
        reject("AccessDenied", writer.upload_part_copy, **part, ExpectedBucketOwner="000000000000")
        assert not writer.list_parts(**session).get("Parts")
        cut = 8 * mib + 13
        first = writer.upload_part_copy(**part, CopySourceRange=f"bytes=0-{cut-1}",
                                        ExpectedSourceBucketOwner=owner, ExpectedBucketOwner=owner,
                                        CopySourceIfMatch=original["ETag"])
        assert first["CopySourceVersionId"] == old["VersionId"]
        for span in ("bytes=2-1", "bytes=-3", "bytes=0-", "bytes=0-3,5-7",
                     f"bytes=0-{len(data)}", "bytes=0-18446744073709551615"):
            reject("InvalidArgument", writer.upload_part_copy, **part, CopySourceRange=span)
        reject("PreconditionFailed", writer.upload_part_copy, **part, CopySourceIfNoneMatch=original["ETag"])
        s3.put_object(**src, Body=b"x" * (5 * mib))
        reject("PreconditionFailed", writer.upload_part_copy, **part, CopySourceIfMatch=original["ETag"])
        reject("InvalidRequest", writer.upload_part_copy, **part, CopySourceRange="bytes=1-2")
        assert writer.list_parts(**session)["Parts"][0]["ETag"] == first["CopyPartResult"]["ETag"]
        second = s3.upload_part_copy(**session, CopySource=old, PartNumber=2,
                                     CopySourceRange=f"bytes={cut}-{len(data)-1}")
        parts = []
        for number, (response, body) in enumerate([(first, data[:cut]), (second, data[cut:])], 1):
            result = response["CopyPartResult"]
            assert result["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
            parts.append(dict(PartNumber=number, ETag=result["ETag"], ChecksumSHA256=result["ChecksumSHA256"]))
        complete = dict(**session, MultipartUpload={"Parts": parts})
        reject("AccessDenied", writer.complete_multipart_upload, **complete)
        version = writer.complete_multipart_upload(**complete, IfNoneMatch="*")["VersionId"]
        reject("NoSuchUpload", writer.upload_part_copy, **part)

    shutil.copytree(root / "db", root / "restore")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        restored = dict(**dst, VersionId=version)
        assert s3.get_object(**restored)["Body"].read() == data
        assert s3.get_object(**restored, PartNumber=2)["Body"].read() == data[cut:]
        assert s3.get_object_retention(**restored)["Retention"]["Mode"] == "COMPLIANCE"
        assert s3.get_object_legal_hold(**old)["LegalHold"]["Status"] == "ON"
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    copies = [e for e in events if e["request"]["operation"] == "UploadPartCopy"]
    assert [e["request"]["actor"] for e in copies if e["status"] == 200] == ["writer", "admin"]
    assert all(e["request"]["source_key_sha256"] == hashlib.sha256(src["Key"].encode()).hexdigest()
               for e in copies)
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("Part copy ownership, bounds, source version, protected completion and SQLCipher restore passed")
