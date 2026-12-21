"""Object tag permissions, version semantics and encrypted restore."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile

from urllib.request import Request, urlopen
from urllib.error import HTTPError

import boto3
from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
    else:
        raise AssertionError(f"expected {code}")


bucket = dict(Bucket="reports")
obj = dict(**bucket, Key="report")
dest = dict(**bucket, Key="copy")
tags = [dict(Key="분류", Value="confidential+2026"), dict(Key="empty", Value="")]
header = "%EB%B6%84%EB%A5%98=confidential%2B2026&empty="
config = dict(Tagging=dict(TagSet=tags))

with tempfile.TemporaryDirectory() as folder:
    with start(folder, Path(os.getenv("CUTIE_PRE_TAGS_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"old")
    with start(folder) as (s3, _, _):
        assert s3.get_object_tagging(**obj)["TagSet"] == []
        for name in ("bad.-name", "bad-.name"):
            reject("InvalidBucketName", s3.create_bucket, Bucket=name)
        probe = dict(**bucket, Key="empty-tag")
        s3.put_object(**probe, Body=b"", Tagging="empty")
        assert s3.get_object_tagging(**probe)["TagSet"] == [dict(Key="empty", Value="")]
        reject("InvalidTag", s3.put_object, **probe, Tagging="empty&empty=")
        s3.delete_object(**probe)
        s3.put_object_tagging(**obj, **config, ChecksumAlgorithm="SHA256")
        assert s3.get_object_tagging(**obj)["TagSet"] == tags
        assert s3.head_object(**obj)["ResponseMetadata"]["HTTPHeaders"]["x-amz-tagging-count"] == "2"
        body = s3.get_object(**obj)
        assert body["TagCount"] == 2 and body["Body"].read() == b"old"
        reject("BadDigest", s3.put_object_tagging, **obj, **config, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        for invalid in ["a=b&%61=c", "x=%ZZ", "AWS:reserved=v", "x="+"a"*257, "a"*129+"=v"]:
            reject("InvalidTag", s3.put_object, **obj, Body=b"bad", Tagging=invalid)
        for invalid in [tags*2, [dict(Key=str(i), Value="v") for i in range(11)]]:
            reject("InvalidTag", s3.put_object_tagging, **obj, Tagging=dict(TagSet=invalid))
        reject("NoSuchKey", s3.delete_object_tagging, **dest)
        for signed in [False, True]:
            params = dict(**dest, Tagging=header) if signed else dest
            url = s3.generate_presigned_url("put_object", Params=params, ExpiresIn=60)
            try:
                with urlopen(Request(url, data=b"x", method="PUT", headers={"x-amz-tagging": header}),
                             timeout=5) as response:
                    assert signed and response.status == 200
            except HTTPError as error:
                assert not signed and error.code in (400, 403), error
                reject("NoSuchKey", s3.get_object_tagging, **dest)
        assert s3.get_object_tagging(**dest)["TagSet"] == tags
        s3.put_object(**dest, Body=b"y")
        assert not s3.get_object_tagging(**dest)["TagSet"]
        s3.put_bucket_versioning(**bucket, VersioningConfiguration=dict(Status="Enabled"))
        old = dict(**obj, VersionId="null")
        version = s3.put_object(**obj, Body=b"new")["VersionId"]
        assert not s3.get_object_tagging(**obj)["TagSet"]
        assert s3.get_object_tagging(**old)["TagSet"] == tags
        s3.copy_object(**dest, CopySource=old, MetadataDirective="REPLACE")
        assert s3.get_object_tagging(**dest)["TagSet"] == tags
        s3.copy_object(**dest, CopySource=old, TaggingDirective="REPLACE", Tagging="k=a+b")
        assert s3.get_object_tagging(**dest)["TagSet"] == [dict(Key="k", Value="a b")]
        assert s3.delete_object_tagging(**old)["VersionId"] == "null"
        assert not s3.get_object_tagging(**old)["TagSet"]
        upload = dict(**obj, UploadId=s3.create_multipart_upload(**obj, Tagging=header)["UploadId"])
    with start(folder) as (s3, _, _):
        part = s3.upload_part(**upload, PartNumber=1, Body=b"newer")
        result = s3.complete_multipart_upload(**upload, MultipartUpload=dict(
            Parts=[dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]))
        assert s3.get_object_tagging(**obj)["TagSet"] == tags
        assert not s3.get_object_tagging(**obj, VersionId=version)["TagSet"]
        s3.delete_object(**obj)
        reject("NoSuchKey", s3.get_object_tagging, **obj)
        assert s3.get_object_tagging(**obj, VersionId=result["VersionId"])["TagSet"] == tags
    print("Object tags passed migration, validation, versioned copy, restart and multipart checks")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for role in ["reader", "writer"]:
        (root / role).write_text(secrets.token_hex(32))
        users.append(dict(name=role, access_key=role, role=role, buckets=["reports", "protected"],
                          secret_file=str(root / role)))
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=hybrid, protected_buckets=["protected"], users=users)))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        reader, writer = [boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                            verify=str(root / "cert"), aws_access_key_id=role,
                            aws_secret_access_key=(root / role).read_text()) for role in ["reader", "writer"]]
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        version = writer.put_object(**obj, Body=b"data")["VersionId"]
        writer.put_object_tagging(**obj, **config)
        assert reader.get_object_tagging(**obj)["TagSet"] == tags
        reject("AccessDenied", reader.put_object_tagging, **obj, **config)
        reject("AccessDenied", reader.delete_object_tagging, **obj)
        reject("AccessDenied", writer.get_object_tagging, **obj, VersionId=version)
        reject("AccessDenied", writer.put_object_tagging, **obj, VersionId=version, **config)
        reject("AccessDenied", writer.delete_object_tagging, **obj, VersionId=version)
        writer.delete_object_tagging(**obj)
        assert not s3.get_object_tagging(**obj)["TagSet"]
        s3.put_object_tagging(**obj, VersionId=version, **config)
        s3.put_object_legal_hold(**obj, LegalHold=dict(Status="ON"))
        for mode in ["GOVERNANCE", "COMPLIANCE"]:
            retained = dict(**bucket, Key=mode)
            s3.put_object(**retained, Body=b"keep", Tagging=header, ObjectLockMode=mode,
                          ObjectLockRetainUntilDate=datetime.now(timezone.utc) + timedelta(days=1))
            reject("AccessDenied", s3.delete_object_tagging, **retained)
            reject("AccessDenied", s3.put_object_tagging, **retained, **config)
            assert s3.get_object_tagging(**retained)["TagSet"] == tags
        protected = dict(Bucket="protected", Key="keep")
        s3.create_bucket(Bucket="protected")
        writer.put_object(**protected, IfNoneMatch="*", Body=b"keep", Tagging=header)
        for target in [obj, protected]:
            for client in [writer, s3]:
                reject("AccessDenied", client.delete_object_tagging, **target)
                reject("AccessDenied", client.put_object_tagging, **target, **config)
    shutil.copytree(root / "db", root / "restore")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        for target in [obj, protected]:
            assert s3.get_object_tagging(**target)["TagSet"] == tags
            reject("AccessDenied", s3.delete_object_tagging, **target)
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    changes = [e["request"] for e in events if e["request"]["operation"] == "PutObjectTagging"]
    assert changes and all(len(c["tagging_body_sha256"]) == 64 for c in changes)
    assert any("tagging_header_sha256" in e["request"] for e in events)
    assert "confidential" not in (root / "audit").read_text()
    print("Object tag access control, hold, protected bucket, audit and encrypted restore passed")
