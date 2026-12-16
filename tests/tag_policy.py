"""Deny tag mutations and tag-dependent reads across versions and upload sessions."""
import json
import os
import secrets
import tempfile
import ssl
from urllib.error import HTTPError
from urllib.request import urlopen
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server


def reject(operation, code="AccessDenied", **kwargs):
    try:
        operation(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"{operation.__name__} did not return {code}")


def statement(actions, key="*"):
    return dict(Effect="Deny", Principal="*", Action=actions, Resource=f"arn:aws:s3:::reports/{key}")


def apply(*rules):
    s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(Version="2012-10-17", Statement=rules)))


def apply_one(rule):
    apply(rule)


def finish(client, upload, part):
    return client.complete_multipart_upload(**upload, MultipartUpload={"Parts": [
        dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]})


bucket = dict(Bucket="reports")
source = dict(**bucket, Key="incoming")
dest = dict(**bucket, Key="saved")
header = "state=sealed"
tags = dict(TagSet=[dict(Key="state", Value="sealed")])
hybrid = os.environ.get("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    password = secrets.token_hex(32)
    (root / "secret").write_text(password)
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=hybrid, protected_buckets=[], users=[dict(name="operator", access_key="operator",
            buckets=["reports"], role="writer", secret_file=str(root / "secret"))])))

    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        writer = boto3.client("s3", region_name="us-east-1", endpoint_url=s3.meta.endpoint_url,
            verify=str(root / "cert"), aws_access_key_id="operator", aws_secret_access_key=password,
            config=Config(signature_version="s3v4", retries={"max_attempts": 0}))
        s3.create_bucket(**bucket)
        writer.put_object(**source, Body=b"source", Tagging=header)
        writer.put_object(**dest, Body=b"prior")
        upload = dict(**dest, UploadId=writer.create_multipart_upload(**dest, Tagging=header)["UploadId"])
        part = writer.upload_part(**upload, PartNumber=1, Body=b"new")
        apply(statement(["s3:GetObjectTagging", "s3:DeleteObjectTagging"], "incoming"),
              statement("s3:PutObjectTagging", "saved"))
        for client in (writer, s3):
            reject(client.get_object_tagging, **source)
            reject(client.delete_object_tagging, **source)
            reject(client.put_object_tagging, **source, Tagging={"TagSet": []})
            reject(client.put_object_tagging, **dest, Tagging=tags)
            reject(client.put_object, **dest, Body=b"bad", Tagging=header)
            reject(client.create_multipart_upload, **dest, Tagging=header)
            reject(client.copy_object, **dest, CopySource=source, TaggingDirective="REPLACE", Tagging=header)
            reject(client.copy_object, **bucket, Key="leak", CopySource=source)
            reject(finish, client=client, upload=upload, part=part)
            got = client.get_object(**source)
            assert "TagCount" not in got and got["Body"].read() == b"source"
            assert "TagCount" not in client.head_object(**source)
        assert writer.get_object(**dest)["Body"].read() == b"prior"
        assert writer.get_part(**upload, PartNumber=1)["Body"].read() == b"new"
        assert len(writer.list_multipart_uploads(**bucket)["Uploads"]) == 1
        writer.copy_object(**bucket, Key="bare", CopySource=source, TaggingDirective="REPLACE")
        assert writer.get_object_tagging(**bucket, Key="bare")["TagSet"] == []
        s3.delete_bucket_policy(**bucket)
        assert writer.get_object_tagging(**source)["TagSet"] == tags["TagSet"]
        finish(writer, upload, part)
        assert writer.head_object(**dest)["TagCount"] == 1
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        old = dict(**source, VersionId="null")
        s3.put_object(**source, Body=b"current", Tagging=header)
        apply(statement(["s3:GetObjectVersionTagging", "s3:PutObjectVersionTagging", "s3:DeleteObjectVersionTagging"]))
        assert s3.get_object_tagging(**source)["TagSet"] == tags["TagSet"]
        assert s3.head_object(**source)["TagCount"] == 1
        assert "TagCount" not in s3.head_object(**old)
        reject(s3.get_object_tagging, **old)
        reject(s3.put_object_tagging, **old, Tagging=tags)
        reject(s3.delete_object_tagging, **old)
        reject(s3.copy_object, **dest, CopySource=old)

    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        reject(s3.get_object_tagging, **old)
        s3.delete_bucket_policy(**bucket)
        assert s3.get_object_tagging(**old)["TagSet"] == tags["TagSet"]
        condition = {"StringEquals": {"s3:ExistingObjectTag/state": "sealed"}}
        protected = dict(statement(["s3:GetObject", "s3:GetObjectVersion"]), Condition=condition)
        open_rule = dict(statement(["s3:GetObject", "s3:GetObjectVersion"]),
                         Condition={"StringNotEquals": {"s3:ExistingObjectTag/state": "open"}})
        scope = dict(Bucket="reports", Key="parts")
        staged = dict(**scope, UploadId=s3.create_multipart_upload(**scope, Tagging=header)["UploadId"])
        last = s3.upload_part(**staged, PartNumber=1, Body=b"sealed")
        signed = s3.generate_presigned_url("get_object", Params=source)
        apply(protected)
        reject(s3.get_part, **staged, PartNumber=1)
        saved = finish(s3, staged, last)["VersionId"]
        s3.put_object(**scope, Body=b"public", Tagging="State=open")
        assert s3.get_object(**scope)["Body"].read() == b"public"
        reject(s3.get_part, **staged, PartNumber=1)
        reject(s3.get_object, **scope, VersionId=saved)
        reject(s3.get_object, **source)
        reject(s3.get_object, **old)
        reject(s3.get_object_attributes, **old, ObjectAttributes=["ETag"])
        reject(s3.copy_object, **dest, CopySource=old, TaggingDirective="REPLACE")
        other = dict(**dest, UploadId=s3.create_multipart_upload(**dest)["UploadId"])
        reject(s3.upload_part_copy, **other, PartNumber=1, CopySource=source)
        assert not s3.list_parts(**other).get("Parts")
        s3.abort_multipart_upload(**other)
        try:
            urlopen(signed, context=ssl.create_default_context(cafile=str(root / "cert")), timeout=5)
        except HTTPError as exc:
            assert exc.code == 403
            exc.close()
        else:
            raise AssertionError("URL bypassed a later policy")
        bare = dict(**bucket, Key="bare")
        assert s3.get_object(**bare)["Body"].read() == b"source"
        apply(open_rule)
        reject(s3.get_object, **bare)
        reject(s3.get_object, **source)
        assert s3.get_object(**scope)["Body"].read() == b"public"
        s3.put_object_tagging(**scope, Tagging=dict(TagSet=[dict(Key="state", Value="open"),
                                                          dict(Key="STATE", Value="sealed")]))
        reject(s3.get_object, **scope)
        s3.put_object_tagging(**scope, Tagging=dict(TagSet=[dict(Key="state", Value="Open")]))
        reject(s3.get_object, **scope)
        for bad in [None, {}, "Always", {"StringLike": {"s3:ExistingObjectTag/state": "*"}},
                    {"StringEquals": {"s3:ExistingObjectTag/state": ["open"]}},
                    {"StringEquals": {"s3:ExistingObjectTag/state": "open", "s3:ExistingObjectTag/id": "x"}},
                    {"StringEquals": {"s3:ExistingObjectTag/state": "${aws:username}"}}]:
            reject(apply_one, code="MalformedPolicy", rule=dict(protected, Condition=bad))
        reject(apply_one, code="MalformedPolicy", rule=dict(protected, Action="s3:PutObject"))
        duplicate = json.dumps(dict(Version="2012-10-17", Statement=[protected])).replace(
            '"s3:ExistingObjectTag/state": "sealed"', '"s3:ExistingObjectTag/state":"x","s3:ExistingObjectTag/state":"sealed"')
        reject(s3.put_bucket_policy, code="MalformedPolicy", **bucket, Policy=duplicate)
        assert json.loads(s3.get_bucket_policy(**bucket)["Policy"])["Statement"] == [open_rule]

    with (root / "audit").open("ab") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        reject(s3.get_part, **staged, PartNumber=1)
        reject(s3.get_object, **old)
        s3.delete_bucket_policy(**bucket)
        assert s3.get_part(**staged, PartNumber=1)["Body"].read() == b"sealed"
        assert s3.get_object(**old)["Body"].read() == b"source"
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert events and (not hybrid or all(e["tls_group"] == "X25519MLKEM768" for e in events))
    assert {e["request"]["actor"] for e in events if e["status"] == 403} == {"admin", "operator"}
    print("Tag policy, count suppression, copy, staged completion, version isolation and encrypted restart passed")
