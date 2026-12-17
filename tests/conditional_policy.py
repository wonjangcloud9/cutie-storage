"""Enforce destination conditions inside the same transaction as publication."""

import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import test_certificate

import recovery
from recovery import release, server


def reject(error, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == error, exc
        return
    raise AssertionError(call)


bucket = {"Bucket": "archive"}
prefix = "arn:aws:s3:::archive/records/*"
obj = {**bucket, "Key": "records/contract"}
source = {**bucket, "Key": "source"}


def rule(action, **conditions):
    return {
        "Effect": "Deny",
        "Principal": "*",
        "Action": action,
        "Resource": prefix,
        "Condition": conditions,
    }


def apply(*rules):
    s.put_bucket_policy(
        **bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": list(rules)})
    )


def current():
    return s.get_object(**obj)["Body"].read()


def racing(client, data):
    try:
        client.put_object(**obj, Body=data, IfNoneMatch="*")
    except ClientError as e:
        assert e.response["Error"]["Code"] == "PreconditionFailed", e
        return None
    return data


def multipart(key):
    upload = dict(**key, UploadId=s.create_multipart_upload(**key)["UploadId"])
    etag = s.upload_part(**upload, PartNumber=1, Body=b"staged")["ETag"]
    return dict(**upload, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})


create = {"s3:ObjectCreationOperation": "true"}
must_create = rule("s3:PutObject", Null={"s3:if-none-match": "true"}, Bool=create)
must_match = rule("s3:PutObject", Null={"s3:if-match": "true"}, Bool=create)
either = rule(
    "s3:PutObject",
    Null={"s3:if-match": "true", "s3:if-none-match": "true"},
    Bool=create,
)
delete = rule("s3:DeleteObject", Null={"s3:if-match": "true"})
no_star = rule("s3:DeleteObject", StringEquals={"s3:if-match": "*"})

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "users": [],
                "protected_buckets": [],
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            }
        )
    )
    data = root / "live"
    prior = Path(os.getenv("CUTIE_POLICY_PREVIOUS", release)).resolve()
    with (
        patch.object(recovery, "release", prior),
        server(data, security=root, error_log=subprocess.DEVNULL) as (s, _),
    ):
        s.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        src = s.put_object(**source, Body=b"copy", ObjectLockLegalHoldStatus="ON")
        stale = multipart(obj)
    with (
        (root / "audit").open("wb") as log,
        server(data, security=root, error_log=log) as (s, _),
    ):
        apply(must_create, delete)
        for bad in [
            rule("s3:GetObject", Null={"s3:if-match": "true"}),
            rule("s3:DeleteObject", Null={"s3:if-none-match": "true"}),
            rule("s3:DeleteObjectVersion", Null={"s3:if-match": "true"}),
            rule("s3:DeleteObject", Bool=create),
            rule("s3:PutObject", Bool={"s3:if-match": "true"}),
            rule("s3:PutObject", Bool={"s3:ObjectCreationOperation": "yes"}),
            rule("s3:PutObject", StringEquals={"s3:if-match": "x"}),
            rule("s3:PutObject", Null={"s3:if-match": ["true"]}),
            rule("s3:PutObject", Bool={"s3:RequestObjectTag/key": "true"}),
        ]:
            reject("MalformedPolicy", lambda bad=bad: apply(bad))
        reject("AccessDenied", s.put_object, **obj, Body=b"first")
        reject("AccessDenied", s.complete_multipart_upload, **stale)
        # Avoid mutating a shared TLS context during the policy race.
        with ExitStack() as stack, ThreadPoolExecutor(max_workers=6) as pool:
            clients = recovery.tls_workers(stack, s, root, 12)
            answers = list(pool.map(racing, clients, [str(n).encode() for n in range(12)]))
        assert answers.count(None) == 11 and current() == next(
            v for v in answers if v is not None
        )
        original = current()
        version = s.head_object(**obj)
        etag = version["ETag"]
        reject("AccessDenied", s.put_object, **obj, Body=b"change", IfMatch=etag)
        reject(
            "PreconditionFailed", s.complete_multipart_upload, **stale, IfNoneMatch="*"
        )
        dst = dict(**bucket, Key="records/copied")
        copy = dict(**dst, CopySource="archive/source", CopySourceIfMatch=src["ETag"])
        reject("AccessDenied", s.copy_object, **copy)
        s.copy_object(**copy, IfNoneMatch="*")
        reject("PreconditionFailed", s.copy_object, **copy, IfNoneMatch="*")
        upload = dict(**dst, UploadId=s.create_multipart_upload(**dst)["UploadId"])
        copied = s.upload_part_copy(**upload, PartNumber=1, CopySource="archive/source")
        finish = dict(
            **upload,
            MultipartUpload={
                "Parts": [{"PartNumber": 1, "ETag": copied["CopyPartResult"]["ETag"]}]
            },
        )
        reject("AccessDenied", s.complete_multipart_upload, **finish)
        assert current() == original
        apply(must_match, delete, no_star)
        reject("AccessDenied", s.delete_object, **obj)
        reject("AccessDenied", s.delete_object, **obj, IfMatch="*")
        reject("PreconditionFailed", s.delete_object, **obj, IfMatch='"stale"')
        assert current() == original
        reject(
            "PreconditionFailed",
            s.complete_multipart_upload,
            **stale,
            IfMatch='"stale"',
        )
        s.complete_multipart_upload(**stale, IfMatch=etag)
        assert current() == b"staged"
        assert (
            s.get_object(**obj, VersionId=version["VersionId"])["Body"].read()
            == original
        )
        reject("PreconditionFailed", s.put_object, **obj, Body=b"stale", IfMatch=etag)
        apply(either, delete, no_star)
        s.complete_multipart_upload(**finish, IfMatch=s.head_object(**dst)["ETag"])
        obj2 = dict(**bucket, Key="records/new")
        reject("AccessDenied", s.put_object, **obj2, Body=b"no")
        v = s.put_object(**obj2, Body=b"insert", IfNoneMatch="*")
        updated = s.put_object(**obj2, Body=b"update", IfMatch=v["ETag"])
        result = s.delete_objects(
            **bucket,
            Delete={
                "Objects": [
                    {"Key": obj["Key"]},
                    {"Key": dst["Key"], "ETag": "*"},
                    {"Key": obj2["Key"], "ETag": updated["ETag"]},
                ]
            },
        )
        assert [e["Code"] for e in result["Errors"]] == [
            "AccessDenied",
            "AccessDenied",
        ], result
        assert [e["Key"] for e in result["Deleted"]] == [obj2["Key"]]
        assert current() == b"staged"
        apply(rule("s3:PutObject", Null={"s3:if-match": "true"}))
        reject("AccessDenied", s.create_multipart_upload, **obj)
        apply(must_create, delete)
    with server(data, security=root, error_log=subprocess.DEVNULL) as (s, _):
        assert current() == b"staged"
        reject("AccessDenied", s.put_object, **obj, Body=b"unsafe")
        reject("AccessDenied", s.delete_object, **obj)
        s.delete_object(**obj, IfMatch=s.head_object(**obj)["ETag"])
        s.put_object(**obj, Body=b"new", IfNoneMatch="*")
        assert current() == b"new"
        reject("AccessDenied", s.delete_object, **source, VersionId=src["VersionId"])
    print(
        "ETag policy checks, 12 contenders, copy, multipart retry, batch, retention and encrypted restart passed"
    )
