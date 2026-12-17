"""Directory renames preserve object identity and deduplicate successful retries."""
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import start
from recovery import server
from sealed_parts import setup

bucket = dict(Bucket="rename-test")
cfg = dict(Bucket=dict(Type="Directory", DataRedundancy="SingleAvailabilityZone"),
           Location=dict(Type="AvailabilityZone", Name="local-1"))
source = dict(**bucket, Key="src")
dest = dict(**bucket, Key="dir/new")
payload = b"x" * 300000


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


def exercise(s3):
    s3.create_bucket(**bucket, CreateBucketConfiguration=cfg)
    tag = s3.put_object(**source, Body=payload, Tagging="a=b", Metadata={"owner": "team"})["ETag"]
    modified = s3.head_object(**source)["LastModified"]
    args = dict(**dest, RenameSource="src", DestinationIfNoneMatch="*", ClientToken="exactly-once")
    def remove_source(request, **kwargs):
        del request.headers["x-amz-rename-source"]

    def restore_source(request, **kwargs):
        request.headers["x-amz-rename-source"] = b"src"

    events = s3.meta.events
    events.register("before-sign.s3.RenameObject", remove_source)
    events.register("before-send.s3.RenameObject", restore_source)
    try:
        reject("AccessDenied", s3.rename_object, **args)
    finally:
        events.unregister("before-sign.s3.RenameObject", remove_source)
        events.unregister("before-send.s3.RenameObject", restore_source)
    reject("PreconditionFailed", s3.rename_object, **args, SourceIfMatch='"wrong"')
    s3.put_object(**dest, Body=b"old")
    reject("PreconditionFailed", s3.rename_object, **args)
    s3.delete_object(**dest)
    s3.rename_object(**args, SourceIfMatch=tag)
    reject("NoSuchKey", s3.get_object, **source)
    s3.put_object(**source, Body=b"second")
    verify(s3, args, tag, modified)
    return args, tag, modified


def verify(s3, args, tag, modified):
    s3.rename_object(**args, SourceIfMatch=tag)
    reject("IdempotencyParameterMismatch", s3.rename_object, **args)
    with s3.get_object(**source)["Body"] as body:
        assert body.read() == b"second"
    result = s3.get_object(**dest)
    with result["Body"] as body:
        assert body.read() == payload
    assert result["ETag"] == tag and result["Metadata"]["owner"] == "team"
    assert result["LastModified"] == modified
    assert s3.get_object_tagging(**dest)["TagSet"] == [{"Key": "a", "Value": "b"}]


with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (s3, _, _):
        replay = exercise(s3)
    with start(folder) as (s3, _, _):
        verify(s3, *replay)
        s3.create_bucket(Bucket="ordinary")
        reject("NotImplemented", s3.rename_object, Bucket="ordinary", Key="dest", RenameSource="src")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    profile = setup(root / "secure")
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        server(root / "data", security=profile.parent) as (s3, _),
    ):
        exercise(s3)
