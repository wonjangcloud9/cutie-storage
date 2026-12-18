"""Age an encrypted catalog fixture with an isolated Rust test helper."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError
from recovery import release, server, test_binary
from sealed_parts import setup
from stripe_network import start_node


def reject(code, call, **params):
    try:
        call(**params)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
    else:
        raise AssertionError(call)


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ), ExitStack() as stack:
    root = Path(folder).resolve()
    key = root / "node.key"
    key.write_bytes(os.urandom(32))
    catalog, profile = root / "catalog", root / "profile"
    catalog.mkdir()
    setup(profile)
    nodes = [start_node(stack, root / str(i), key, i)[1] for i in range(3)]
    for variable in ("CUTIE_VOLUMES", "CUTIE_ETCD_ENDPOINTS", "CUTIE_ETCD_NAMESPACE"):
        if not os.environ.get("CUTIE_TEST_RAFT") or variable == "CUTIE_VOLUMES":
            os.environ.pop(variable, None)
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        CUTIE_STRIPE_NODES=json.dumps(nodes),
        CUTIE_NODE_KEY_FILE=str(key),
    )
    subprocess.run([release, "--init-stripes"], check=True)
    bucket = dict(Bucket="stripe-archive")
    ident = dict(**bucket, Id="report")
    config = dict(Id="report", Status="Enabled", Tierings=[dict(Days=90, AccessTier="ARCHIVE_ACCESS")])
    obj = dict(**bucket, Key="large")
    payload = os.urandom(128 * 1024)
    klass = "INTELLIGENT_TIERING"
    with server(catalog, security=profile) as (s3, _):
        s3.create_bucket(**bucket)
        reject("NoSuchConfiguration", s3.get_bucket_intelligent_tiering_configuration, **ident)
        reject(
            "InvalidArgument",
            s3.put_bucket_intelligent_tiering_configuration,
            **ident,
            IntelligentTieringConfiguration={**config, "Id": "other"},
        )
        s3.put_bucket_intelligent_tiering_configuration(**ident, IntelligentTieringConfiguration=config)
        assert (
            s3.get_bucket_intelligent_tiering_configuration(**ident)["IntelligentTieringConfiguration"]
            == config
        )
        listing = s3.list_bucket_intelligent_tiering_configurations(**bucket)
        assert listing["IntelligentTieringConfigurationList"] == [config]
        s3.put_object(**obj, Body=payload, StorageClass=klass)
        assert s3.get_object(**obj)["Body"].read() == payload
        assert s3.list_objects_v2(**bucket)["Contents"][0]["StorageClass"] == klass
        assert (
            s3.get_object_attributes(**obj, ObjectAttributes=["StorageClass"])["StorageClass"] == klass
        )
        reject(
            "InvalidBucketState",
            s3.put_bucket_versioning,
            **bucket,
            VersioningConfiguration={"Status": "Enabled"},
        )
        reject("InvalidObjectState", s3.restore_object, **obj, RestoreRequest={})
        s3.put_object(**bucket, Key="small", Body=b"tiny", StorageClass=klass)
    result = subprocess.run(
        [test_binary(), "--ignored", "--exact", "store::stripe::api::tiering::age_fixture"],
        env=dict(os.environ, CUTIE_TEST_TIER_FIXTURE=str(catalog)),
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0 and b"1 passed" in result.stdout, (result.stdout, result.stderr)
    with server(catalog, security=profile) as (s3, _):
        head = s3.head_object(**obj)
        assert head["ArchiveStatus"] == "ARCHIVE_ACCESS" and head["StorageClass"] == klass
        reject("InvalidObjectState", s3.get_object, **obj, Range="bytes=0-1")
        reject("InvalidObjectState", s3.copy_object, **bucket, Key="copy", CopySource=obj)
        session = dict(**bucket, Key="destination")
        upload = s3.create_multipart_upload(**session)["UploadId"]
        reject(
            "InvalidObjectState",
            s3.upload_part_copy,
            **session,
            UploadId=upload,
            PartNumber=1,
            CopySource=obj,
        )
        reject("MalformedXML", s3.restore_object, **obj, RestoreRequest={"Days": 2})
        s3.delete_bucket_intelligent_tiering_configuration(**ident)
        reject("NoSuchConfiguration", s3.delete_bucket_intelligent_tiering_configuration, **ident)
        reject("InvalidObjectState", s3.get_object, **obj)
        assert s3.get_object(**bucket, Key="small")["Body"].read() == b"tiny"
        s3.restore_object(**obj, RestoreRequest={})
        assert "ArchiveStatus" not in s3.head_object(**obj)
        assert s3.get_object(**obj)["Body"].read() == payload
        s3.put_object(**obj, Body=b"standard")
        assert "StorageClass" not in s3.head_object(**obj)
    print("Network tier enrollment, archive clock, blocked range/copy and explicit restore passed")
