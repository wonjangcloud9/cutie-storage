"""Exercise the independent file engine only on private temporary volumes."""

import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup
import governance
import public_read
import versioning_suspend


def expires_header(s3):
    """The cache expiry date is kept like the other representation headers."""
    bucket, date = dict(Bucket="expires-header"), "Wed, 21 Oct 2026 07:28:00 GMT"
    s3.create_bucket(**bucket)
    s3.put_object(**bucket, Key="one", Body=b"1", Expires=date)
    source = "expires-header/one"
    s3.copy_object(**bucket, Key="kept", CopySource=source)
    s3.copy_object(**bucket, Key="dropped", CopySource=source, MetadataDirective="REPLACE")
    s3.copy_object(**bucket, Key="changed", CopySource="expires-header/dropped", MetadataDirective="REPLACE", Expires=date)
    parts = dict(**bucket, Key="parts")
    parts["UploadId"] = s3.create_multipart_upload(**parts, Expires=date)["UploadId"]
    tag = s3.upload_part(**parts, PartNumber=1, Body=b"p")["ETag"]
    s3.complete_multipart_upload(**parts, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]})
    for key in ("one", "kept", "changed", "parts"):
        for call in (s3.head_object, s3.get_object):
            assert call(**bucket, Key=key)["ExpiresString"] == date, (key, call)
    assert "ExpiresString" not in s3.head_object(**bucket, Key="dropped")
    print("Expires stayed with objects, copies and multipart uploads")


def reject(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
    else:
        raise AssertionError(call)


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
    root = Path(folder).resolve()
    catalog = root / "catalog"
    profile = root / "tls"
    setup(profile)
    volumes = [root / str(n) for n in range(3)]
    for path in [catalog, *volumes]:
        path.mkdir()
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        CUTIE_VOLUMES=json.dumps(list(map(str, volumes))),
    )
    if os.environ.get("CUTIE_TEST_RAFT"):
        del os.environ["CUTIE_VOLUMES"]

    def run(*args, fail=False, **changes):
        result = subprocess.run(
            [release, *args], env=dict(os.environ, **changes), capture_output=True, timeout=40
        )
        assert (result.returncode != 0) == fail, result.stderr[-500:]
        return result.stdout

    run("--init-stripes")
    from datetime import datetime, timedelta, timezone

    b = dict(Bucket="archive")
    obj = dict(**b, Key="yuna/report")
    tags = dict(TagSet=[dict(Key="stage", Value="draft")])
    until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=2)
    with server(catalog, security=profile) as (s3, _):
        governance.exercise(s3)
        context = ssl.create_default_context(cafile=str(profile / "cert"))
        public_read.exercise(s3, s3.meta.endpoint_url, context)
        expires_header(s3)
        versions = versioning_suspend.exercise(s3)
        # Removing the current null version brings the previous one back.
        s3.delete_object(Bucket="suspend", Key="k", VersionId=versions[1])
        s3.delete_object(Bucket="suspend", Key="k", VersionId="null")
        assert s3.get_object(Bucket="suspend", Key="k")["Body"].read() == b"b"
        s3.put_bucket_versioning(Bucket="suspend", VersioningConfiguration={"Status": "Enabled"})
        newer = s3.put_object(Bucket="suspend", Key="k", Body=b"e")["VersionId"]
        s3.put_bucket_versioning(Bucket="suspend", VersioningConfiguration={"Status": "Suspended"})
        # Copies and completed uploads replace the null version as well.
        part = dict(Bucket="suspend", Key="joined")
        for body in (b"one", b"two"):
            upload = dict(**part, UploadId=s3.create_multipart_upload(**part)["UploadId"])
            etag = s3.upload_part(**upload, PartNumber=1, Body=body)["ETag"]
            done = s3.complete_multipart_upload(**upload, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=etag)]})
            assert done["VersionId"] == "null"
            assert s3.copy_object(Bucket="suspend", Key="copied", CopySource=part)["VersionId"] == "null"
        for name in ("joined", "copied"):
            assert versioning_suspend.listing(s3, "suspend", name) == [("null", "data", True)]
            assert s3.get_object(Bucket="suspend", Key=name)["Body"].read() == b"two"
    with server(catalog, security=profile) as (s3, _):
        versioning_suspend.verify_restart(s3, versions[0], newer)
        s3.create_bucket(**b, ObjectLockEnabledForBucket=True)
        assert s3.get_bucket_versioning(**b)["Status"] == "Enabled"
        assert s3.get_bucket_location(**b)["LocationConstraint"] is None
        s3.put_bucket_tagging(**b, Tagging=tags)
        assert s3.get_bucket_tagging(**b)["TagSet"] == tags["TagSet"]
        s3.delete_bucket_tagging(**b)
        first = dict(
            **obj,
            VersionId=s3.put_object(
                **obj, Body=b"first", Tagging="owner=qa", ObjectLockLegalHoldStatus="ON"
            )["VersionId"],
        )
        assert s3.get_object_legal_hold(**first)["LegalHold"]["Status"] == "ON"
        assert s3.get_object_tagging(**first)["TagSet"][0]["Value"] == "qa"
        s3.put_object_tagging(**first, Tagging=tags)
        assert s3.get_object_tagging(**first)["TagSet"] == tags["TagSet"]
        s3.delete_object_tagging(**first)
        assert not s3.get_object_tagging(**first)["TagSet"]
        second = dict(**obj, VersionId=s3.put_object(**obj, Body=b"second")["VersionId"])
        marker = s3.delete_object(**obj)["VersionId"]
        reject("NoSuchKey", s3.get_object, **obj)
        assert s3.get_object(**first)["Body"].read() == b"first"
        reject("AccessDenied", s3.delete_object, **first)
        reject("BucketNotEmpty", s3.delete_bucket, **b)
        pages = list(
            s3.get_paginator("list_object_versions").paginate(**b, PaginationConfig={"PageSize": 1})
        )
        assert len(pages) == 3 and pages[0]["DeleteMarkers"][0]["IsLatest"]
        assert pages[2]["Versions"][0]["VersionId"] == first["VersionId"]
        assert s3.delete_object(**obj, VersionId=marker)["DeleteMarker"]
        assert s3.get_object(**obj)["Body"].read() == b"second"
        deleted = s3.delete_objects(
            **b,
            Delete=dict(
                Objects=[dict(Key=obj["Key"], VersionId=o["VersionId"]) for o in (first, second)]
            ),
        )
        assert deleted["Errors"][0]["Code"] == "AccessDenied" and len(deleted["Deleted"]) == 1
        assert s3.get_object(**obj)["Body"].read() == b"first"
        s3.put_object_retention(**first, Retention=dict(Mode="COMPLIANCE", RetainUntilDate=until))
        s3.put_object_legal_hold(**first, LegalHold={"Status": "OFF"})
        assert s3.get_object_retention(**first)["Retention"]["RetainUntilDate"] == until
        reject(
            "AccessDenied",
            s3.put_object_retention,
            **first,
            Retention=dict(Mode="COMPLIANCE", RetainUntilDate=until - timedelta(days=1)),
        )
        default = dict(
            ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=1))
        )
        s3.put_object_lock_configuration(**b, ObjectLockConfiguration=default)
        assert s3.get_object_lock_configuration(**b)["ObjectLockConfiguration"] == default
        s3.put_object(**obj, Body=b"third")
        assert s3.head_object(**obj)["ObjectLockMode"] == "COMPLIANCE"
    run("--scrub-stripes" if os.environ.get("CUTIE_TEST_RAFT") else "--gc-stripes")
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_object(**first)["Body"].read() == b"first"
        reject("AccessDenied", s3.delete_object, **first)
        s3.create_bucket(Bucket="reports")
        s3.put_object(Bucket="reports", Key="x", Body=b"original")
        s3.put_bucket_versioning(Bucket="reports", VersioningConfiguration=dict(Status="Enabled"))
        s3.put_object(Bucket="reports", Key="x", Body=b"changed")
        assert s3.get_object(Bucket="reports", Key="x", VersionId="null")["Body"].read() == b"original"
    print("Stripe version history, lock, tagging, markers, mixed delete, GC and restart passed")
    with server(catalog, security=profile) as (s3, _):
        copied = dict(Bucket="reports", Key="folder/copied")
        copy = s3.copy_object(
            **copied,
            CopySource=first,
            MetadataDirective="REPLACE",
            Metadata={"site": "local"},
            TaggingDirective="REPLACE",
            Tagging="stage=draft",
        )
        assert copy["CopySourceVersionId"] == first["VersionId"]
        assert s3.get_object(**copied)["Body"].read() == b"first"
        assert s3.head_object(**copied)["Metadata"] == {"site": "local"}
        assert s3.get_object_tagging(**copied)["TagSet"] == tags["TagSet"]
        for op in [s3.list_objects, s3.list_objects_v2]:
            page = op(Bucket="reports", Delimiter="/", MaxKeys=1)
            assert page["IsTruncated"] and page["CommonPrefixes"] == [{"Prefix": "folder/"}]
            args = (
                {"Marker": page["NextMarker"]}
                if "NextMarker" in page
                else {"ContinuationToken": page["NextContinuationToken"]}
            )
            page = op(Bucket="reports", Delimiter="/", MaxKeys=1, **args)
            assert not page["IsTruncated"] and page["Contents"][0]["Key"] == "x"
        key = dict(**b, Key="pending")
        upload = dict(
            **key, UploadId=s3.create_multipart_upload(**key, ObjectLockLegalHoldStatus="ON")["UploadId"]
        )
        assert s3.list_multipart_uploads(**b)["Uploads"][0]["UploadId"] == upload["UploadId"]
        parts = []
        for n, data in enumerate((b"a" * 5242880, b"b"), 1):
            etag = s3.upload_part(**upload, PartNumber=n, Body=data)["ETag"]
            parts.append(dict(PartNumber=n, ETag=etag))
        result = s3.complete_multipart_upload(**upload, MultipartUpload=dict(Parts=parts))
        assert s3.get_object(**key, PartNumber=2)["Body"].read() == b"b"
        attrs = s3.get_object_attributes(**key, ObjectAttributes=["ObjectSize", "ObjectParts", "ETag"])
        assert attrs["ObjectSize"] == 5242881 and attrs["ObjectParts"]["Parts"][1]["Size"] == 1
        assert attrs["VersionId"] == result["VersionId"]
        reject("AccessDenied", s3.delete_object, **key, VersionId=result["VersionId"])
        target = dict(**b, Key="part-copy")
        upload = dict(
            **target,
            UploadId=s3.create_multipart_upload(**target, ChecksumAlgorithm="SHA256")["UploadId"],
        )
        copied = s3.upload_part_copy(
            **upload, CopySource=key, PartNumber=1, CopySourceRange="bytes=5242879-5242880"
        )["CopyPartResult"]
        s3.complete_multipart_upload(
            **upload,
            MultipartUpload={
                "Parts": [
                    dict(PartNumber=1, ETag=copied["ETag"], ChecksumSHA256=copied["ChecksumSHA256"])
                ]
            },
        )
        assert s3.get_object(**target)["Body"].read() == b"ab"
        s3.put_bucket_website(**b, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
        sse = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        s3.put_bucket_encryption(**b, ServerSideEncryptionConfiguration=sse)
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_bucket_website(**b)["IndexDocument"]["Suffix"] == "index.html"
        s3.delete_bucket_website(**b)
        reject("NoSuchWebsiteConfiguration", s3.get_bucket_website, **b)
        assert not s3.get_bucket_encryption(**b)["ServerSideEncryptionConfiguration"]["Rules"][0][
            "BucketKeyEnabled"
        ]
        s3.delete_bucket_encryption(**b)
        assert s3.head_object(**obj)["ServerSideEncryption"] == "AES256"
    print("Stripe ranged part copy, website index and persistent AES256 configuration passed")
    with server(catalog, security=profile) as (s3, _):
        item = dict(Bucket="reports", Key="query.csv")
        put = s3.put_object(**item, Body=b"one,1\ntwo,2\n")
        note = dict(**item, VersionId=put["VersionId"], AnnotationName="check")
        s3.put_object_annotation(**note, ObjectIfMatch=put["ETag"], AnnotationPayload=b"ready")
        reject("PreconditionFailed", s3.delete_object_annotation, **note, ObjectIfMatch='"stale"')
        reject(
            "AccessDenied",
            s3.put_object_annotation,
            **first,
            AnnotationName="check",
            AnnotationPayload=b"x",
        )
        s3.copy_object(**b, Key="note-copy", CopySource=item)
        assert (
            s3.get_object_annotation(**b, Key="note-copy", AnnotationName="check")[
                "AnnotationPayload"
            ].read()
            == b"ready"
        )
        with s3.get_object_torrent(**item)["Body"] as body:
            assert b"query.csv" in body.read()
        stream = s3.select_object_content(
            **item,
            Expression="SELECT s._1 FROM S3Object AS s LIMIT 1",
            ExpressionType="SQL",
            InputSerialization={"CSV": {}},
            OutputSerialization={"CSV": {}},
        )["Payload"]
        try:
            assert b"".join(e["Records"]["Payload"] for e in stream if "Records" in e) == b"one\n"
        finally:
            stream.close()
        rules = [
            dict(
                ID="cleanup",
                Filter=dict(Prefix="tmp/"),
                Status="Enabled",
                AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=3),
            )
        ]
        s3.put_bucket_lifecycle_configuration(**b, LifecycleConfiguration=dict(Rules=rules))
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_bucket_lifecycle_configuration(**b)["Rules"] == rules
        s3.delete_bucket_lifecycle(**b)
        reject("NoSuchLifecycleConfiguration", s3.get_bucket_lifecycle_configuration, **b)
        assert s3.list_object_annotations(**item)["AnnotationCount"] == 1
        assert s3.get_object_annotation(**note)["AnnotationPayload"].read() == b"ready"
        s3.delete_object_annotation(**note)
        reject("NoSuchAnnotation", s3.get_object_annotation, **note)
    print("Stripe versioned annotations, lock denial, CSV, torrent, lifecycle and restart passed")
    from contextlib import closing
    import boto3
    from botocore.config import Config

    cfg = {
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        "Location": {"Type": "AvailabilityZone", "Name": "local-1"},
    }
    with server(catalog, security=profile) as (s3, _):
        standard = {"DefaultStorageClass": "STANDARD"}
        s3.put_bucket_default_storage_class(**b, DefaultStorageClassConfiguration=standard)
        assert s3.get_bucket_default_storage_class(**b)["DefaultStorageClassConfiguration"] == standard
        s3.create_bucket(Bucket="local-dir", CreateBucketConfiguration=cfg)
        assert s3.list_directory_buckets(MaxDirectoryBuckets=1)["Buckets"][0]["Name"] == "local-dir"
        assert all(x["Name"] != "local-dir" for x in s3.list_buckets()["Buckets"])
        item = dict(Bucket="local-dir", Key="right")
        s3.put_object(Bucket="local-dir", Key="left", Body=b"first")
        operation = dict(**item, RenameSource="left", DestinationIfNoneMatch="*", ClientToken="retry")
        s3.rename_object(**operation)
        s3.put_object(Bucket="local-dir", Key="left", Body=b"new")
        s3.rename_object(**operation)
        assert s3.get_object(**item)["Body"].read() == b"first"
        assert s3.get_object(Bucket="local-dir", Key="left")["Body"].read() == b"new"
        reject("IdempotencyParameterMismatch", s3.rename_object, **dict(operation, Key="other"))
        token = s3.create_session(Bucket="local-dir", SessionMode="ReadOnly")["Credentials"]
        with closing(
            boto3.client(
                "s3",
                endpoint_url=s3.meta.endpoint_url,
                verify=str(profile / "cert"),
                region_name="us-east-1",
                aws_access_key_id=token["AccessKeyId"],
                aws_secret_access_key=token["SecretAccessKey"],
                aws_session_token=token["SessionToken"],
                config=Config(signature_version="s3v4", retries={"max_attempts": 0}),
            )
        ) as reader:
            assert reader.get_object(**item)["Body"].read() == b"first"
            reject("AccessDenied", reader.put_object, **item, Body=b"no")
            for key in ["left", "right"]:
                s3.delete_object(Bucket="local-dir", Key=key)
            s3.delete_bucket(Bucket="local-dir")
            s3.create_bucket(Bucket="local-dir", CreateBucketConfiguration=cfg)
            s3.put_object(**item, Body=b"replacement")
            reject("AccessDenied", reader.get_object, **item)
        upload = dict(
            **obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")["UploadId"]
        )
        part = s3.upload_part(**upload, Body=b"part text", PartNumber=1, ChecksumAlgorithm="SHA256")
        staged = s3.get_part(**upload, PartNumber=1, ChecksumMode="ENABLED")
        assert (
            staged["Body"].read() == b"part text" and staged["ChecksumSHA256"] == part["ChecksumSHA256"]
        )
        s3.complete_multipart_upload(
            **upload,
            MultipartUpload={
                "Parts": [dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])]
            },
        )
        assert s3.get_part(**upload, PartNumber=1, Range="bytes=-4")["Body"].read() == b"text"
    print("Stripe default class, directory sessions, idempotent rename and both GetPart states passed")

    import csv
    import gzip
    import io
    import base64
    import hashlib
    import time
    from urllib.parse import unquote

    os.environ["CUTIE_INVENTORY_BUCKET"] = "exports"
    with server(catalog, security=profile) as (s3, _):
        s3.create_bucket(Bucket="exports", ObjectLockEnabledForBucket=True)
        data = dict(Bucket="reports", Key='data/한국어, 10%+?"')
        saved = s3.put_object(**data, Body=b"secret")["VersionId"]
        marker = s3.delete_object(**data)["VersionId"]
        ident = dict(Bucket="reports", Id="audit")
        plan = dict(
            Id="audit",
            IsEnabled=True,
            IncludedObjectVersions="All",
            Filter={"Prefix": "data/"},
            OptionalFields=["Size", "LastModifiedDate", "ETag", "StorageClass"],
            Schedule={"Frequency": "Daily"},
            Destination={"S3BucketDestination": {"Bucket": "arn:aws:s3:::exports", "Format": "CSV"}},
        )
        s3.put_bucket_inventory_configuration(**ident, InventoryConfiguration=plan)
        assert s3.get_bucket_inventory_configuration(**ident)["InventoryConfiguration"] == plan
        assert s3.list_bucket_inventory_configurations(Bucket="reports")[
            "InventoryConfigurationList"
        ] == [plan]
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            names = [e["Key"] for e in s3.list_objects_v2(Bucket="exports").get("Contents", [])]
            if len(names) == 4:
                break
            time.sleep(0.25)
        assert len(names) == 4, names

        def read(key):
            reply = s3.get_object(Bucket="exports", Key=key, ChecksumMode="ENABLED")
            body = reply["Body"].read()
            assert reply["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
            return body

        manifest = next(k for k in names if k.endswith("manifest.json"))
        raw = read(manifest)
        assert read(manifest.replace(".json", ".checksum")) == hashlib.md5(raw).hexdigest().encode()
        (file,) = json.loads(raw)["files"]
        body = read(file["key"])
        assert file["MD5checksum"] == hashlib.md5(body).hexdigest()
        rows = list(csv.reader(io.StringIO(gzip.decompress(body).decode())))
        assert len(rows) == 2 and all(unquote(r[1]) == data["Key"] for r in rows)
        assert sorted(r[2:6] for r in rows) == sorted(
            [[marker, "true", "true", ""], [saved, "false", "false", "6"]]
        )
        s3.delete_bucket_inventory_configuration(**ident)
        reject("NoSuchConfiguration", s3.get_bucket_inventory_configuration, **ident)
    print("Stripe scheduled inventory to locked destination, checksums and version IDs passed")
