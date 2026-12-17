"""Stored header fidelity through encrypted versions, pending uploads and cold recovery."""

import gzip
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from sealed_parts import setup
from sealed_version import call

from recovery import release, server

bucket = dict(Bucket="records")
obj = dict(bucket, Key="문서 + 1.json.gz")
pending = dict(bucket, Key="multipart")
expires = datetime(2030, 1, 1, tzinfo=timezone.utc)
fields = dict(
    ContentLanguage="ko-KR, en",
    ContentEncoding="gzip",
    Expires=expires,
    ContentDisposition="attachment",
    CacheControl="private",
    ContentType="application/json",
    Metadata={"content-encoding": "separate", "expires": "unrelated"},
)


def check(s3, item, body, expected):
    for op in (s3.head_object, s3.get_object):
        response = op(**item)
        assert all(response[k] == v for k, v in expected.items()), response["ResponseMetadata"]["HTTPHeaders"]
        assert "aws-chunked" not in response.get("ContentEncoding", "")
        assert response["ContentLength"] == len(body)
        if "Body" in response:
            assert response["Body"].read() == body
    part = s3.get_object(**item, Range="bytes=1-9")
    assert part["ContentEncoding"] == expected["ContentEncoding"] and part["Body"].read() == body[1:10]


def run(root):
    live, vault, recovered = [root / name for name in ("live", "vault", "recovered")]
    key, backup, rotated = [setup(root / name) for name in ("key", "backup", "rotated")]
    old = os.getenv("CUTIE_PRE_REPRESENTATION_BIN", release)
    data = gzip.compress(secrets.token_bytes(524371))
    legacy = dict(bucket, Key="prior")
    previous_fields = dict(CacheControl="private", ContentDisposition="inline")
    with (
        patch("recovery.release", old),
        server(live, security=key.parent, error_log=subprocess.DEVNULL) as (s3, _),
    ):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        s3.put_object(**legacy, Body=b"legacy", **previous_fields)
    with server(live, security=key.parent, error_log=subprocess.DEVNULL) as (s3, _):
        head = s3.head_object(**legacy)
        assert all(head[k] == v for k, v in previous_fields.items())
        wire = []

        def capture(request, **kwargs):
            wire.append(request.headers.get("Content-Encoding"))

        s3.meta.events.register("before-send.s3.PutObject", capture)
        first = s3.put_object(
            **obj, Body=data, **fields, ServerSideEncryption="AES256", ObjectLockLegalHoldStatus="ON"
        )
        assert wire[-1] == b"gzip,aws-chunked", wire
        held = dict(obj, VersionId=first["VersionId"])
        check(s3, held, data, fields)
        for method in (s3.get_object, s3.head_object):
            override = method(
                **held,
                ResponseContentLanguage="fr",
                ResponseContentEncoding="identity",
                ResponseExpires=datetime(2031, 1, 1, tzinfo=timezone.utc),
            )
            assert override["ContentLanguage"] == "fr" and override["ContentEncoding"] == "identity"
            assert override["Expires"].year == 2031
            if "Body" in override:
                assert override["Body"].read() == data
        check(s3, held, data, fields)
        for header, forged in [
            ("Content-Encoding", "identity,aws-chunked"),
            ("Content-Language", "en"),
            ("Expires", "Wed, 01 Jan 2031 00:00:00 GMT"),
        ]:

            def tamper(request, **kwargs):
                request.headers[header] = forged

            s3.meta.events.register("before-send.s3.PutObject", tamper)
            try:
                s3.put_object(**obj, **fields, Body=data)
            except ClientError as error:
                assert error.response["Error"]["Code"] == "SignatureDoesNotMatch", error
            else:
                raise AssertionError("signed representation changed")
            finally:
                s3.meta.events.unregister("before-send.s3.PutObject", tamper)
        assert s3.head_object(**obj)["VersionId"] == held["VersionId"]
        s3.put_object(**obj, Body=b"new")
        assert not {"ContentLanguage", "ContentEncoding", "Expires"} & s3.head_object(**obj).keys()
        dest = dict(bucket, Key="copied")
        s3.copy_object(**dest, CopySource=held)
        check(s3, dest, data, fields)
        replaced = dict(fields, ContentLanguage="ja", Expires=datetime(2032, 1, 1, tzinfo=timezone.utc))
        s3.copy_object(**dest, CopySource=dest, MetadataDirective="REPLACE", **replaced)
        check(s3, dest, data, replaced)
        created = s3.create_multipart_upload(**pending, **fields, ServerSideEncryption="AES256")
        upload = dict(pending, UploadId=created["UploadId"])
        part = s3.upload_part(**upload, PartNumber=1, Body=data)
        for bad in ("aws-chunked", "gzip,,deflate", "gzip;foo"):
            try:
                s3.put_object(**obj, Body=b"bad", ContentEncoding=bad)
            except ClientError as error:
                assert error.response["ResponseMetadata"]["HTTPStatusCode"] == 400
            else:
                raise AssertionError(bad)
        assert s3.get_object(**obj)["Body"].read() == b"new"
        pin = call(vault, backup, "--snapshot", live / "cutie.db", key)["snapshot_sha256"]
    if old != release:
        with (
            patch("recovery.release", old),
            server(vault, security=backup.parent, snapshot=pin, error_log=subprocess.DEVNULL) as (reader, _),
        ):
            assert reader.get_object(**legacy)["Body"].read() == b"legacy"
            try:
                reader.head_object(**held)
            except ClientError as error:
                assert error.response["ResponseMetadata"]["HTTPStatusCode"] == 500, error
            else:
                raise AssertionError("old reader accepted extended record")
        print("Older read-only server returned 500 on extended metadata and read the legacy entry")
    cold = root / "cold"
    call(cold, backup, "--restore-snapshot", vault / "cutie.db", pin)
    call(recovered, rotated, "--rotate-key", cold / "cutie.db", backup)
    report = call(recovered, rotated, "--check-all")
    assert report["verified"] and report["extended_metadata"] == {"objects": 1, "history": 3, "uploads": 1}, (
        report
    )
    with server(recovered, security=rotated.parent, error_log=subprocess.DEVNULL) as (s3, _):
        check(s3, held, data, fields)
        check(s3, dest, data, replaced)
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        s3.complete_multipart_upload(
            **upload, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}
        )
        check(s3, pending, data, fields)
    print("Stored gzip, language, expiry, overrides, copy, WORM version and pending upload survived rekey")


def damage(root):
    with server(root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"data", **fields)
    with closing(sqlite3.connect(root / "cutie.db")) as db:
        metadata = json.loads(db.execute("SELECT metadata FROM objects").fetchone()[0])
        metadata[3]["encoding"] = "aws-chunked"
        db.execute("UPDATE objects SET metadata=?", (json.dumps(metadata),))
        db.commit()
    result = subprocess.run(
        [release, "--check-all"],
        env=dict(os.environ, CUTIE_DATA=str(root)),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode and b"invalid object metadata" in result.stderr, result
    print("Offline check rejected transport coding injected into stored metadata")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
            run(root)
        damage(root / "plain")
