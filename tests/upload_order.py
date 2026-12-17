"""Check same-key cursors across restart, backup, upgrade and cancellation."""
import os
from pathlib import Path
import sqlite3
import tempfile
from urllib.parse import quote

from botocore.exceptions import ClientError

from local_store import binary, start

obj = dict(Bucket="order", Key="backup/동일 + %.zip")
listing = dict(Bucket=obj["Bucket"], Prefix=obj["Key"])


def create(client):
    return client.create_multipart_upload(**obj)["UploadId"]


def ordered(client):
    pages = client.get_paginator("list_multipart_uploads").paginate(
        **listing, PaginationConfig={"PageSize": 3})
    return [item["UploadId"] for page in pages for item in page["Uploads"]]


with tempfile.TemporaryDirectory() as folder:
    previous = Path(os.environ.get("CUTIE_PREVIOUS_BIN", binary)).resolve()
    with start(folder, previous) as (client, _, _):
        client.create_bucket(Bucket=obj["Bucket"])
        initial = [create(client) for _ in range(6)]
        ids = ordered(client)
        assert sorted(ids) == sorted(initial)
        if previous == binary:
            assert ids == initial
        part = client.upload_part(**obj, UploadId=ids[0], PartNumber=1, Body=b"saved")
        first = client.list_multipart_uploads(**listing, MaxUploads=3)
        cursor = dict(KeyMarker=first["NextKeyMarker"], UploadIdMarker=first["NextUploadIdMarker"])
    with start(folder) as (client, _, _):
        ids += [create(client) for _ in range(12)]
        assert ordered(client) == ids
        rest = client.list_multipart_uploads(**listing, **cursor)
        assert [item["UploadId"] for item in rest["Uploads"]] == ids[3:]
        assert client.list_parts(**obj, UploadId=ids[0])["Parts"][0]["ETag"] == part["ETag"]
        restored = Path(folder) / "restored"
        restored.mkdir()
        with sqlite3.connect(Path(folder) / "cutie.db") as source, sqlite3.connect(restored / "cutie.db") as dest:
            source.backup(dest)
    with start(restored) as (client, _, _):
        assert ordered(client) == ids
        for uid in ids:
            client.abort_multipart_upload(**obj, UploadId=uid)
    with start(restored) as (client, _, _):
        fresh = create(client)
        page = client.list_multipart_uploads(**listing, KeyMarker=obj["Key"], UploadIdMarker=ids[-1])
        assert [item["UploadId"] for item in page["Uploads"]] == [fresh]
        owner = client.get_bucket_acl(Bucket=obj["Bucket"])["Owner"]
        assert page["Uploads"][0]["Owner"] == owner
        parts = client.list_parts(**obj, UploadId=fresh)
        assert parts["Owner"] == owner and parts["StorageClass"] == "STANDARD"
        client.abort_multipart_upload(**obj, UploadId=fresh)
        prefix = "backup/한글 + %/"
        maya = dict(Bucket=obj["Bucket"], Prefix=prefix, Delimiter="/", MaxUploads=1)
        for suffix in ("a", "a", "b/x", "b/y", "b/z", "c", "d/w"):
            client.create_multipart_upload(Bucket=obj["Bucket"], Key=prefix + suffix)
        pages = list(client.get_paginator("list_multipart_uploads").paginate(**maya))
        assert len(pages) == 5
        assert [p["Uploads"][0]["Key"] for p in pages if p.get("Uploads")] == [
            prefix + v for v in ("a", "a", "c")]
        assert [p["CommonPrefixes"][0]["Prefix"] for p in pages if p.get("CommonPrefixes")] == [
            prefix + v for v in ("b/", "d/")]
        assert pages[2]["NextKeyMarker"] == prefix + "b/"
        assert not pages[2].get("NextUploadIdMarker") and not pages[-1]["IsTruncated"]
        encoded = client.list_multipart_uploads(**maya, KeyMarker=prefix+"a", EncodingType="url")
        assert encoded["EncodingType"] == "url" and encoded["Prefix"] == quote(prefix)
        assert encoded["NextKeyMarker"] == encoded["CommonPrefixes"][0]["Prefix"] == quote(prefix+"b/")
        assert encoded["KeyMarker"] == quote(prefix+"a")
        assert not client.list_multipart_uploads(**dict(maya, MaxUploads=0))["IsTruncated"]
        try:
            client.list_multipart_uploads(**maya, EncodingType="bad")
        except ClientError as e:
            assert e.response["Error"]["Code"] == "InvalidArgument"
        else:
            raise AssertionError("invalid multipart encoding")
    print("Multipart order, cursor continuity, backup and cancellation passed")
