"""Check same-key cursors across restart, backup, upgrade and cancellation."""
import os
from pathlib import Path
import sqlite3
import tempfile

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
    print("Multipart order, cursor continuity, backup and cancellation passed")
