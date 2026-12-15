"""Verify the offline report and manual cleanup using only disposable uploads."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError
from local_store import start

bucket = "cleanup-check"
prefix = "한글/ +%/"
obj = dict(Bucket=bucket, Key=prefix + "shared")
secret = secrets.token_hex(32)


def create(client, key, parts):
    target = dict(Bucket=bucket, Key=key)
    target["UploadId"] = client.create_multipart_upload(**target)["UploadId"]
    for n in range(1, parts + 1):
        client.upload_part(**target, PartNumber=n, Body=b"A" * n)
    return target


def scan(client, password=secret):
    port = urlsplit(client.meta.endpoint_url).port
    return subprocess.run(
        [sys.executable, "tools/pending_uploads.py", bucket, "--port", str(port),
         "--prefix", prefix, "--idle-days", "7", "--page-size", "2"],
        env=dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=password),
        text=True, capture_output=True, timeout=20)


with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (client, _, _):
        client.create_bucket(Bucket=bucket)
        saved = client.put_object(**obj, Body=b"committed")
        empty = create(client, prefix + "empty", 0)
        idle = create(client, obj["Key"], 3)
        active = create(client, obj["Key"], 3)
        outside = create(client, "another/key", 1)
    # Age only the temporary fixture while stopped. The latest part is on page two.
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        db.execute("UPDATE uploads SET created=created-10*86400")
        db.execute("UPDATE upload_parts SET updated=updated-9*86400 WHERE upload<>? OR number<>3",
                   (active["UploadId"],))
    with start(folder, secret=secret) as (client, _, _):
        fresh = create(client, obj["Key"], 0)
        failed = scan(client, secrets.token_hex(32))
        assert failed.returncode != 0 and not failed.stdout
        result = scan(client)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["CandidateBytes"] == 6 and report["Vanished"] == 0
        assert [(row["UploadId"], row["Parts"]) for row in report["Candidates"]] == [
            (empty["UploadId"], 0), (idle["UploadId"], 3)]
        assert len(client.list_parts(**idle)["Parts"]) == 3
        # A new part after the report invalidates that candidate.
        client.upload_part(**empty, PartNumber=1, Body=b"resumed")
        assert [row["UploadId"] for row in json.loads(scan(client).stdout)["Candidates"]] == [idle["UploadId"]]
        # Simulate a separate operator cancelling the disposable ID after the listing.
        def cancel_during_scan(params, **kwargs):
            if params["UploadId"] == idle["UploadId"]:
                client.abort_multipart_upload(**idle)

        client.meta.events.register("before-parameter-build.s3.ListParts", cancel_during_scan)
        try:
            scan_report = runpy.run_path("tools/pending_uploads.py")["report"]
            race = scan_report(client, bucket, prefix, datetime.now(timezone.utc) - timedelta(days=7), 2)
            assert race["Vanished"] == 1 and not race["Candidates"]
        finally:
            client.meta.events.unregister("before-parameter-build.s3.ListParts", cancel_during_scan)

        try:
            client.list_parts(**idle)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "NoSuchUpload", exc
        else:
            raise AssertionError("Cancelled session survived")
    with start(folder, secret=secret) as (client, _, _):
        assert not json.loads(scan(client).stdout)["Candidates"]
        for target, sizes in [(active, [1, 2, 3]), (empty, [7]), (fresh, []), (outside, [1])]:
            assert [p["Size"] for p in client.list_parts(**target).get("Parts", [])] == sizes
        current = client.get_object(**obj)
        assert current["ETag"] == saved["ETag"] and current["Body"].read() == b"committed"
    print("Idle report, recheck, selective abort and restart passed")
