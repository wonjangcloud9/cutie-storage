"""Daily local analytics, controlled delivery and stable configuration pages."""

import base64
import csv
import hashlib
import io
import os
from pathlib import Path
import sqlite3
import tempfile
import time
from unittest.mock import patch
from urllib.request import urlopen

from botocore.exceptions import ClientError
from check_bodies import check
from local_store import start


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"accepted {call.__name__}")


source = dict(Bucket="warehouse")
target = dict(Bucket="reports")
ident = dict(**source, Id="daily")
local = dict(Id="daily", Filter={"Prefix": "private/"}, StorageClassAnalysis={})
destination = dict(Format="CSV", Bucket="arn:aws:s3:::reports", Prefix="exports")
plan = dict(
    local,
    StorageClassAnalysis=dict(
        DataExport=dict(OutputSchemaVersion="V_1", Destination=dict(S3BucketDestination=destination))
    ),
)

with tempfile.TemporaryDirectory() as root, patch.dict(os.environ):
    os.environ.pop("CUTIE_INVENTORY_BUCKET", None)
    with start(root) as (s3, _, console):
        s3.create_bucket(**source)
        s3.create_bucket(**target)
        s3.put_object(**source, Key="private/small", Body=b"x")
        s3.put_object(**source, Key="private/large", Body=b"x" * 131072)
        s3.put_object(**source, Key="other", Body=b"ignored")
        put = s3.put_bucket_analytics_configuration
        reject("InvalidArgument", put, **ident, AnalyticsConfiguration=dict(local, Id="other"))
        reject("AccessDenied", put, **ident, AnalyticsConfiguration=plan)
        reject("NoSuchConfiguration", s3.delete_bucket_analytics_configuration, **ident)
        s3.put_bucket_analytics_configuration(**ident, AnalyticsConfiguration=local)
        assert s3.get_bucket_analytics_configuration(**ident)["AnalyticsConfiguration"] == local
        deadline = time.monotonic() + 15
        while b"warehouse/daily</td><td>2</td><td>128.0 KiB" not in urlopen(console, timeout=5).read():
            assert time.monotonic() < deadline
            time.sleep(0.15)
        assert not s3.list_objects_v2(**target).get("Contents")

    os.environ["CUTIE_INVENTORY_BUCKET"] = "reports"
    with start(root) as (s3, _, _):
        assert s3.get_bucket_analytics_configuration(**ident)["AnalyticsConfiguration"] == local
        put = s3.put_bucket_analytics_configuration
        destination["Prefix"] = "../unsafe"
        reject("InvalidArgument", put, **ident, AnalyticsConfiguration=plan)
        destination["Prefix"] = "exports"
        s3.put_bucket_analytics_configuration(**ident, AnalyticsConfiguration=plan)
        reject("BucketNotEmpty", s3.delete_bucket, **target)
        assert s3.get_bucket_analytics_configuration(**ident)["AnalyticsConfiguration"] == plan
        deadline = time.monotonic() + 15
        while not (files := s3.list_objects_v2(**target).get("Contents")):
            assert time.monotonic() < deadline
            time.sleep(0.15)
        (file,) = files
        assert file["Key"].startswith("exports/warehouse/daily/analytics/")
        reply = s3.get_object(**target, Key=file["Key"], ChecksumMode="ENABLED")
        body = reply["Body"].read()
        assert reply["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
        rows = list(csv.DictReader(io.StringIO(body.decode())))
        assert len(rows) == 13 and all(None not in r and r["ConfigId"] == "daily" for r in rows)
        assert rows[0]["ObjectAge"] == "0-14" and float(rows[0]["Storage_MB"]) == 0.125
        assert rows[-1]["ObjectAge"] == "ALL" and rows[-1]["ObjectCount"] == "2"
        assert round(float(rows[-1]["Storage_MB"]) * 1048576) == 131073
        assert not rows[-1]["GetRequestCount"]
        for n in range(100):
            name = f"local-{n:03}"
            put(**source, Id=name, AnalyticsConfiguration=dict(local, Id=name))
        first = s3.list_bucket_analytics_configurations(**source)
        assert first["IsTruncated"] and len(first["AnalyticsConfigurationList"]) == 100
        assert first["AnalyticsConfigurationList"][0] == plan
        token = first["NextContinuationToken"]
        reject("InvalidArgument", s3.list_bucket_analytics_configurations, **target, ContinuationToken=token)
        second = s3.list_bucket_analytics_configurations(**source, ContinuationToken=token)
        assert not second["IsTruncated"] and second["AnalyticsConfigurationList"] == [dict(local, Id="local-099")]
        s3.delete_bucket_analytics_configuration(**ident)
        reject("NoSuchConfiguration", s3.get_bucket_analytics_configuration, **ident)
        assert s3.list_objects_v2(**target)["Contents"] == files
    check(root, "warehouse")
    with sqlite3.connect(Path(root) / "cutie.db") as db:
        db.execute("UPDATE analytics_jobs SET observed=1,objects=1,bytes=NULL WHERE id='local-000'")
    check(root, "warehouse", verified=False)
    with sqlite3.connect(Path(root) / "cutie.db") as db:
        db.execute("UPDATE analytics_jobs SET bytes=0 WHERE id='local-000'")
    check(root, "warehouse")
    with sqlite3.connect(Path(root) / "cutie.db") as db:
        db.execute("UPDATE analytics_jobs SET config='not-json' WHERE id='local-000'")
    check(root, "warehouse", verified=False)
    print("Daily analytics console, gated CSV age groups, checksum, pagination, deletion and restart passed")
