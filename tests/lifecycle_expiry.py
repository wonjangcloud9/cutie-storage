"""Execute lifecycle expiration: current, noncurrent and delete markers, never past Object Lock."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import time
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import start

# One lifecycle day lasts two seconds and the sweep runs every second.
settings = dict(CUTIE_LIFECYCLE_DAY_SECONDS="2", CUTIE_SWEEP_SECONDS="1")


def keys(client, bucket):
    return sorted(o["Key"] for o in client.list_objects_v2(Bucket=bucket).get("Contents", []))


def versions(client, bucket, key):
    page = client.list_object_versions(Bucket=bucket, Prefix=key)
    found = [(v["VersionId"], False) for v in page.get("Versions", []) if v["Key"] == key]
    found += [(m["VersionId"], True) for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return found


def until(check, seconds=20):
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, "lifecycle did not act in time"
        time.sleep(0.25)


def code(call):
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("request succeeded")


def lifecycle(client, bucket, *rules):
    client.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [dict(Status="Enabled", **r) for r in rules]})


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, settings):
    with start(Path(folder)) as (client, proc, _):
        # Rules the server cannot execute are refused, never stored inert.
        client.create_bucket(Bucket="plain")
        transition = dict(Filter={"Prefix": ""}, Transitions=[{"Days": 30, "StorageClass": "GLACIER"}])
        assert code(lambda: lifecycle(client, "plain", transition)) == "NotImplemented"
        client.create_bucket(Bucket="filtered")
        tagged = dict(Filter={"Tag": {"Key": "expire", "Value": "yes"}}, Expiration={"Days": 1})
        for i in range(40):
            client.put_object(Bucket="filtered", Key=f"keep-{i}", Body=b"k", Tagging="expire=no")
        client.put_object(Bucket="filtered", Key="z-match", Body=b"x", Tagging="expire=yes")
        lifecycle(client, "filtered", tagged)
        until(lambda: len(keys(client, "filtered"))==40)
        assert "z-match" not in keys(client, "filtered")
        invalid = dict(Filter=tagged["Filter"], AbortIncompleteMultipartUpload={"DaysAfterInitiation": 1})
        assert code(lambda: lifecycle(client, "filtered", invalid)) == "InvalidArgument"
        invalid = dict(Filter=tagged["Filter"], Expiration={"ExpiredObjectDeleteMarker":True})
        assert code(lambda: lifecycle(client, "filtered", invalid)) == "InvalidArgument"
        client.create_bucket(Bucket="labels")
        client.put_bucket_versioning(Bucket="labels",VersioningConfiguration={"Status":"Enabled"})
        def labeled(key,tags):
            return client.put_object(Bucket="labels",Key=key,Body=b"data",Tagging=tags)["VersionId"]
        old=labeled("folder/test","expire=yes&team=red")
        keep=labeled("folder/test","expire=yes&team=blue")
        current=labeled("folder/test","expire=no&team=red")
        labeled("elsewhere","expire=yes&team=red")
        labeled("folder/live","expire=yes&team=red")
        selector={"And":{"Prefix":"folder/","Tags":[{"Key":"expire","Value":"yes"},{"Key":"team","Value":"red"}],"ObjectSizeGreaterThan":1}}
        lifecycle(client,"labels",dict(Filter=selector,Expiration={"Days":1},NoncurrentVersionExpiration={"NoncurrentDays":1}))
        until(lambda: (old,False) not in versions(client,"labels","folder/test") and "folder/live" not in keys(client,"labels"))
        assert sorted(versions(client,"labels","folder/test"))==sorted([(keep,False),(current,False)])
        assert keys(client,"labels")==["elsewhere","folder/test"]
        print("Exact current and historical tags, AND prefix and size, and incompatible rule checks passed")
        both = dict(Filter={"Prefix": ""}, Expiration={"Days": 1, "ExpiredObjectDeleteMarker": True})
        assert code(lambda: lifecycle(client, "plain", both)) in ("InvalidArgument", "MalformedXML")
        print("Transitions and invalid expiration combinations refused")

        # 1. Unversioned bucket: age, prefix, size and date. A Deny bucket policy
        # does not stop lifecycle, as in S3.
        for key, size in [("logs/a", 10), ("logs/b", 10), ("keep/c", 10),
                          ("big/small", 10), ("big/large", 1000), ("dated/d", 10)]:
            client.put_object(Bucket="plain", Key=key, Body=b"x" * size)
        client.put_bucket_policy(Bucket="plain", Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject",
                           "Resource": "arn:aws:s3:::plain/*"}]}))
        assert code(lambda: client.delete_object(Bucket="plain", Key="keep/c")) == "AccessDenied"
        lifecycle(
            client, "plain",
            dict(ID="logs", Filter={"Prefix": "logs/"}, Expiration={"Days": 1}),
            dict(ID="big", Filter={"And": {"Prefix": "big/", "ObjectSizeGreaterThan": 100}},
                 Expiration={"Days": 1}),
            dict(ID="dated", Filter={"Prefix": "dated/"},
                 Expiration={"Date": datetime(2020, 1, 1, tzinfo=timezone.utc)}),
        )
        until(lambda: keys(client, "plain") == ["big/small", "keep/c"])
        print("Expired logs/ by age, big/ above 100 bytes and dated/ by date; Deny policy did not block it")

        # 2. Versioned bucket: keep the newest noncurrent version, expire older ones,
        # turn an expired current object into a delete marker, remove a lone marker.
        client.create_bucket(Bucket="kept")
        client.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})
        ids = [client.put_object(Bucket="kept", Key="doc", Body=str(i).encode())["VersionId"]
               for i in range(3)]
        client.put_object(Bucket="kept", Key="tmp/x", Body=b"t")
        data = client.put_object(Bucket="kept", Key="gone", Body=b"g")["VersionId"]
        client.delete_object(Bucket="kept", Key="gone")
        client.delete_object(Bucket="kept", Key="gone", VersionId=data)
        assert [m for _, m in versions(client, "kept", "gone")] == [True]
        lifecycle(
            client, "kept",
            dict(ID="noncurrent", Filter={"Prefix": "doc"},
                 NoncurrentVersionExpiration={"NoncurrentDays": 1, "NewerNoncurrentVersions": 1}),
            dict(ID="tmp", Filter={"Prefix": "tmp/"}, Expiration={"Days": 1}),
            dict(ID="markers", Filter={"Prefix": "gone"}, Expiration={"ExpiredObjectDeleteMarker": True}),
        )
        until(lambda: sorted(v for v, _ in versions(client, "kept", "doc")) == sorted(ids[1:]))
        assert client.get_object(Bucket="kept", Key="doc")["Body"].read() == b"2"
        until(lambda: [m for _, m in versions(client, "kept", "tmp/x")].count(True) == 1)
        assert [m for _, m in versions(client, "kept", "tmp/x")].count(False) == 1
        assert code(lambda: client.get_object(Bucket="kept", Key="tmp/x")) == "NoSuchKey"
        until(lambda: versions(client, "kept", "gone") == [])
        print("Kept 1 newest noncurrent version, marked tmp/x deleted, removed the lone delete marker")

        # 3. Object Lock: a retained noncurrent version survives its expiration.
        client.create_bucket(Bucket="locked", ObjectLockEnabledForBucket=True)
        retain = datetime.now(timezone.utc) + timedelta(hours=1)
        held = client.put_object(Bucket="locked", Key="rec", Body=b"r", ObjectLockMode="COMPLIANCE",
                                 ObjectLockRetainUntilDate=retain)["VersionId"]
        loose = client.put_object(Bucket="locked", Key="rec", Body=b"s")["VersionId"]
        client.put_object(Bucket="locked", Key="rec", Body=b"t")
        lifecycle(client, "locked", dict(Filter={"Prefix": ""},
                                         NoncurrentVersionExpiration={"NoncurrentDays": 1}))
        until(lambda: loose not in [v for v, _ in versions(client, "locked", "rec")])
        time.sleep(3)
        assert held in [v for v, _ in versions(client, "locked", "rec")]
        print("Expired an unlocked noncurrent version and kept the COMPLIANCE-retained one")

        # 4. A disabled rule and a deleted configuration do nothing.
        client.put_object(Bucket="plain", Key="logs/late", Body=b"l")
        client.put_bucket_lifecycle_configuration(Bucket="plain", LifecycleConfiguration={"Rules": [
            dict(Status="Disabled", Filter={"Prefix": "logs/"}, Expiration={"Days": 1})]})
        time.sleep(5)
        assert "logs/late" in keys(client, "plain")
        client.delete_bucket_lifecycle(Bucket="plain")
        time.sleep(3)
        assert "logs/late" in keys(client, "plain")
        print("Disabled and deleted rules left objects in place")
