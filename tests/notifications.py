"""Real delivery on local queues, including version, rollback and recovery boundaries."""
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import sys
from urllib.parse import urlsplit
from urllib.parse import unquote_plus

import boto3
from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server
from queue_replay import replay, subscribe


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(code)


source = dict(Bucket="reports")
target = dict(Bucket="delivery")
arn = "arn:cutie:sqs:local:000000000000:"
rule = dict(Id="attachments", QueueArn=arn+"delivery", Events=["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
            Filter={"Key":{"FilterRules":[dict(Name="prefix", Value="in+box%2F"), dict(Name="suffix", Value=".txt")]}})
config = dict(QueueConfigurations=[rule])
obj = dict(**source, Key="in box/도입 +.txt")


def messages(s3):
    items = s3.list_objects_v2(**target, Prefix="events/").get("Contents", [])
    result = []
    for item in items:
        msg = s3.get_object(**target, Key=item["Key"])
        assert msg["ContentType"] == "application/json"
        result.append(json.loads(msg["Body"].read()))
    return result


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    test_certificate(root/"cert", root/"private")
    (root/"key").write_bytes(os.urandom(32))
    password = secrets.token_hex(32)
    (root/"writer").write_text(password)
    worker_key = secrets.token_hex(32)
    (root/"consumer").write_text(worker_key)
    profile = root/"profile.json"
    profile.write_text(json.dumps(dict(certificate=str(root/"cert"), private_key=str(root/"private"),
        db_key_file=str(root/"key"), hybrid_only=False, users=[dict(name="writer", access_key="scoped-writer",
        secret_file=str(root/"writer"), buckets=["reports"], role="writer"),
        dict(name="consumer",access_key="consumer",secret_file=str(root/"consumer"),
             buckets=["delivery"],role="event_consumer")], protected_buckets=[])))
    with (root/"audit").open("wb") as log, server(root/"db",security=root,error_log=log) as (s3,_):
        s3.create_bucket(**source, ObjectLockEnabledForBucket=True)
        s3.create_bucket(**target)
        s3.put_bucket_versioning(**target, VersioningConfiguration={"Status":"Enabled"})
        writer = boto3.client("s3",endpoint_url=s3.meta.endpoint_url,region_name="us-east-1",verify=str(root/"cert"),
                              aws_access_key_id="scoped-writer",aws_secret_access_key=password)
        reject("AccessDenied",writer.put_bucket_notification_configuration,**source,NotificationConfiguration=config)
        reject("AccessDenied",writer.list_objects_v2,**target)
        s3.put_bucket_notification_configuration(**source,NotificationConfiguration=config)
        assert s3.get_bucket_notification_configuration(**source)["QueueConfigurations"] == [rule]
        reject("InvalidBucketState",s3.put_object_lock_configuration,**target,
               ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled"))
        s3.create_bucket(Bucket="nested")
        reject("InvalidArgument",s3.put_bucket_notification_configuration,**target,
               NotificationConfiguration=dict(QueueConfigurations=[dict(rule,QueueArn=arn+"nested")]))
        for name in ["reports", "absent"]:
            reject("InvalidArgument",s3.put_bucket_notification_configuration,**source,
                   NotificationConfiguration=dict(QueueConfigurations=[dict(rule,QueueArn=arn+name)]))
        reject("NotImplemented",s3.put_bucket_notification_configuration,**source,
               NotificationConfiguration=dict(EventBridgeConfiguration={}))
        assert s3.get_bucket_notification_configuration(**source)["QueueConfigurations"] == [rule]
        assert messages(s3)[0]["Event"] == "s3:TestEvent"
        writer.put_object(**source,Key="out.txt",Body=b"other")
        writer.put_object(**source,Key="in box/other",Body=b"other")
        assert len(messages(s3)) == 1
        version = s3.put_object(**obj, Body=b"held",ObjectLockLegalHoldStatus="ON")
        reject("AccessDenied",s3.delete_object,**obj,VersionId=version["VersionId"])
        copy = s3.copy_object(**obj, CopySource=dict(**source,Key="out.txt"))
        session = dict(**obj,UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        part = s3.upload_part(**session,PartNumber=1,Body=b"archive")
        assert len(messages(s3)) == 3
        complete = s3.complete_multipart_upload(**session,
            MultipartUpload={"Parts":[dict(PartNumber=1,ETag=part["ETag"])]})
        deny = dict(Version="2012-10-17",Statement=[dict(Effect="Deny",Principal="*",Action="s3:PutObject",
                    Resource="arn:aws:s3:::delivery/events/*")])
        s3.put_bucket_policy(**target,Policy=json.dumps(deny))
        reject("ServiceUnavailable",s3.put_object,**obj,Body=b"discard")
        reject("ServiceUnavailable",s3.delete_objects,**source,
               Delete=dict(Objects=[dict(Key=obj["Key"],VersionId=copy["VersionId"])]))
        assert s3.get_object(**obj)["Body"].read() == b"archive"
        assert s3.get_object(**obj,VersionId=copy["VersionId"])["Body"].read() == b"other"
        s3.delete_bucket_policy(**target)
        s3.delete_objects(**source,Delete=dict(Objects=[dict(Key=obj["Key"],VersionId=copy["VersionId"])]))
        marker = s3.delete_object(**obj)
        queue = messages(s3)
        events = [record["Records"][0] for record in queue[1:]]
        assert [event["eventName"] for event in events] == ["ObjectCreated:Put","ObjectCreated:Copy",
            "ObjectCreated:CompleteMultipartUpload","ObjectRemoved:Delete","ObjectRemoved:DeleteMarkerCreated"]
        data = [event["s3"]["object"] for event in events]
        assert [row["versionId"] for row in data] == [r["VersionId"] for r in [version,copy,complete,copy,marker]]
        assert [row["size"] for row in data[:3]] == [4,5,7]
        assert data[0]["eTag"] == version["ETag"].strip('"')
        assert all(unquote_plus(row["key"]) == obj["Key"] for row in data)
        seq = [row["sequencer"] for row in data]
        assert seq == sorted(set(seq))
        assert len(s3.list_object_versions(**target)["Versions"]) == 6
    shutil.copytree(root/"db",root/"restore")
    env = dict(os.environ,CUTIE_DATA=str(root/"restore"),CUTIE_SECURITY_FILE=str(profile))
    assert json.loads(subprocess.check_output([binary,"--check-all"],env=env))["verified"]
    with (root/"audit").open("ab") as log,server(root/"restore",security=root,error_log=log) as (s3,_):
        assert messages(s3) == queue
        assert s3.get_bucket_notification_configuration(**source)["QueueConfigurations"] == [rule]
        legacy = dict(Id="v1",Queue=arn+"delivery",Events=["s3:ObjectCreated:Put"])
        s3.put_bucket_notification(**source,NotificationConfiguration={"QueueConfiguration":legacy})
        assert s3.get_bucket_notification(**source)["QueueConfiguration"]["Queue"] == legacy["Queue"]
        s3.put_object(**obj,Body=b"legacy")
        assert messages(s3)[-1]["Records"][0]["s3"]["configurationId"] == "v1"
        s3.put_bucket_notification_configuration(**source,NotificationConfiguration={})
        s3.put_object(**obj,Body=b"disabled")
        assert len(messages(s3)) == 8
        consumer = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
            verify=str(root/"cert"), aws_access_key_id="consumer", aws_secret_access_key=worker_key)
        fake = dict(**target,Key="events/0000000000000000-"+("1"*32)+".json")
        s3.put_object(**fake,Body=b"private")
        reject("AccessDenied",consumer.get_object,**fake)
        reject("403",consumer.head_object,**fake)
        reject("AccessDenied",consumer.put_object,**fake,Body=b"other")
        reject("AccessDenied",consumer.list_objects,**target)
        reject("AccessDenied",consumer.list_objects_v2,**source)
        page = consumer.list_objects_v2(**target,MaxKeys=1)
        assert page["IsTruncated"] and page["Contents"][0]["Key"] != fake["Key"]
        more = consumer.list_objects_v2(**target,ContinuationToken=page["NextContinuationToken"])
        assert more["KeyCount"] == 7
        item = dict(**target,Key=page["Contents"][0]["Key"])
        msg = consumer.get_object(**item)
        assert json.loads(msg["Body"].read())["Event"] == "s3:TestEvent"
        assert consumer.head_object(**item)["ETag"] == msg["ETag"]
        reject("AccessDenied",consumer.get_object,**item,VersionId=msg["VersionId"])
        reject("AccessDenied",consumer.delete_object,**item)
        reject("AccessDenied",consumer.delete_object,**item,IfMatch="*")
        reject("AccessDenied",consumer.delete_object,**item,IfMatch=msg["ETag"],VersionId=msg["VersionId"])
        reject("AccessDenied",consumer.delete_objects,**target,Delete={"Objects":[{"Key":item["Key"]}]})
        reject("PreconditionFailed",consumer.delete_object,**item,IfMatch='"wrong"')
        consumer.delete_object(**item,IfMatch=msg["ETag"])
        reject("AccessDenied",consumer.delete_object,**item,IfMatch=msg["ETag"])
        assert s3.get_object(**item,VersionId=msg["VersionId"])["Body"].read()
        second = dict(**target, Key=more["Contents"][0]["Key"])
        s3.put_object(**second, Body=b"replacement")
        reject("AccessDenied",consumer.get_object,**second)
        reject("AccessDenied",consumer.delete_object,**second,IfMatch=s3.head_object(**second)["ETag"])
        assert consumer.list_objects_v2(**target)["KeyCount"] == 6
        if os.name == "posix":
            local = root/"inbox"
            local.mkdir(mode=0o700)
            command = [sys.executable,"tools/receive_events.py","delivery",local,
                       "--port",str(urlsplit(s3.meta.endpoint_url).port),"--ca",root/"cert","--limit","2"]
            env = dict(os.environ,CUTIE_EVENT_ACCESS_KEY="consumer",CUTIE_EVENT_SECRET_KEY=worker_key)
            def transfer(*args, fail=False):
                result = subprocess.run([*command,*args],env=env,capture_output=True,timeout=20)
                assert result.returncode == int(fail), result.stderr
                if not fail:
                    return json.loads(result.stdout)
            assert transfer() == dict(saved=2,acknowledged=0,more=True)
            saved = sorted(local.glob("*.json"))
            assert len(saved)==2 and all(f.stat().st_mode & 0o077 == 0 for f in saved)
            saved[0].write_bytes(b"conflict")
            transfer("--ack",fail=True)
            assert saved[0].read_bytes()==b"conflict"
            saved[0].unlink()
            saved[0].symlink_to(saved[1])
            transfer("--ack",fail=True)
            assert consumer.list_objects_v2(**target)["KeyCount"] == 6
            saved[0].unlink()
            assert transfer("--ack") == dict(saved=2,acknowledged=2,more=True)
            assert consumer.list_objects_v2(**target)["KeyCount"] == 4
            assert transfer("--ack","--limit","10") == dict(saved=4,acknowledged=4,more=False)
            assert len(list(local.glob("*.json"))) == 6
            assert consumer.list_objects_v2(**target)["KeyCount"] == 0
            assert s3.get_object(**fake)["Body"].read()==b"private"
    print("Local notification test event, filters, WORM, atomic rollback, ordered delivery and recovery passed")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root/"plain") as (s3,_,_):
        s3.create_bucket(**source)
        s3.create_bucket(**target)
        s3.put_bucket_notification_configuration(**source,NotificationConfiguration=config)
        s3.put_object(**obj,Body=b"sample")
        s3.put_object(**target,Key="other",Body=b"other")
    for i, change in enumerate([
        "UPDATE notification_clock SET seq=1",
        "UPDATE notification_routes SET rule='{}'",
        "INSERT INTO notification_messages VALUES('delivery','other')",
        "DELETE FROM object_checksums WHERE key LIKE 'events/%'",
    ]):
        damaged = root/str(i)
        shutil.copytree(root/"plain",damaged)
        with sqlite3.connect(damaged/"cutie.db") as db:
            assert db.execute(change).rowcount > 0
        db.close()
        check = subprocess.run([binary,"--check-all"],capture_output=True,
                               env=dict(os.environ,CUTIE_DATA=str(damaged)),timeout=10)
        assert check.returncode and not json.loads(check.stdout)["verified"]
    print("Rejected queue clock, route, receipt and checksum inconsistencies")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    with start(root/"original") as (s3,_,_):
        s3.create_bucket(**source)
        subscribe(s3, source["Bucket"])
        for i in range(12):
            s3.put_object(**source,Key=f"folder/문서 + {i}",Body=bytes([i]))
        s3.put_object(**source,Key="folder/문서 + 0",Body=b"updated")
        s3.delete_objects(**source,Delete={"Objects":[dict(Key=f"folder/문서 + {i}") for i in (1,2,3)]})
        s3.delete_object(**source,Key="absent")
    shutil.copytree(root/"original",root/"restored")
    with start(root/"restored") as (s3,_,_):
        assert replay(s3,source["Bucket"]) == {"ObjectCreated:Put":13,"ObjectRemoved:Delete":3}
