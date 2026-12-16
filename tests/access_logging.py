"""Opt-in delivery, owner scope, redaction, policy, restart and encrypted recovery."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

import boto3
from botocore.exceptions import ClientError

from local_store import binary, start, test_certificate
from recovery import server


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as err:
        assert err.response["Error"]["Code"] == code, err
    else:
        raise AssertionError(code)


source = dict(Bucket="reports")
target = dict(Bucket="delivery")
obj = dict(**source, Key="private-name")
rule = dict(TargetBucket="delivery", TargetPrefix="logs/", TargetObjectKeyFormat=dict(SimplePrefix={}))
config = dict(LoggingEnabled=rule)


def records(s3, minimum):
    deadline = time.monotonic()+8
    while True:
        items = s3.list_objects_v2(**target, Prefix="logs/").get("Contents", [])
        if len(items)>=minimum:
            break
        assert time.monotonic()<deadline, len(items)
        time.sleep(.02)
    logs = []
    for item in items:
        record = s3.get_object(**target, Key=item["Key"], ChecksumMode="ENABLED")
        data = record["Body"].read()
        assert data.endswith(b"\n") and data.count(b"\n")==1
        assert record["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(data).digest()).decode()
        assert b" reports [" in data and b"private-name" not in data
        assert b"Signature" not in data and b"Authorization" not in data
        logs.append(data)
    return logs


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    with start(root / "plain", Path(os.getenv("CUTIE_PRE_LOGGING_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**source)
        s3.create_bucket(**target)
        s3.create_bucket(Bucket="locked-log", ObjectLockEnabledForBucket=True)
    with start(root / "plain") as (s3, _, _):
        assert "LoggingEnabled" not in s3.get_bucket_logging(**source)
        for destination in ("absent", "reports", "locked-log"):
            reject("InvalidTargetBucketForLogging", s3.put_bucket_logging, **source,
                   BucketLoggingStatus=dict(LoggingEnabled=dict(rule,TargetBucket=destination)))
        reject("NotImplemented", s3.put_bucket_logging, **source, BucketLoggingStatus=dict(
            LoggingEnabled=dict(rule,TargetObjectKeyFormat=dict(PartitionedPrefix=dict(PartitionDateSource="EventTime")))))
        reject("BadDigest", s3.put_bucket_logging, **source, BucketLoggingStatus=config,
               ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        s3.put_bucket_logging(**source, BucketLoggingStatus=config)
        reject("BucketNotEmpty", s3.delete_bucket, **target)
        assert s3.get_bucket_logging(**source)["LoggingEnabled"] == rule
        s3.put_object(**obj, Body=b"kept")
        assert s3.get_object(**obj)["Body"].read()==b"kept"
        reject("NoSuchKey", s3.get_object, **source, Key="absent")
        rows = b"".join(records(s3, 4))
        assert b"REST.PUT.OBJECT" in rows and b"REST.GET.OBJECT" in rows and b" 404 " in rows
        assert hashlib.sha256(obj["Key"].encode()).hexdigest().encode() in rows
        s3.put_bucket_logging(**source, BucketLoggingStatus={})
        assert "LoggingEnabled" not in s3.get_bucket_logging(**source)
        count = len(records(s3,4))
        s3.get_object(**obj)["Body"].read()
        assert len(records(s3,4)) == count
        s3.put_bucket_logging(**source, BucketLoggingStatus=config)
        s3.delete_object(**obj)
        s3.delete_bucket(**source)
        s3.create_bucket(**source)
        assert "LoggingEnabled" not in s3.get_bucket_logging(**source)
    print("Access log delivery, disabled route, checksum and bucket recreation passed")

    test_certificate(root / "cert",root / "private")
    password = secrets.token_hex(32)
    (root / "key").write_bytes(os.urandom(32))
    (root / "writer").write_text(password)
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(certificate=str(root/"cert"), private_key=str(root/"private"),
        db_key_file=str(root/"key"), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON")=="1",
        users=[dict(name="writer",access_key="scoped-writer",secret_file=str(root/"writer"),
                    buckets=["reports"],role="writer")], protected_buckets=[])))
    with (root/"audit").open("wb") as log, server(root/"db",security=root,error_log=log) as (s3,_):
        s3.create_bucket(**source)
        s3.create_bucket(**target)
        s3.put_bucket_versioning(**target, VersioningConfiguration={"Status":"Enabled"})
        s3.put_bucket_logging(**source,BucketLoggingStatus=config)
        writer = boto3.client("s3",endpoint_url=s3.meta.endpoint_url,region_name="us-east-1",verify=str(root/"cert"),
                              aws_access_key_id="scoped-writer",aws_secret_access_key=password)
        writer.put_object(**obj,Body=b"secret-report")
        reject("InvalidBucketState",s3.put_object_lock_configuration,**target,
               ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled"))
        reject("AccessDenied",writer.put_bucket_logging,**source,BucketLoggingStatus={})
        reject("AccessDenied",writer.list_objects_v2,**target)
        lines = b"".join(records(s3,2))
        assert b" 403 " in lines and b"scoped-writer" not in lines and password.encode() not in lines
        assert len(s3.list_object_versions(**target)["Versions"])==2
        deny = dict(Version="2012-10-17",Statement=[dict(Effect="Deny",Principal="*",Action="s3:PutObject",
                    Resource="arn:aws:s3:::delivery/logs/*")])
        s3.put_bucket_policy(**target, Policy=json.dumps(deny))
        assert writer.get_object(**obj)["Body"].read()==b"secret-report"
        deadline = time.monotonic()+5
        while b"access log delivery failed: AccessDenied" not in (root/"audit").read_bytes():
            assert time.monotonic()<deadline
            time.sleep(.02)
        assert len(records(s3,2))==2
        s3.delete_bucket_policy(**target)
    shutil.copytree(root/"db",root/"recovered")
    env = dict(os.environ,CUTIE_DATA=str(root/"recovered"),CUTIE_SECURITY_FILE=str(profile))
    check = subprocess.check_output([binary,"--check-all"],env=env,timeout=30)
    assert json.loads(check)["verified"]
    with (root/"audit").open("ab") as log, server(root/"recovered",security=root,error_log=log) as (s3,_):
        assert s3.get_bucket_logging(**source)["LoggingEnabled"] == rule
        assert len(records(s3,3))==3
    print("Scoped access logging, target policy, versioned log objects and encrypted restart passed")
