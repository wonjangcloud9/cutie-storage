"""Signed directory enumeration, read-only session boundaries and name reuse."""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import boto3
from botocore.client import Config
from botocore.exceptions import ClientError
from recovery import server
from sealed_parts import setup


def reject(status, call, **kw):
    try:
        call(**kw)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == status, exc
    else:
        raise AssertionError(call)


cfg = {"Bucket":{"Type":"Directory","DataRedundancy":"SingleAvailabilityZone"},
       "Location":{"Type":"AvailabilityZone","Name":"local-1"}}
item = dict(Bucket="first-dir", Key="row")
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder) / "keys"
    setup(root)
    with (root/"audit").open("wb") as audit, server(root/"db",security=root,error_log=audit) as (s3, _):
        s3.create_bucket(Bucket="ordinary")
        for name in ("first-dir","second-dir"):
            s3.create_bucket(Bucket=name, CreateBucketConfiguration=cfg)
            s3.put_object(Bucket=name,Key="row",Body=b"content")
        assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["ordinary"]
        page = s3.list_directory_buckets(MaxDirectoryBuckets=1)
        assert [b["Name"] for b in page["Buckets"]] == ["first-dir"]
        last = s3.list_directory_buckets(ContinuationToken=page["ContinuationToken"])
        assert [b["Name"] for b in last["Buckets"]] == ["second-dir"]
        assert "ContinuationToken" not in last
        reject(400,s3.list_directory_buckets,ContinuationToken="invalid")
        reject(409,s3.create_session,Bucket="ordinary",SessionMode="ReadOnly")
        reject(501,s3.create_session,Bucket="first-dir",SessionMode="ReadWrite")
        bundle=s3.create_session(Bucket="first-dir",SessionMode="ReadOnly")["Credentials"]
        assert 0 < (bundle["Expiration"]-datetime.now(timezone.utc)).total_seconds() <= 301
        with closing(boto3.client("s3",endpoint_url=s3.meta.endpoint_url,verify=str(root/"cert"),region_name="us-east-1",
                aws_access_key_id=bundle["AccessKeyId"],aws_secret_access_key=bundle["SecretAccessKey"],
                aws_session_token=bundle["SessionToken"],config=Config(signature_version="s3v4", retries={"max_attempts":0}))) as reader:
            assert reader.head_object(**item)["ContentLength"]==7
            assert reader.get_object(**item)["Body"].read()==b"content"
            reject(403,reader.put_object,**item,Body=b"changed")
            reject(403,reader.get_object,Bucket="second-dir",Key="row")
            reject(403,reader.create_session,Bucket="first-dir",SessionMode="ReadOnly")
            s3.delete_object(**item)
            s3.delete_bucket(Bucket="first-dir")
            s3.create_bucket(Bucket="first-dir",CreateBucketConfiguration=cfg)
            s3.put_object(**item,Body=b"replacement")
            reject(403,reader.get_object,**item)
    print("Directory pagination and short-lived read-only session isolation passed")
