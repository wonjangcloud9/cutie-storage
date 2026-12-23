"""Durable source notifications and bounded access logging on network shards."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from unittest.mock import patch
from urllib.parse import unquote_plus

from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup
from stripe_network import start_node


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


source = dict(Bucket="reports")
target = dict(Bucket="delivery")
obj = dict(**source, Key="private/테스트 + confidential")
queue = dict(
    Id="local",
    QueueArn="arn:cutie:sqs:local:000000000000:delivery",
    Events=["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
    Filter=dict(Key=dict(FilterRules=[dict(Name="prefix", Value="private/")])),
)
config = dict(QueueConfigurations=[queue])
logging = dict(LoggingEnabled=dict(TargetBucket="delivery", TargetPrefix="logs/"))
deny = dict(
    Version="2012-10-17",
    Statement=[
        dict(
            Effect="Deny",
            Principal="*",
            Action="s3:PutObject",
            Resource="arn:aws:s3:::delivery/events/*",
        )
    ],
)


def records(client, prefix, expected):
    deadline = time.monotonic() + 15
    while True:
        objects = client.list_objects_v2(**target, Prefix=prefix).get("Contents", [])
        if len(objects) >= expected:
            return [client.get_object(**target, Key=o["Key"])["Body"].read() for o in objects]
        assert time.monotonic() < deadline, (prefix, len(objects), expected)
        time.sleep(0.1)


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ), ExitStack() as stack:
    root = Path(folder).resolve()
    key = root / "node.key"
    key.write_bytes(os.urandom(32))
    catalog, profile = root / "catalog", root / "profile"
    catalog.mkdir()
    setup(profile)
    nodes = [start_node(stack, root / str(i), key, i)[1] for i in range(3)]
    for variable in ("CUTIE_VOLUMES", "CUTIE_ETCD_ENDPOINTS", "CUTIE_ETCD_NAMESPACE"):
        if not os.environ.get("CUTIE_TEST_RAFT") or variable == "CUTIE_VOLUMES":
            os.environ.pop(variable, None)
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        CUTIE_STRIPE_NODES=json.dumps(nodes),
        CUTIE_NODE_KEY_FILE=str(key),
    )
    subprocess.run([release, "--init-stripes"], check=True)
    with server(catalog, security=profile) as (s3, proc):
        s3.create_bucket(**source)
        s3.create_bucket(**target)
        reject(
            "InvalidTargetBucketForLogging", s3.put_bucket_logging, **target, BucketLoggingStatus=logging
        )
        s3.put_bucket_logging(**source, BucketLoggingStatus=logging)
        assert s3.get_bucket_logging(**source)["LoggingEnabled"] == logging["LoggingEnabled"]
        reject(
            "NotImplemented",
            s3.put_bucket_notification_configuration,
            **source,
            NotificationConfiguration={
                "QueueConfigurations": [
                    {**queue, "QueueArn": "arn:aws:sqs:us-east-1:111111111111:queue"}
                ]
            },
        )
        s3.put_bucket_notification_configuration(**source, NotificationConfiguration=config)
        assert s3.get_bucket_notification_configuration(**source)["QueueConfigurations"] == [queue]
        assert json.loads(records(s3, "events/", 1)[0])["Event"] == "s3:TestEvent"
        s3.put_bucket_policy(**target, Policy=json.dumps(deny))
        s3.put_object(**obj, Body=b"content")
        s3.put_object(**source, Key="excluded", Body=b"excluded")
        assert len(records(s3, "events/", 1)) == 1
        deadline = time.monotonic() + 15
        while (logs := b"".join(records(s3, "logs/", 1))).count(b"\n") < 6:
            assert time.monotonic() < deadline, logs
            time.sleep(0.1)
        assert b"confidential" not in logs and b"REST.PUT.OBJECT" in logs
        assert hashlib.sha256(obj["Key"].encode()).hexdigest().encode() in logs
        proc.kill()
        proc.wait()
    with server(catalog, security=profile) as (s3, _):
        s3.delete_bucket_policy(**target)
        item = json.loads(records(s3, "events/", 2)[1])["Records"][0]
        assert item["eventName"] == "ObjectCreated:Put"
        assert unquote_plus(item["s3"]["object"]["key"]) == obj["Key"]
        assert item["s3"]["object"]["size"] == 7
        s3.delete_object(**obj)
        messages = records(s3, "events/", 3)
        assert len(messages) == 3
        assert json.loads(messages[-1])["Records"][0]["eventName"] == "ObjectRemoved:Delete"
        legacy = dict(Id="v1", Queue=queue["QueueArn"], Events=["s3:ObjectCreated:Put"])
        s3.put_bucket_notification(**source, NotificationConfiguration={"QueueConfiguration": legacy})
        assert s3.get_bucket_notification(**source)["QueueConfiguration"]["Queue"] == legacy["Queue"]
        s3.put_object(**obj, Body=b"legacy")
        assert json.loads(records(s3, "events/", 5)[-1])["Records"][0]["s3"]["configurationId"] == "v1"
        s3.put_bucket_logging(**source, BucketLoggingStatus={})
        s3.put_bucket_notification_configuration(**source, NotificationConfiguration={})
        assert "LoggingEnabled" not in s3.get_bucket_logging(**source)
        assert "QueueConfigurations" not in s3.get_bucket_notification_configuration(**source)
    print(
        "Redacted access logging, local filtered notification outbox, target deny, crash and retry passed"
    )
