"""Reconstruct an initially empty unversioned application bucket from restored events."""
from collections import Counter
import json
from urllib.parse import unquote_plus


def subscribe(admin, source):
    admin.create_bucket(Bucket="delivery")
    queue = dict(Id="integration", QueueArn="arn:cutie:sqs:local:000000000000:delivery",
                 Events=["s3:ObjectCreated:*", "s3:ObjectRemoved:*"])
    admin.put_bucket_notification_configuration(
        Bucket=source, NotificationConfiguration={"QueueConfigurations":[queue]})


def entries(admin, bucket):
    for page in admin.get_paginator("list_objects_v2").paginate(Bucket=bucket, PaginationConfig={"PageSize":7}):
        yield from page.get("Contents", [])


def replay(admin, source):
    counts = Counter()
    projection = {}
    sequence = None
    for i, item in enumerate(entries(admin, "delivery")):
        msg = json.loads(admin.get_object(Bucket="delivery", Key=item["Key"])["Body"].read())
        if not i:
            assert msg["Event"] == "s3:TestEvent" and msg["Bucket"] == source
            continue
        record, = msg["Records"]
        event = record["eventName"]
        assert record["s3"]["bucket"]["name"] == source and record["s3"]["configurationId"] == "integration"
        counts[event] += 1
        body = record["s3"]["object"]
        number = int(body["sequencer"], 16)
        # These fixtures have one route and no other queue producers.
        assert sequence is None or number == sequence + 1
        sequence = number
        key = unquote_plus(body["key"])
        if event.startswith("ObjectCreated:"):
            projection[key] = (body["size"], body["eTag"])
        else:
            assert event == "ObjectRemoved:Delete"
            del projection[key]
    actual = {o["Key"]:(o["Size"],o["ETag"].strip('"')) for o in entries(admin, source)}
    assert actual and actual == projection
    print(f"Replayed {sum(counts.values())} notifications, matched {len(actual)} objects")
    return counts
