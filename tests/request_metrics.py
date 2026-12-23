"""Per-operation latency histograms, in-flight and size gauges on the metrics endpoint."""
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

from botocore.exceptions import ClientError
from local_store import new_client, start


def scrape(console):
    req = console
    if not req.full_url.endswith("/metrics"):
        req.full_url = console.full_url.rstrip("/") + "/metrics"
    with urlopen(req) as r:
        return r.read().decode()


def value(text, name, **labels):
    want = ",".join(f'{k}="{v}"' for k, v in labels.items())
    pattern = "^" + re.escape(name) + (r"\{" + re.escape(want) + r"\}" if want else "") + r" (\S+)$"
    m = re.search(pattern, text, re.M)
    return float(m[1]) if m else None


if __name__ == "__main__":
    os.environ["CUTIE_READ_SLOTS"] = "4"
    with tempfile.TemporaryDirectory() as directory:
        with start(Path(directory)) as (s3, _, console):
            s3.create_bucket(Bucket="metered")
            for i in range(3):
                s3.put_object(Bucket="metered", Key=f"k{i}", Body=b"x" * 100)
            s3.get_object(Bucket="metered", Key="k0")["Body"].read()
            s3.head_object(Bucket="metered", Key="k1")
            s3.list_objects_v2(Bucket="metered")
            try:
                s3.get_object(Bucket="metered", Key="absent")
            except ClientError as e:
                assert e.response["Error"]["Code"] == "NoSuchKey"
            forged = new_client(s3.meta.endpoint_url, "0" * 64)
            try:
                forged.list_objects_v2(Bucket="metered")
            except ClientError as e:
                assert e.response["Error"]["Code"] == "SignatureDoesNotMatch"
            text = scrape(console)
            # Slow downloads keep their slots, although their responses have begun.
            # Even when none is left, the metrics can be read.
            s3.put_object(Bucket="metered", Key="large", Body=bytes(24 * 1024**2))
            slow = [s3.get_object(Bucket="metered", Key="large")["Body"] for _ in range(4)]
            busy = scrape(console)
            assert value(busy, "cutie_s3_slots", pool="read") == 4
            assert value(busy, "cutie_s3_slots_in_use", pool="read") == 4, busy
            assert value(busy, "cutie_s3_slot_utilization") == 1
            assert value(busy, "cutie_s3_requests_in_flight") == 0
            for body in slow:
                body.close()
            for _ in range(100):
                idle = scrape(console)
                if value(idle, "cutie_s3_slots_in_use", pool="read") == 0:
                    break
                time.sleep(0.05)
            assert value(idle, "cutie_s3_slots_in_use", pool="read") == 0, idle
            assert value(idle, "cutie_s3_slot_utilization") < 0.1

        count = lambda op, status: value(text, "cutie_s3_request_duration_seconds_count", operation=op, status=status)
        assert count("PutObject", "2xx") == 3, text
        assert count("GetObject", "2xx") == 1 and count("GetObject", "4xx") == 1
        assert count("HeadObject", "2xx") == 1 and count("ListObjectsV2", "2xx") == 1
        assert count("CreateBucket", "2xx") == 1
        assert count("Other", "4xx") >= 1, "a bad signature is counted before the operation is known"
        put_inf = value(text, "cutie_s3_request_duration_seconds_bucket", operation="PutObject", status="2xx", le="+Inf")
        put_fast = value(text, "cutie_s3_request_duration_seconds_bucket", operation="PutObject", status="2xx", le="60")
        assert put_inf == 3 and put_fast == 3
        assert value(text, "cutie_s3_request_duration_seconds_sum", operation="PutObject", status="2xx") > 0
        assert value(text, "cutie_s3_requests_in_flight") == 0
        assert value(text, "cutie_s3_slowdown_total") == 0
        assert value(text, "cutie_database_bytes") > 0 and value(text, "cutie_wal_bytes") is not None
        # Every sample line is name{labels} value, with HELP and TYPE before each family.
        families = set()
        for line in text.splitlines():
            if line.startswith("# TYPE "):
                families.add(line.split()[2])
            elif line and not line.startswith("#"):
                name = re.match(r"[a-zA-Z_:][a-zA-Z0-9_:]*", line)[0]
                base = re.sub(r"_(bucket|sum|count)$", "", name)
                assert name in families or base in families, line
                float(line.rsplit(" ", 1)[1])
        print("Histograms by operation and status, in-flight, SlowDown and size gauges were exported")
