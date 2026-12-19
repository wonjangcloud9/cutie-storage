"""Check liveness and separate request budgets during large local transfers."""
from contextlib import ExitStack
from pathlib import Path
import os
import subprocess
import tempfile
import time
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from botocore.exceptions import ClientError
from local_store import start


def probe(url):
    before = time.monotonic()
    with urlopen(url + "/_health", timeout=2) as response:
        assert response.read() == b"ok"
    return (time.monotonic() - before) * 1000


# Sixteen read slots and no queue: the seventeenth download is refused at once.
settings = dict(CUTIE_HEALTH_BIND="127.0.0.1:0", CUTIE_READ_SLOTS="16", CUTIE_QUEUE_MS="0")
with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, settings):
    with Path(folder, "health-address").open("wb") as log, start(Path(folder), error_log=log) as (client, proc, _):
        endpoint = client.meta.endpoint_url
        # The optional probe address is logged separately from the S3 endpoint.
        line = Path(folder, "health-address").read_text().strip()
        assert line.startswith("Health HTTP 127.0.0.1:"), line
        dedicated = "http://" + line.split()[-1]
        try:
            urlopen(dedicated + "/_cutie/", timeout=2)
        except HTTPError as exc:
            assert exc.code == 404
            exc.close()
        else:
            raise AssertionError("health listener exposed console")
        obj = dict(Bucket="health-test", Key="data")
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_object(**obj, Body=b"a" * (32 * 1024 * 1024))
        with ExitStack() as held:
            for _ in range(16):
                stream = client.get_object(**obj)["Body"]
                held.callback(stream.close)
                assert stream.read(1) == b"a"
            durations = [probe(url) for url in (endpoint, dedicated) for _ in range(5)]
            assert client.head_object(**obj)["ContentLength"] == 32 * 1024 * 1024
            client.put_object(Bucket=obj["Bucket"], Key="another", Body=b"ok")
            try:
                client.get_object(**obj)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "SlowDown", exc
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
            else:
                raise AssertionError("read budget not enforced")
        deadline = time.monotonic() + 3
        while True:
            try:
                assert client.get_object(**obj, Range="bytes=0-0")["Body"].read() == b"a"
                break
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "SlowDown" and time.monotonic() < deadline
                time.sleep(.05)
        print(f"16 suspended downloads, HEAD and PUT succeeded, 10 health probes max {max(durations):.1f} ms")

        def rss_mib():
            # Optional measurement, never use a host-specific memory limit in CI.
            return int(subprocess.check_output(["ps", "-p", str(proc.pid), "-o", "rss="])) // 1024

        session = dict(**obj, UploadId=client.create_multipart_upload(**obj)["UploadId"])
        args = dict(**session, PartNumber=1)
        payload = os.urandom(32 * 1024**2)
        client.upload_part(**args, Body=payload)
        measure = os.getenv("CUTIE_MEASURE_RSS") == "1"
        if measure:
            idle = rss_mib()
        with ExitStack() as held:
            for _ in range(16):
                stream = client.get_part(**args)["Body"]
                held.callback(stream.close)
                assert stream.read(1) == payload[:1]
            if measure:
                print(f"GetPart RSS MiB before={idle} suspended={rss_mib()}")
            durations = [probe(url) for url in (endpoint, dedicated) for _ in range(5)]
            try:
                client.get_part(**args)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "SlowDown", exc
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
            else:
                raise AssertionError("part read budget not enforced")
            client.upload_part(**args, Body=b"replacement")
            assert client.head_object(**obj)["ContentLength"] == 32 * 1024**2
            # Replacing the staged row cannot splice new bytes into a pinned read.
            assert stream.read() == payload[1:]
        deadline = time.monotonic() + 5
        while True:
            try:
                assert client.get_part(**args)["Body"].read() == b"replacement"
                break
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "SlowDown" and time.monotonic() < deadline
                time.sleep(.05)
        client.abort_multipart_upload(**session)
        print(f"16 suspended GetPart, replacement isolation, 10 health probes max {max(durations):.1f} ms")
