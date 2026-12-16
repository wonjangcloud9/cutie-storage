"""Check liveness and separate request budgets during large local transfers."""
from contextlib import ExitStack
from pathlib import Path
import os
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


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, CUTIE_HEALTH_BIND="127.0.0.1:0"):
    with Path(folder, "health-address").open("wb") as log, start(Path(folder), error_log=log) as (client, _, _):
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
