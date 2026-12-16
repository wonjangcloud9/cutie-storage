"""Optional loopback acceptance with an operator-provided Prometheus binary."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, build_opener

from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server

parser = argparse.ArgumentParser()
parser.add_argument("prometheus", type=Path)
executable = parser.parse_args().prometheus.resolve(strict=True)
opener = build_opener(ProxyHandler({}))


def wait_for(status, expected):
    metric = 'cutie_s3_requests_total{bucket="archive",filter_id="reports",status="' + status + '"}'
    url = f"http://{address}/api/v1/query?" + urlencode({"query": metric})
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        assert proc.poll() is None, diagnostics.read_text()[-800:]
        try:
            with opener.open(url, timeout=2) as resp:
                rows = json.load(resp)["data"]["result"]
        except URLError:
            rows = []
        if len(rows) == 1 and float(rows[0]["value"][1]) == expected:
            return
        time.sleep(.2)
    raise AssertionError((status, expected, rows, diagnostics.read_text()[-500:]))


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    token = root / "metrics"
    token.touch(mode=0o600)
    token.write_text(secrets.token_hex(32) + "\n")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        metrics_token_file=str(token), hybrid_only=True, users=[], protected_buckets=[])))
    diagnostics = root / "prometheus.log"
    audit = root / "audit"
    with audit.open("wb") as trace, server(root / "data", security=root, error_log=trace) as (client, _):
        bucket = dict(Bucket="archive")
        client.create_bucket(**bucket)
        client.put_bucket_metrics_configuration(**bucket, Id="reports",
            MetricsConfiguration={"Id": "reports", "Filter": {"Prefix": "reports/"}})
        target = urlsplit(client.meta.endpoint_url).netloc
        config = root / "prometheus.yml"
        config.write_text(json.dumps(dict(scrape_configs=[dict(
            job_name="cutie", scheme="https", metrics_path="/_cutie/metrics", scrape_interval="1s",
            scrape_timeout="900ms", authorization=dict(type="Bearer", credentials_file=str(token)),
            tls_config=dict(ca_file=str(root / "cert")), static_configs=[dict(targets=[target])])])))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}"
        with diagnostics.open("wb") as output:
            proc = subprocess.Popen([executable, f"--config.file={config}", f"--web.listen-address={address}",
                                     f"--storage.tsdb.path={root / 'tsdb'}"], cwd=root, env={"HOME": folder},
                                    stdout=output, stderr=subprocess.STDOUT)
            try:
                wait_for("2xx", 0)
                client.put_object(**bucket, Key="reports/one", Body=b"record")
                client.put_object(**bucket, Key="other/ignored", Body=b"other")
                try:
                    client.get_object(**bucket, Key="reports/missing")
                except ClientError as exc:
                    assert exc.response["Error"]["Code"] == "NoSuchKey"
                else:
                    raise AssertionError("missing key returned")
                wait_for("2xx", 1)
                wait_for("4xx", 1)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    events = [json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")]
    scrapes = [e for e in events if e.get("result", {}).get("actor") == "monitor"]
    assert len(scrapes) >= 2 and all(e["tls_group"] == "X25519MLKEM768" and e["status"] == 200 for e in scrapes)
    assert token.read_text().strip() not in diagnostics.read_text() + audit.read_text()
    print("Prometheus hybrid TLS scrapes, bearer auth, prefix isolation and PromQL 2xx/4xx passed")
