"""Reconcile real background delivery and monitoring alongside signed hybrid traffic."""
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from local_store import binary, test_certificate
from recovery import server

if os.name != "posix":
    sys.exit(0)
hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"


def fetch(path, token, expected):
    headers = {} if token is None else {"Authorization": "Bearer " + token}
    try:
        response = urlopen(Request(endpoint + path, headers=headers), context=context, timeout=5)
    except HTTPError as exc:
        response = exc
    with response:
        assert response.status == expected, (path, response.status)
        return response.read()


with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    root = Path(tmp)
    test_certificate(root / "cert", root / "private")
    context = ssl.create_default_context(cafile=str(root / "cert"))
    for name in ("database", "mac"):
        (root / name).write_bytes(secrets.token_bytes(32))
        (root / name).chmod(0o600)
    sock = root / "audit.sock"
    token = root / "token"
    token.touch(mode=0o600)
    first, next_token = secrets.token_hex(32), secrets.token_hex(32)
    cfg = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
               db_key_file=str(root / "database"), metrics_token_file=str(token),
               hybrid_only=hybrid, users=[], protected_buckets=[])
    profile = root / "profile.json"
    profile.write_text(json.dumps(cfg))
    directory = root / "store"
    for bad in ("", first[:-1], first + "x", "z" * 64, first + "\n" + next_token):
        token.write_text(bad)
        env = dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(directory),
                   CUTIE_BIND="127.0.0.1:0", CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32))
        result = subprocess.run([binary], env=env, capture_output=True, timeout=5)
        assert result.returncode and b"metrics token" in result.stderr
        assert first.encode() not in result.stderr

    profile.write_text(json.dumps(dict(cfg, audit_socket=str(sock), audit_ack_timeout_ms=1000)))
    os.environ["CUTIE_INVENTORY_BUCKET"] = "reports"
    journal, log = root / "journal", root / "log"
    tool = [sys.executable, "tools/audit_log.py", journal, "--key-file", root / "mac"]
    watcher = subprocess.Popen([*tool, "--socket", sock, "--ack"], stdout=subprocess.PIPE, text=True)
    bucket = dict(Bucket="workloads")
    target = dict(Bucket="reports")
    metrics = "/_cutie/metrics"
    try:
        assert select.select([watcher.stdout], [], [], 5)[0] and watcher.stdout.readline().strip() == "ready"
        token.write_text(first + "\n")
        with log.open("wb") as out, server(directory, security=root, error_log=out) as (s3, _):
            endpoint = s3.meta.endpoint_url
            s3.create_bucket(**bucket)
            s3.create_bucket(**target)
            s3.put_bucket_metrics_configuration(**bucket, Id="ops", MetricsConfiguration={"Id": "ops"})
            s3.put_bucket_inventory_configuration(**bucket, Id="daily", InventoryConfiguration=dict(
                Id="daily", IsEnabled=True, IncludedObjectVersions="Current", Schedule={"Frequency":"Daily"},
                Destination={"S3BucketDestination":{"Bucket":"arn:aws:s3:::reports","Format":"CSV"}}))
            conn = http.client.HTTPSConnection(urlsplit(endpoint).netloc, context=context, timeout=5)
            try:
                conn.putrequest("GET", metrics)
                conn.putheader("Authorization", "Bearer " + first)
                conn.putheader("Authorization", "Bearer " + next_token)
                conn.endheaders()
                assert conn.getresponse().status == 401
            finally:
                conn.close()
            assert not fetch(metrics, None, 401)
            assert not fetch(metrics, next_token, 401)
            assert not fetch("/_cutie/", first, 401)
            fetch("/workloads", first, 400)
            assert b'filter_id="ops"' in fetch(metrics, first, 200)
            end = time.monotonic() + 12
            while b'InventoryDelivery' not in log.read_bytes():
                assert time.monotonic() < end
                time.sleep(.1)
            assert s3.list_objects_v2(**target)["KeyCount"] == 4
        token.write_text(next_token)
        with log.open("ab") as out, server(directory, security=root, error_log=out) as (s3, _):
            endpoint = s3.meta.endpoint_url
            assert not fetch(metrics, first, 401)
            assert b'filter_id="ops"' in fetch(metrics, next_token, 200)
    finally:
        watcher.terminate()
        tips = watcher.communicate(timeout=5)[0].splitlines()
        assert watcher.returncode == 0
    for path in (journal, log):
        text = path.read_text()
        assert first not in text and next_token not in text
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    assert [r["result"]["actor"] for r in rows if r.get("result", {}).get("operation") == "ScrapeMetrics"] == [
        "unauthenticated", "unauthenticated", "unauthenticated", "monitor", "unauthenticated", "monitor"]
    verify = [*tool, "--reconcile", "--anchor", tips[-1], "--server-log", log]
    if hybrid:
        verify.append("--require-hybrid")
    report = json.loads(subprocess.check_output(verify, timeout=10))
    assert report["inventory_responses"] == 1 and report["matched_successes"] == 5
    assert sum(report["tls_groups"].values()) == len(rows) - 1
    print("Metrics-only bearer isolation, rotation, inventory delivery and TLS audit reconciliation passed")
