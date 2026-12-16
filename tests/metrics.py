"""Verify signed filters against live response counts and isolated restarts."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import sqlite3
import subprocess
from pathlib import Path
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from botocore.exceptions import ClientError
from local_store import start, binary, test_certificate
from recovery import server

bucket = dict(Bucket="workloads")
ident = dict(**bucket, Id="team")
config = dict(Id="team", Filter={"Prefix": "files/사내/"})
obj = dict(**bucket, Key="files/사내/private-data")


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


def scrape(console):
    url = console.full_url + "metrics"
    try:
        urlopen(url, timeout=3)
    except HTTPError as exc:
        assert exc.code == 401
        exc.close()
    else:
        raise AssertionError("anonymous scrape")
    with urlopen(Request(url, headers=console.headers), timeout=3) as response:
        assert response.headers["Content-Type"].startswith("text/plain")
        text = response.read().decode()
        assert "private-data" not in text and "files/" not in text
        return text


def counts(console, wanted):
    text = scrape(console)
    for status, n in zip(("2xx", "3xx", "4xx", "5xx"), wanted, strict=True):
        line = f'cutie_s3_requests_total{{bucket="workloads",filter_id="team",status="{status}"}} {n}'
        assert line in text.splitlines(), (line, text[:700])


with tempfile.TemporaryDirectory() as folder:
    previous = Path(os.getenv("CUTIE_PRE_LIMIT_BIN", binary))
    with start(folder, previous) as (s3, _, _):
        s3.create_bucket(**bucket)
    with start(folder) as (s3, _, console):
        reject("NoSuchConfiguration", s3.get_bucket_metrics_configuration, **ident)
        reject("InvalidArgument", s3.put_bucket_metrics_configuration, **ident,
               MetricsConfiguration={"Id": "other"})
        s3.put_bucket_metrics_configuration(**ident, MetricsConfiguration=config)
        assert s3.get_bucket_metrics_configuration(**ident)["MetricsConfiguration"] == config
        reject("NoSuchKey", s3.get_object, **obj)
        s3.put_object(**obj, Body=b"record")
        s3.put_object(**bucket, Key="files/not-matching", Body=b"unused")
        with ThreadPoolExecutor(max_workers=4) as pool:
            assert all(pool.map(lambda _: s3.get_object(**obj)["Body"].read() == b"record", range(16)))
        s3.put_bucket_metrics_configuration(**ident, MetricsConfiguration=config)
        counts(console, [17, 0, 1, 0])
        s3.put_bucket_metrics_configuration(**ident, MetricsConfiguration={"Id": "team"})
        counts(console, [0, 0, 0, 0])
        s3.list_objects_v2(**bucket)
        counts(console, [1, 0, 0, 0])
        for n in range(100):
            label = f"prefix{n:03d}"
            s3.put_bucket_metrics_configuration(**bucket, Id=label,
                MetricsConfiguration={"Id": label, "Filter": {"Prefix": f"{n}/"}})
        first = s3.list_bucket_metrics_configurations(**bucket)
        assert first["IsTruncated"] and len(first["MetricsConfigurationList"]) == 100
        token = first["NextContinuationToken"]
        reject("InvalidArgument", s3.list_bucket_metrics_configurations, **bucket, ContinuationToken="@@")
    with start(folder) as (s3, _, console):
        counts(console, [0, 0, 0, 0])
        second = s3.list_bucket_metrics_configurations(**bucket, ContinuationToken=token)
        assert not second["IsTruncated"] and second["MetricsConfigurationList"] == [{"Id": "team"}]
        counts(console, [1, 0, 0, 0])
        s3.delete_bucket_metrics_configuration(**ident)
        reject("NoSuchConfiguration", s3.delete_bucket_metrics_configuration, **ident)
        assert 'filter_id="team"' not in scrape(console)
        s3.delete_object(**obj)
        s3.delete_object(**bucket, Key="files/not-matching")
        s3.delete_bucket(**bucket)
        s3.create_bucket(**bucket)
        assert "workloads" not in scrape(console)
        assert not s3.list_bucket_metrics_configurations(**bucket).get("MetricsConfigurationList")
        s3.put_bucket_metrics_configuration(**ident, MetricsConfiguration=config)

    root = Path(folder)
    source = root / "cutie.db"
    secure = root / "encrypted"
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
        db_key_file=str(root / "key"), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
        users=[], protected_buckets=[])))
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=os.urandom(32).hex(),
               CUTIE_DATA=str(secure), CUTIE_SECURITY_FILE=str(profile))
    for mode in ("--encrypt-copy", "--verify-copy"):
        subprocess.run([binary, mode, source], env=env, check=True, capture_output=True, timeout=20)
    with server(secure, security=root, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_bucket_metrics_configuration(**ident)["MetricsConfiguration"] == config
    assert json.loads(subprocess.check_output([binary, "--check-all"], env=env))["verified"]
    env.pop("CUTIE_SECURITY_FILE")
    env.update(CUTIE_DATA=folder, CUTIE_BIND="127.0.0.1:0")
    with sqlite3.connect(source) as db:
        assert db.execute("UPDATE bucket_settings SET value=? WHERE kind='metrics'",
                          ('{"team":"old","team":null}',)).rowcount == 1
    result = subprocess.run([binary, "--check-all"], env=env, capture_output=True, timeout=10)
    assert result.returncode and not json.loads(result.stdout)["verified"]
    assert subprocess.run([binary], env=env, capture_output=True, timeout=5).returncode
    print("Encrypted metrics restore and damaged duplicate filter rejection passed")
    print("Authenticated metrics, concurrent counts, replacement, pagination and restart passed")
