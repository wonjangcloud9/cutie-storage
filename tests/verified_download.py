"""Check a local HTTPS restore and deterministic replacement between HEAD and GET."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import secret, server

tool = "tools/verified_download.py"
download = runpy.run_path(tool)["download"]
obj = dict(Bucket="verified", Key="report + 1")
data = os.urandom(2**20 + 37)
digest = hashlib.sha256(data).hexdigest()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    (root / "key").write_bytes(os.urandom(32))
    reader = secrets.token_hex(32)
    (root / "reader").write_text(reader)
    users = [dict(name="restore-service", access_key="restore-reader", role="reader",
                  secret_file=str(root / "reader"), buckets=[obj["Bucket"]])]
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", users=users, protected_buckets=[])))
    output = root / "verified.bin"
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_bucket_versioning(Bucket=obj["Bucket"], VersioningConfiguration={"Status": "Enabled"})
        version = client.put_object(**obj, Body=data)["VersionId"]

        def replace(**kwargs):
            client.put_object(**obj, Body=b"x" * len(data))

        client.meta.events.register("before-call.s3.GetObject", replace)
        try:
            download(client, obj, output, digest)
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
        else:
            raise AssertionError("stale restore accepted")
        client.meta.events.unregister("before-call.s3.GetObject", replace)
        assert not output.exists() and not list(root.glob(".cutie-*"))

        def run(expected, success, *args, limited=False):
            access, credential = ("restore-reader", reader) if limited else ("test", secret)
            result = subprocess.run([sys.executable, tool, obj["Bucket"], obj["Key"], output,
                                     "--ca", cert, "--port", str(urlsplit(client.meta.endpoint_url).port),
                                     "--sha256", expected, *args], capture_output=True, timeout=15,
                                    env=dict(os.environ, CUTIE_ACCESS_KEY=access, CUTIE_SECRET_KEY=credential))
            assert (result.returncode == 0) == success, result.stderr
            assert not list(root.glob(".cutie-*"))

        run(digest, False)
        assert not output.exists()
        run(digest, False, "--version-id", version, limited=True)
        assert not output.exists()
        run(digest.upper(), True, "--version-id", version)
        assert output.read_bytes() == data and output.stat().st_mode & 0o077 == 0
        client.put_object(**obj, Body=b"")
        empty = hashlib.sha256(b"").hexdigest()
        run(empty, False)
        assert output.read_bytes() == data
        output.unlink()
        run(empty, True, limited=True)
        assert output.read_bytes() == b""
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert [e["status"] for e in events if e["status"] >= 400] == [412, 403]
    if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1":
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("Verified HTTPS restore, stale ETag, mismatch, no-clobber and empty object passed")
