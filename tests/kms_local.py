"""Optional KMS HTTP integration. Only loopback endpoints and synthetic credentials."""
from pathlib import Path
from threading import Thread
import json
import os
import secrets
import subprocess
import sys
import tempfile

import boto3
from moto.server import create_backend_app
from werkzeug.serving import make_server
from provider_archive import ProviderArchive
from local_store import binary, test_certificate

region = "us-east-1"
with tempfile.TemporaryDirectory() as directory, make_server(
        "127.0.0.1", 0, create_backend_app("kms")) as server:
    root = Path(directory)
    endpoint = f"http://127.0.0.1:{server.server_port}"
    env = dict(PATH=os.environ["PATH"], HOME=directory, AWS_ENDPOINT_URL_KMS=endpoint,
               AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY=secrets.token_hex(32),
               AWS_DEFAULT_REGION=region, AWS_EC2_METADATA_DISABLED="true",
               AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "data"),
               CUTIE_SECURITY_FILE=str(root / "profile.json"), CUTIE_ACCESS_KEY="test",
               CUTIE_SECRET_KEY=secrets.token_hex(32), NO_PROXY="127.0.0.1")
    test_certificate(root / "cert", root / "private")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = boto3.client("kms", region_name=region, endpoint_url=endpoint,
                          aws_access_key_id="test", aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"])
    keys = [client.create_key()["KeyMetadata"]["Arn"] for _ in range(2)]
    wrapped = [str(root / name) for name in ("old", "new")]
    tool = [sys.executable, str(Path("tools/kms_key.py").resolve()), region]
    data = secrets.token_bytes(1024)
    obj = dict(Bucket="kms-local", Key="item")
    archive = None
    for n in range(2):
        cmd = [*tool, keys[n], wrapped[n], "fixture"]
        action = [*cmd, "--generate"] if not n else [
            *tool, keys[0], wrapped[0], "fixture", "--rewrap", keys[1], wrapped[1], "--require-key-change"]
        result = subprocess.run(action, env=env, check=True, stdout=subprocess.PIPE, timeout=15)
        assert result.stdout == b""
        profile = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                       hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
                       users=[], protected_buckets=[], db_key_command=cmd,
                       db_key_timeout_seconds=8)
        Path(env["CUTIE_SECURITY_FILE"]).write_text(json.dumps(profile))
        offline = root / "offline.json"
        offline.write_text(json.dumps({"db_key_command": cmd, "db_key_timeout_seconds": 8}))
        if n:
            assert archive is not None
            Path(wrapped[0]).unlink()
            archive.extract_version(root / "item")
            archive.check_bucket()
            archive.restore(root / "latest")
            archive.restore(root / "restored", earlier=True)
            env["CUTIE_DATA"] = str(root / "restored")
        proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE)
        try:
            line = proc.stdout.readline().decode()
            assert "HTTPS " in line
            url = "https://" + line.split("HTTPS ")[1].split()[0]
            s3 = boto3.client("s3", region_name=region, endpoint_url=url, verify=str(root / "cert"),
                              aws_access_key_id="test", aws_secret_access_key=env["CUTIE_SECRET_KEY"])
            if not n:
                s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
                version = s3.put_object(**obj, Body=data, ObjectLockLegalHoldStatus="ON")["VersionId"]
                s3.delete_object(**obj)
                archive = ProviderArchive(root, root / "data", dict(env, CUTIE_SECURITY_FILE=str(offline),
                                          CUTIE_RECOVERY_RESERVE_MIB="1"), resume=True)
                s3.put_object(**obj, Body=b"after checkpoint")
            else:
                versions = s3.list_object_versions(Bucket=obj["Bucket"])
                assert versions["DeleteMarkers"][0]["IsLatest"] and len(versions["Versions"]) == 1
            assert s3.get_object(**obj, VersionId=version)["Body"].read() == data
            assert s3.get_object_legal_hold(**obj, VersionId=version)["LegalHold"]["Status"] == "ON"
        finally:
            proc.terminate()
            proc.wait(timeout=12)
        if not n:
            archive.seal_version(obj, version, data)
            archive.seal_bucket(obj, version, 1)
            renewal = [*tool, keys[1], str(root / "renewal.wrapped"), "delivery"]
            subprocess.run([*renewal, "--generate"], env=env, check=True, capture_output=True, timeout=15)
            archive.rotate_delivery(renewal)
            archive.advance(root / "data")
            preflight = archive.provider_profile({k: v for k, v in env.items() if k.startswith("AWS_")})
            archive.verify_source(root / "data", provider=preflight)
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()
    archive.extract_version(root / "unavailable", refuse=True)
    archive.check_bucket(refuse=True)
    archive.verify_delivery(refuse=True)
    archive.verify_source(root / "data", refuse=True, provider=preflight)
    archive.restore(root / "offline", refuse=True)
    archive.restore(root / "expired", refuse=True, earlier=True)
    failure = subprocess.run([binary], env=env, check=False, capture_output=True, timeout=15)
    assert failure.returncode != 0 and b"HTTPS " not in failure.stdout
    print("Loopback KMS issue, rewrap, signed historical archive restore and outage refusal passed")
