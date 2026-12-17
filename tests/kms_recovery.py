"""Exercise the real KMS CLI and provider pipe with a loopback protocol fixture."""
from base64 import b64encode
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import release, secret, server

region = "us-east-1"
prefix = f"arn:aws:kms:{region}:111122223333:key/"
old = prefix + "mrk-" + "1" * 32
new = prefix + "mrk-" + "2" * 32
binding = {"cutie-store": "site-a"}
helper = [sys.executable, str(Path("tools/kms_key.py").resolve()), region]
raw = secrets.token_bytes(32)
wrapped = {key: b64encode(secrets.token_bytes(80)).decode() for key in (old, new)}


class KMS(BaseHTTPRequestHandler):
    # Opaque test handles only. No AWS authorization or KMS cryptography is simulated.
    def log_message(self, *args):
        pass

    def do_POST(self):
        op = self.headers["X-Amz-Target"].split(".")[-1]
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key = request.get("KeyId")
        status, response = 400, {"__type": "InvalidCiphertextException"}
        if op == "GenerateDataKeyWithoutPlaintext" and request == dict(
                KeyId=old, KeySpec="AES_256", EncryptionContext=binding):
            status, response = 200, dict(KeyId=old, CiphertextBlob=wrapped[old])
        elif op == "ReEncrypt" and request == dict(
                SourceKeyId=old, DestinationKeyId=new, CiphertextBlob=wrapped[old],
                SourceEncryptionContext=binding, DestinationEncryptionContext=binding):
            status, response = 200, dict(SourceKeyId=old, KeyId=new, CiphertextBlob=wrapped[new])
        elif op == "Decrypt" and key in wrapped and request == dict(
                KeyId=key, CiphertextBlob=wrapped[key], EncryptionContext=binding):
            if key in self.server.enabled:
                status, response = 200, dict(KeyId=key, Plaintext=b64encode(raw).decode())
            else:
                response = {"__type": "DisabledException"}
        body = json.dumps(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def local_kms(root):
    with HTTPServer(("127.0.0.1", 0), KMS) as kms:
        kms.enabled = {old}
        worker = threading.Thread(target=kms.serve_forever, daemon=True)
        worker.start()
        try:
            env = dict(HOME=str(root), PATH=os.defpath, AWS_ACCESS_KEY_ID="fixture",
                       AWS_SECRET_ACCESS_KEY=secrets.token_hex(32), AWS_EC2_METADATA_DISABLED="true",
                       AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                       AWS_ENDPOINT_URL_KMS=f"http://127.0.0.1:{kms.server_port}")
            with patch.dict(os.environ, env, clear=True):
                yield kms
        finally:
            kms.shutdown()
            worker.join()


def manage(*args):
    result = subprocess.run([*helper, *args], capture_output=True, timeout=15)
    assert result.returncode == 0 and not result.stdout and not result.stderr


def exercise(root, kms, hybrid):
    cert = root / "cert"
    test_certificate(cert, root / "private")
    first, second = root / "v1", root / "v2"
    profile = root / "profile.json"

    def configure(key, path, context="site-a"):
        profile.write_text(json.dumps(dict(
            certificate=str(cert), private_key=str(root / "private"), hybrid_only=hybrid,
            users=[], protected_buckets=[], db_key_command=[*helper, key, str(path), context])))

    manage(old, first, "site-a", "--generate")
    configure(old, first)
    source, copy = root / "source", root / "copy"
    obj = dict(Bucket="archive", Key="held")
    payload = secrets.token_bytes(65537)
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        (root / "audit").open("wb") as log,
        server(source, security=root, error_log=log) as (client, _),
    ):
        client.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        client.put_bucket_encryption(Bucket=obj["Bucket"], ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        version = client.put_object(**obj, Body=payload)["VersionId"]
        held = dict(**obj, VersionId=version)
        client.put_object_legal_hold(**held, LegalHold={"Status": "ON"})
        client.put_object(**obj, Body=b"latest")
        upload = client.create_multipart_upload(**obj, ServerSideEncryption="AES256", ChecksumAlgorithm="SHA256")
        session = dict(**obj, UploadId=upload["UploadId"])
        part = client.upload_part(**session, PartNumber=1, Body=payload, ChecksumAlgorithm="SHA256")

    shutil.copytree(source, copy)
    original = hashlib.sha256((source / "cutie.db").read_bytes()).digest()
    manage(old, first, "site-a", "--rewrap", new, second, "--require-key-change")
    assert b64encode(first.read_bytes()).decode() == wrapped[old]
    assert b64encode(second.read_bytes()).decode() == wrapped[new]
    original_profile = root / "original.json"
    shutil.copyfile(profile, original_profile)
    configure(new, second)
    kms.enabled = {old, new}
    verify_env = dict(os.environ, CUTIE_DATA=str(copy), CUTIE_SECURITY_FILE=str(profile),
                      CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    result = subprocess.run([release, "--verify-copy", source / "cutie.db", original_profile],
                            env=verify_env, capture_output=True, timeout=30)
    assert result.returncode == 0 and result.stdout == b"Logical copy verified\n"
    assert raw not in result.stderr and b64encode(raw) not in result.stderr
    # Different KMS identifiers and wrapped blobs still unwrap to the same DB key.
    refused = root / "rewrap-only"
    result = subprocess.run([release, "--rotate-key", source / "cutie.db", original_profile],
                            env=dict(verify_env, CUTIE_DATA=str(refused)), capture_output=True, timeout=30, check=False)
    assert result.returncode and b"different database key" in result.stderr
    assert not (refused / "cutie.encrypting").exists() and not (refused / "cutie.db").exists()
    assert raw not in result.stderr and b64encode(raw) not in result.stderr
    # Rotate from a provider-backed key and verify a full restore without that provider.
    replacement = root / "replacement"
    new_file = root / "replacement.key"
    new_file.write_bytes(secrets.token_bytes(32))
    local = root / "replacement.json"
    local.write_text(json.dumps({"db_key_file": str(new_file)}))
    offline = dict(verify_env, CUTIE_DATA=str(replacement), CUTIE_SECURITY_FILE=str(local))
    result = subprocess.run([release, "--rotate-key", source / "cutie.db", original_profile],
                            env=offline, capture_output=True, timeout=30, check=True)
    status, receipt = map(json.loads, result.stdout.splitlines())
    assert status["verified"] and status["pending_uploads"] == 1
    assert receipt["snapshot_sha256"] == hashlib.sha256((replacement / "cutie.db").read_bytes()).hexdigest()
    renewed = root / "renewed"
    for action in ("--rotate-body-keys", "--verify-body-rotation"):
        subprocess.run([release, action, source / "cutie.db", original_profile],
                       env=dict(offline, CUTIE_DATA=str(renewed)), capture_output=True, timeout=30, check=True)
    report = subprocess.check_output([release, "--check-encryption", obj["Bucket"], "--require-explicit-uploads"],
                                     env=dict(offline, CUTIE_DATA=str(renewed)), timeout=30)
    inspection = json.loads(report)
    assert inspection["authenticated_readback"] and inspection["pending_parts"] == 1
    print("Provider recovered explicit bucket rule and authenticated multipart initiation")
    kms.enabled = set()
    isolated = root / "local"
    isolated.mkdir()
    config = json.loads(profile.read_text())
    del config["db_key_command"]
    config["db_key_file"] = str(new_file)
    (isolated / "profile.json").write_text(json.dumps(config))
    shutil.copyfile(cert, isolated / "cert")
    with server(renewed, security=isolated, error_log=subprocess.DEVNULL) as (client, _):
        history = client.get_object(**held)
        assert history["ServerSideEncryption"] == "AES256" and history["Body"].read() == payload
        assert client.get_part(**session, PartNumber=1)["Body"].read() == payload
        assert client.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
    print("KMS to local body key rotation and provider-free GetPart passed")
    restored = root / "independent"
    subprocess.run([release, "--restore-snapshot", replacement / "cutie.db", receipt["snapshot_sha256"]],
                   env=dict(offline, CUTIE_DATA=str(restored)), check=True, capture_output=True, timeout=30)
    assert hashlib.sha256((restored / "cutie.db").read_bytes()).hexdigest() == receipt["snapshot_sha256"]
    kms.enabled = {old, new}
    live = root / "snap-source"
    shutil.copytree(copy, live)
    with (root / "audit").open("ab") as log, server(live, security=root, error_log=log) as (client, _):
        snap = [release, "--snapshot", live / "cutie.db", original_profile]
        client.create_bucket(Bucket="delivery")
        queue = dict(Id="rotate",QueueArn="arn:cutie:sqs:local:000000000000:delivery",Events=["s3:ObjectCreated:*"])
        client.put_bucket_notification_configuration(Bucket=obj["Bucket"],NotificationConfiguration={"QueueConfigurations":[queue]})
        initial = root / "generation-1"
        first_report = subprocess.check_output(snap, env=dict(verify_env, CUTIE_DATA=str(initial)), timeout=45)
        previous = json.loads(first_report.splitlines()[-1])["snapshot_sha256"]
        client.put_object(**obj, Body=b"DR")
        client.put_object(**obj, Body=b"latest")
        updated = root / "generation-2"
        report = subprocess.check_output([*snap, initial / "cutie.db", previous],
                env=dict(verify_env, CUTIE_DATA=str(updated)), timeout=45)
        expected = json.loads(report.splitlines()[-1])["snapshot_sha256"]
        assert previous != expected
    kms.enabled = {new}
    with (root / "audit").open("ab") as log, server(updated, security=root, snapshot=expected, error_log=log) as (client, _):
        assert client.get_object(**held)["Body"].read() == payload
        assert client.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        assert client.list_parts(**session)["Parts"][0]["ChecksumSHA256"] == part["ChecksumSHA256"]
        entries = client.list_objects_v2(Bucket="delivery")["Contents"]
        assert len(entries) == 3
        notice = json.loads(client.get_object(Bucket="delivery",Key=entries[2]["Key"])["Body"].read())
        assert notice["Records"][0]["s3"]["object"]["key"] == obj["Key"]
    scan = subprocess.run([release, "--check-all"], env=verify_env, capture_output=True, timeout=15)
    assert scan.returncode == 0
    assert json.loads(scan.stdout) == dict(verified=True, buckets=1, failed_buckets=0,
                                           pending_uploads=1, sealed_live_v1=1, sealed_history_v1=2, explicit_aes256_buckets=1,
                                           sealed_parts_v1=1, verified_bytes=2*len(payload) + 12)
    for key, path, context in [(old, first, "site-a"), (new, second, "wrong"), (new, first, "site-a")]:
        configure(key, path, context)
        env = dict(os.environ, CUTIE_DATA=str(copy), CUTIE_SECURITY_FILE=str(profile),
                   CUTIE_BIND="127.0.0.1:0", CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
        failed = subprocess.run([release], env=env, capture_output=True, timeout=15)
        assert failed.returncode and not failed.stdout and b"provider failed" in failed.stderr
        assert raw not in failed.stderr and hashlib.sha256((copy / "cutie.db").read_bytes()).digest() == original

    for store, key, path in [(copy, new, second), (source, old, first)]:
        kms.enabled = {key}
        configure(key, path)
        with (root / "audit").open("ab") as log, server(store, security=root, error_log=log) as (client, _):
            assert client.get_object(**obj)["Body"].read() == b"latest"
            assert client.get_object(**held)["Body"].read() == payload
            assert client.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
            try:
                client.delete_object(**held, BypassGovernanceRetention=True)
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
            else:
                raise AssertionError("restored legal hold lost")
            assert client.list_parts(**session)["Parts"][0]["ChecksumSHA256"] == part["ChecksumSHA256"]
            if store == copy:
                manifest = dict(Parts=[dict(PartNumber=1, ETag=part["ETag"],
                                           ChecksumSHA256=part["ChecksumSHA256"])])
                client.complete_multipart_upload(**session, MultipartUpload=manifest)
                assert client.get_object(**obj)["Body"].read() == payload
                assert client.get_object(**held)["Body"].read() == payload
    audit = (root / "audit").read_bytes()
    assert raw not in audit and b64encode(raw) not in audit
    events = [json.loads(line) for line in audit.splitlines() if line.startswith(b"{")]
    assert [event["status"] for event in events if event["status"] >= 400] == [403, 403]
    if hybrid:
        assert all(event["tls_group"] == "X25519MLKEM768" for event in events)


hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
with tempfile.TemporaryDirectory() as folder, local_kms(Path(folder)) as fixture:
    exercise(Path(folder), fixture, hybrid)
print("Loopback KMS rewrap, restore, legal hold, pending upload and rollback passed")
