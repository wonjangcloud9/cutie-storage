"""Private HTTPS, encrypted storage, authorization, retention and key rollover."""
from contextlib import contextmanager
from base64 import b64encode
import ssl
from urllib.request import Request, urlopen
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import socket
import shutil
import runpy
import sys
import subprocess
import tempfile
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, SSLError, ConnectionClosedError
from botocore.stub import Stubber
from local_store import start, binary, test_certificate


def denied(operation, code=403, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == code, exc
    else:
        raise AssertionError(operation.__name__)


def sdk(url, key, secret):
    return boto3.client("s3", endpoint_url=url, verify=str(cert), region_name="us-east-1",
                        aws_access_key_id=key, aws_secret_access_key=secret,
                        config=Config(signature_version="s3v4", retries={"max_attempts": 0}))


@contextmanager
def secure():
    config.write_text(json.dumps(profile))
    with log.open("a") as errors:
        proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=errors, text=True)
        try:
            line = proc.stdout.readline()
            assert "HTTPS " in line, log.read_text()[-600:]
            yield "https://" + line.split("HTTPS ")[1].split()[0]
        finally:
            proc.terminate()
            proc.wait(timeout=12)


def reject_start(settings):
    result = subprocess.run([binary], env=settings, capture_output=True, timeout=8)
    assert result.returncode != 0 and b"HTTP" not in result.stdout
    return result.stderr


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert, private, keyfile, config, log = [root / n for n in ("cert", "private", "key", "profile", "audit")]
    test_certificate(cert, private)
    key = secrets.token_bytes(32)
    keyfile.write_bytes(key)
    admin = secrets.token_hex(32)
    data = root / "encrypted"
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(data), CUTIE_SECURITY_FILE=str(config),
               CUTIE_ACCESS_KEY="admin", CUTIE_SECRET_KEY=admin)
    users = []
    for role in ["reader", "writer"]:
        path = root / role
        path.write_text(secrets.token_hex(32))
        users.append(dict(name=role, access_key=role, secret_file=str(path), buckets=["archive"], role=role))
    peer = root / "peer"
    peer.write_text(secrets.token_hex(32))
    users.append(dict(name="peer", access_key="peer", secret_file=str(peer), buckets=["archive"], role="writer"))
    profile = dict(certificate=str(cert), private_key=str(private), hybrid_only=False,
                   db_key_file=str(keyfile), users=users, protected_buckets=["archive"])
    obj = dict(Bucket="archive", Key="private-key-name")
    payload = b"private-payload-marker" * 64
    correct = {"ExpectedBucketOwner": "012345678901"}
    wrong = {"ExpectedBucketOwner": "012345678902"}
    with secure() as url:
        owner = sdk(url, "admin", admin)
        owner.create_bucket(Bucket="archive")
        denied(owner.head_bucket, Bucket="archive", **correct)
    config.write_text(json.dumps(dict(profile, bucket_owner_id="01234567890x")))
    reject_start(env)
    profile["bucket_owner_id"] = correct["ExpectedBucketOwner"]
    with secure() as url:
        owner = sdk(url, "admin", admin)
        reader = sdk(url, "reader", (root / "reader").read_text())
        writer = sdk(url, "writer", (root / "writer").read_text())
        owner.head_bucket(Bucket="archive", **correct)
        denied(owner.head_bucket, Bucket="archive", **wrong)
        denied(owner.create_bucket, code=501, Bucket="retention", ACL="private")
        denied(owner.create_bucket, code=501, Bucket="retention", GrantRead='id="reader"')
        denied(owner.head_bucket, code=404, Bucket="retention")
        owner.create_bucket(Bucket="retention", ObjectLockEnabledForBucket=True)
        protected = dict(Bucket="retention", Key="snapshot")
        held = dict(**protected, VersionId=owner.put_object(**protected, Body=payload, ObjectLockLegalHoldStatus="ON")["VersionId"])
        owner.delete_object(**protected)
        owner.create_bucket(Bucket="restricted")
        locked = dict(Bucket="restricted", Key="preserve")
        denied(owner.delete_bucket, Bucket="restricted", **wrong)
        owner.put_object(**locked, Body=payload, **correct)
        denied(owner.put_object, **locked, Body=b"replace", **wrong)
        denied(owner.delete_object, **locked, **wrong)
        assert owner.get_object(**locked, **correct)["Body"].read() == payload
        owner.delete_object(**locked, **correct)
        denied(owner.put_object, code=404, **locked, Body=payload, ObjectLockLegalHoldStatus="ON")
        denied(owner.create_multipart_upload, code=404, **locked, ObjectLockLegalHoldStatus="ON")
        denied(owner.head_object, code=404, **locked)
        assert not owner.list_multipart_uploads(Bucket="restricted").get("Uploads")
        denied(reader.list_buckets)
        denied(writer.list_objects_v2, Bucket="restricted")
        denied(reader.list_objects, Bucket="restricted")
        denied(writer.get_bucket_location, Bucket="restricted")
        denied(reader.get_bucket_location, Bucket="archive", **wrong)
        assert reader.get_bucket_location(Bucket="archive", **correct).get("LocationConstraint") is None
        assert not reader.list_objects(Bucket="archive", **correct)["IsTruncated"]
        denied(reader.put_object, **obj, Body=payload, IfNoneMatch="*")
        writer.put_object(**obj, Body=payload, IfNoneMatch="*")
        owner.put_bucket_versioning(Bucket="archive", VersioningConfiguration={"Status": "Enabled"})
        denied(reader.get_object, **obj, VersionId="null")
        denied(writer.head_object, **obj, VersionId="null")
        denied(writer.list_object_versions, Bucket="archive")
        denied(writer.put_object_lock_configuration, Bucket="archive", ObjectLockConfiguration={"ObjectLockEnabled": "Enabled"})
        denied(owner.delete_object, **obj, VersionId="null")
        assert reader.get_object(**obj)["Body"].read() == payload
        denied(owner.delete_object, **obj)
        denied(owner.put_object, **obj, Body=b"replace")
        denied(owner.put_object, code=412, **obj, Body=b"replace", IfNoneMatch="*")
        session = dict(**obj, UploadId=writer.create_multipart_upload(**obj)["UploadId"])
        part = writer.upload_part(**session, Body=payload, PartNumber=1)
        upload = dict(**session, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
        subprocess.run(["node", "tests/js/security.mjs"], check=True, timeout=30, text=True,
                       env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert)),
                       input=json.dumps(dict(endpoint=url, reader=(root / "reader").read_text(),
                                             writer=(root / "writer").read_text(), peer=peer.read_text(),
                                             session=session, part=upload["MultipartUpload"]["Parts"][0])))
        denied(writer.complete_multipart_upload, **upload)
        denied(writer.complete_multipart_upload, code=412, **upload, IfNoneMatch="*")
        subprocess.run([sys.executable, "tools/pending_uploads.py", "archive", "--ca", cert,
                        "--port", str(urlsplit(url).port), "--idle-days", "1"], env=env, check=True,
                       stdout=subprocess.PIPE)
        assert owner.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
        fresh = dict(Bucket="archive", Key="new")
        pending = dict(**fresh, UploadId=writer.create_multipart_upload(**fresh)["UploadId"])
        denied(writer.upload_part, **pending, Body=payload, PartNumber=1, **wrong)
        sent = writer.upload_part(**pending, Body=payload, PartNumber=1, **correct)
        denied(writer.abort_multipart_upload, **pending, **wrong)
        denied(writer.complete_multipart_upload, **pending, IfNoneMatch="*", **wrong,
               MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": sent["ETag"]}]})
        writer.complete_multipart_upload(**pending, IfNoneMatch="*", **correct, MultipartUpload={
            "Parts": [{"PartNumber": 1, "ETag": sent["ETag"]}]})
        assert reader.get_object(**fresh, Range="bytes=1-8")["Body"].read() == payload[1:9]
        for file in data.glob("cutie.db*"):
            raw = file.read_bytes()
            assert payload not in raw and obj["Key"].encode() not in raw
    assert not (data / "cutie.db").read_bytes().startswith(b"SQLite format 3")
    audit = log.read_text()
    assert not any(v in audit for v in (admin, obj["Key"], "X-Amz-Signature", "Authorization"))
    events = [json.loads(line) for line in audit.splitlines() if line.startswith("{")]
    completions = [e for e in events if (e["request"] or {}).get("operation") == "CompleteMultipartUpload"]
    success, = [e for e in completions if e["status"] == 200]
    assert success["result"]["checkpoint_deferred"] is False
    phases = success["result"]["multipart_ms"]
    assert set(phases) == {"queue", "validation", "allocation", "assembly", "index", "history", "cleanup", "commit", "total"}
    assert all(isinstance(t, int) and t >= 0 for t in phases.values())
    assert 0 <= phases["total"] - sum(v for k, v in phases.items() if k != "total") < 8
    assert all("result" not in e for e in completions if e["status"] != 200)
    assert any(e["status"] == 403 and (e["request"] or {}).get("actor") == "reader" for e in events)
    assert any(e["status"] == 200 and (e["request"] or {}).get("actor") == "writer" for e in events)
    keyfile.write_bytes(secrets.token_bytes(32))
    reject_start(env)
    keyfile.write_bytes(key)
    reject_start({k: v for k, v in env.items() if k != "CUTIE_SECURITY_FILE"})
    print("HTTPS, SQLCipher, policy and audit passed")
    # Exercise process failures before opening a database or accepting requests.
    invalid = dict(profile)
    del invalid["db_key_file"]
    invalid["db_key_timeout_seconds"] = 1
    failed_dir = root / "must-not-exist"
    test_env = dict(env, CUTIE_DATA=str(failed_dir))
    for body, expected in [
        ("print('too short')", b"provider failed"),
        ("os.write(1, b'X' * 33); time.sleep(60)", b"provider failed"),
        ("os.write(1, b'X' * 32); sys.exit(1)", b"provider failed"),
        ("os.write(1, b'X' * 32); os.close(1); time.sleep(60)", b"timed out"),
        ("time.sleep(60)", b"timed out"),
    ]:
        script = ("import os, time, sys; os.write(2, b'private-provider-error'); " + body)
        invalid["db_key_command"] = [sys.executable, "-c", script]
        config.write_text(json.dumps(invalid))
        error = reject_start(test_env)
        assert expected in error and b"private-provider-error" not in error
        assert not failed_dir.exists()
    config.write_text(json.dumps(profile))
    print("Bounded provider output, failed exit and timeout checks passed")
    # Restore a cold copy, revoke the old credential and unwrap the key externally.
    restored = root / "restored"
    shutil.copytree(data, restored)
    env["CUTIE_DATA"] = str(restored)
    users[1]["access_key"] = "writer-v2"
    (root / "writer").write_text(secrets.token_hex(32))
    old = (root / "reader").read_text()
    (root / "reader").write_text(secrets.token_hex(32))
    del profile["db_key_file"]
    wrapped = root / "wrapped"
    rsa = root / "wrapping.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-out", rsa,
                    "-pkeyopt", "rsa_keygen_bits:2048"], check=True, stderr=subprocess.PIPE)
    oaep = ["-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
            "-pkeyopt", "rsa_mgf1_md:sha256"]
    subprocess.run(["openssl", "pkeyutl", "-encrypt", "-inkey", rsa, "-out", wrapped, *oaep],
                   input=key, check=True)
    profile["db_key_command"] = [shutil.which("openssl"), "pkeyutl", "-decrypt", "-inkey",
                                 str(rsa), "-in", str(wrapped), *oaep]
    with secure() as url:
        token = b64encode(f"admin:{admin}".encode()).decode()
        request = Request(url + "/_cutie/", headers={"Authorization": "Basic " + token})
        with urlopen(request, context=ssl.create_default_context(cafile=cert), timeout=5) as page:
            html = page.read().decode()
            assert "Database file <b>" in html and "Database file <b>Unavailable" not in html
            assert "Lock enabled</small></td><td>1</td><td>1.4 KiB</td><td>1</td><td>0</td><td>0</td><td>0</td><td>1</td>" in html
        restored_owner = sdk(url, "admin", admin)
        assert restored_owner.get_object(**held)["Body"].read() == payload
        denied(restored_owner.delete_object, **held)
        resumed = sdk(url, "writer-v2", (root / "writer").read_text())
        assert resumed.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
        resumed.abort_multipart_upload(**session)
        denied(sdk(url, "reader", old).get_object, **obj)
        rotated = sdk(url, "reader", (root / "reader").read_text())
        assert rotated.get_object(**obj)["Body"].read() == payload
    def js_boundary(url):
        def probe(*flags, ca=cert):
            run = subprocess.run(["node", "tools/check_tls.mjs", url, ca, *flags],
                                 capture_output=True, text=True, timeout=12)
            report = json.loads(run.stdout)
            assert run.returncode == (0 if report["ok"] else 1), report
            return report

        strict = profile["hybrid_only"]
        classical = probe("--classical")
        assert classical["ok"] == (not strict), classical
        if strict:
            error = classical["error"]
            assert error.endswith("ALERT_HANDSHAKE_FAILURE") or error in ("EPROTO", "ECONNRESET"), classical
        hybrid = probe("--hybrid")
        if hybrid.get("error") == "ERR_CRYPTO_OPERATION_FAILED" and not os.getenv("CI"):
            print("Node cannot configure X25519MLKEM768", hybrid)
            if strict:
                return
        else:
            assert hybrid["ok"] and hybrid["protocol"] == "TLSv1.3", hybrid
        assert probe()["ok"]
        untrusted = probe(ca=wrong_ca)
        assert not untrusted["ok"] and untrusted["error"] in (
            "DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "CERT_SIGNATURE_FAILURE"), untrusted
        subprocess.run(["node", "tests/js/hybrid.mjs"], check=True, timeout=90, text=True,
                       env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert)),
                       input=json.dumps(dict(endpoint=url, secretAccessKey=admin,
                                             hybridOnly=profile["hybrid_only"])))

    def python_boundary(client):
        # Exercise the pinned SDK's managed transfer defaults, including ranged GETs.
        target = dict(Bucket="python-hybrid", Key="archive")
        size = 32 * 1024 * 1024
        content = secrets.token_bytes(size + 123)
        begin = log.stat().st_size
        client.create_bucket(Bucket=target["Bucket"])
        saved = client.put_object(**target, Body=content[:size], ChecksumAlgorithm="SHA256")
        assert saved["ChecksumSHA256"] == b64encode(hashlib.sha256(content[:size]).digest()).decode()
        try:
            client.put_object(**target, Body=content[:size + 1], ChecksumAlgorithm="SHA256")
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "EntityTooLarge", exc
        else:
            raise AssertionError("oversize hybrid PUT succeeded")
        assert client.get_object(**target)["Body"].read() == content[:size]
        client.upload_fileobj(io.BytesIO(content), target["Bucket"], target["Key"],
                              ExtraArgs={"ChecksumAlgorithm": "SHA256"})
        head = client.head_object(**target, ChecksumMode="ENABLED")
        chunk = 8 * 1024 * 1024
        hashes = b"".join(hashlib.sha256(content[i:i + chunk]).digest()
                          for i in range(0, len(content), chunk))
        composite = b64encode(hashlib.sha256(hashes).digest()).decode() + "-5"
        assert head["ChecksumType"] == "COMPOSITE" and head["ChecksumSHA256"] == composite
        with tempfile.TemporaryFile(dir=root) as downloaded:
            client.download_fileobj(target["Bucket"], target["Key"], downloaded)
            downloaded.flush()
            downloaded.seek(0)
            assert downloaded.read() == content
        assert not client.list_multipart_uploads(Bucket=target["Bucket"]).get("Uploads")
        client.delete_object(**target)
        client.delete_bucket(Bucket=target["Bucket"])
        records = [json.loads(line) for line in log.read_bytes()[begin:].splitlines()
                   if line.startswith(b"{")]
        assert records and all(row["tls_group"] == "X25519MLKEM768" for row in records)
        assert sum(row["request"]["operation"] == "UploadPart" for row in records) == 5
        assert sum(row["status"] == 206 for row in records) == 5
        print("Hybrid-only boto3 32 MiB PUT, oversize refusal, 5 parts and 5 ranges passed",
              len(records), "X25519MLKEM768 audit events", ssl.OPENSSL_VERSION)

    wrong_ca = root / "wrong-ca"
    test_certificate(wrong_ca, root / "wrong-private")
    with secure() as url:
        js_boundary(url)
        start_offset = log.stat().st_size
        classic = subprocess.run(["openssl", "s_client", "-quiet", "-connect", urlsplit(url).netloc,
                                  "-tls1_3", "-groups", "X25519", "-CAfile", cert,
                                  "-verify_return_error", "-verify_ip", "127.0.0.1"],
                                 input=b"GET /_cutie/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                                 capture_output=True, timeout=10)
        assert classic.stdout.startswith(b"HTTP/1.1 401"), classic.stderr
        rows = [json.loads(line) for line in log.read_bytes()[start_offset:].splitlines()
                if line.startswith(b"{")]
        assert len(rows) == 1 and rows[0]["tls_group"] == "X25519", rows
    profile["hybrid_only"] = True
    with secure() as url:
        def handshake(group):
            return subprocess.run(["openssl", "s_client", "-connect", urlsplit(url).netloc,
                                   "-tls1_3", "-groups", group, "-CAfile", cert, "-verify_return_error"],
                                  input=b"", capture_output=True, timeout=10)
        assert handshake("X25519").returncode != 0
        hybrid_client = sdk(url, "admin", admin)
        try:
            reply = hybrid_client.get_bucket_versioning(Bucket="archive")
        except (SSLError, ConnectionClosedError):
            if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1" or ssl.OPENSSL_VERSION_INFO >= (3, 5):
                raise
            print("Hybrid-only TLS unavailable to this Python runtime", ssl.OPENSSL_VERSION)
        else:
            assert reply["Status"] == "Enabled"
            python_boundary(hybrid_client)
        js_boundary(url)
        groups = subprocess.run(["openssl", "list", "-tls-groups"], capture_output=True)
        if b"x25519mlkem768" in groups.stdout.lower():
            pq = handshake("X25519MLKEM768")
            assert pq.returncode == 0, pq.stderr
            print("X25519MLKEM768 handshake passed")
    profile["hybrid_only"] = False
    config.write_text(json.dumps(profile))
    plain = root / "plain"
    with start(plain) as (client, _, _):
        client.create_bucket(Bucket=obj["Bucket"])
        denied(client.put_object, **obj, Body=payload, **correct)
        client.put_object(**obj, Body=payload)
        client.create_bucket(Bucket="retention", ObjectLockEnabledForBucket=True)
        held = dict(**protected, VersionId=client.put_object(**protected, Body=payload, ObjectLockLegalHoldStatus="ON")["VersionId"])
        client.delete_object(**protected)
        legacy = dict(**obj, UploadId=client.create_multipart_upload(**obj)["UploadId"])
    env["CUTIE_DATA"] = str(root / "converted")
    command = [binary, "--encrypt-copy", plain / "cutie.db"]
    subprocess.run(command, env=env, check=True)
    assert subprocess.run(command, env=env, capture_output=True).returncode != 0
    with secure() as url:
        owner = sdk(url, "admin", admin)
        assert owner.get_object(**obj)["Body"].read() == payload
        assert owner.get_object(**held)["Body"].read() == payload
        denied(owner.delete_object, **held, BypassGovernanceRetention=True)
        denied(owner.get_object, **protected, code=404)
        denied(sdk(url, "writer-v2", (root / "writer").read_text()).list_parts, code=404, **legacy)
        sdk(url, "admin", admin).abort_multipart_upload(**legacy)
    print("Restore, external key, key rotation and encrypted migration passed")
    # Re-encrypt the copy without changing the previous database or profile.
    previous_config = root / "previous.json"
    previous_config.write_text(config.read_text())
    next_key = root / "next-key"
    next_key.write_bytes(secrets.token_bytes(32))
    del profile["db_key_command"]
    profile["db_key_file"] = str(next_key)
    config.write_text(json.dumps(profile))
    env["CUTIE_DATA"] = str(root / "rekeyed")
    subprocess.run([binary, "--encrypt-copy", root / "converted" / "cutie.db", previous_config],
                   env=env, check=True)
    with secure() as url:
        owner = sdk(url, "admin", admin)
        assert owner.get_object(**obj)["Body"].read() == payload
        assert owner.get_object(**held)["Body"].read() == payload
        denied(owner.delete_object, **held, BypassGovernanceRetention=True)
        denied(owner.get_object, **protected, code=404)
    reject_start(dict(env, CUTIE_SECURITY_FILE=str(previous_config)))
    events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    writer_keys = {e["request"]["access_key_sha256"] for e in events
                   if (e["request"] or {}).get("actor") == "writer" and e["status"] == 200}
    assert writer_keys == {hashlib.sha256(key_id).hexdigest() for key_id in (b"writer", b"writer-v2")}
    print("Database key rotation and writer credential audit passed")
    kms = boto3.client("kms", region_name="us-east-1", aws_access_key_id="test",
                       aws_secret_access_key=secrets.token_hex(32))
    with Stubber(kms) as stub:
        stub.add_response("decrypt", {"Plaintext": key}, {
            "KeyId": "alias/cutie", "CiphertextBlob": b"wrapped",
            "EncryptionContext": {"cutie-store": "test"}})
        helper = runpy.run_path("tools/kms_key.py")
        unwrap = helper["unwrap"]
        assert unwrap(kms, "alias/cutie", b"wrapped", "test") == key
        wrapped, rotated = root / "kms-original", root / "kms-next"
        binding = {"cutie-store": "test"}
        stub.add_response("generate_data_key_without_plaintext", {"CiphertextBlob": b"wrapped"},
                          {"KeyId": "alias/cutie", "KeySpec": "AES_256", "EncryptionContext": binding})
        helper["protect"](kms, "alias/cutie", wrapped, "test")
        assert wrapped.stat().st_mode & 0o077 == 0
        params = {"SourceKeyId": "alias/cutie", "DestinationKeyId": "alias/new",
                  "SourceEncryptionContext": binding, "DestinationEncryptionContext": binding,
                  "CiphertextBlob": b"wrapped"}
        for blob in (b"rotated", b"replacement"):
            stub.add_response("re_encrypt", {"CiphertextBlob": blob}, params)
            try:
                helper["protect"](kms, "alias/cutie", wrapped, "test", ("alias/new", rotated))
                assert blob == b"rotated"
            except FileExistsError:
                assert blob == b"replacement"
        assert wrapped.read_bytes() == b"wrapped" and rotated.read_bytes() == b"rotated"
        stub.add_client_error("re_encrypt", "InvalidCiphertextException", expected_params=params)
        failed = root / "kms-failed"
        try:
            helper["protect"](kms, "alias/cutie", wrapped, "test", ("alias/new", failed))
            raise AssertionError("KMS error ignored")
        except ClientError as error:
            assert error.response["Error"]["Code"] == "InvalidCiphertextException"
        assert not failed.exists()
        arn = "arn:aws:kms:us-east-1:111122223333:key/mrk-" + "a" * 32
        replica = arn.replace("us-east-1", "us-west-2")
        other = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        for identities in ({}, {"SourceKeyId": arn, "KeyId": arn},
                           {"SourceKeyId": arn, "KeyId": replica},
                           {"SourceKeyId": arn, "KeyId": "alias/new"}):
            stub.add_response("re_encrypt", dict(identities, CiphertextBlob=b"refused"), params)
            try:
                helper["protect"](kms, "alias/cutie", wrapped, "test", ("alias/new", failed),
                                  require_key_change=True)
            except ValueError:
                assert not failed.exists()
            else:
                raise AssertionError("accepted unverified key change")
        stub.add_response("re_encrypt", dict(SourceKeyId=arn, KeyId=other, CiphertextBlob=b"confirmed"), params)
        confirmed = root / "kms-confirmed"
        helper["protect"](kms, "alias/cutie", wrapped, "test", ("alias/new", confirmed),
                          require_key_change=True)
        assert confirmed.read_bytes() == b"confirmed"
        stub.add_response("decrypt", {"Plaintext": key, "KeyId": other},
                          {"KeyId": arn, "CiphertextBlob": b"wrapped", "EncryptionContext": binding})
        try:
            unwrap(kms, arn, b"wrapped", "test")
        except ValueError:
            pass
        else:
            raise AssertionError("accepted unexpected KMS key ARN")
        stub.assert_no_pending_responses()
    print("KMS generate, rewrap, refusal and decrypt contracts passed with a stub")
    if os.name == "posix":
        with tempfile.TemporaryDirectory(dir="/tmp") as audit_dir:
            sock_path = Path(audit_dir) / "events"
            profile["audit_socket"] = str(sock_path)
            config.write_text(json.dumps(profile))
            reject_start(env)
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as collector:
                collector.settimeout(3)
                collector.bind(str(sock_path))
                with secure() as url:
                    assert json.loads(collector.recv(8192))["event"] == "audit_start"
                    client = sdk(url, "admin", admin)
                    assert client.get_object(**obj)["Body"].read() == payload
                    before, after = [json.loads(collector.recv(8192)) for _ in range(2)]
                    assert before["id"] == after["id"]
                    assert before["tls_group"] and before["tls_group"] == after["tls_group"]
                    assert before["event"] == "s3_authenticated"
                    assert before["request"]["operation"] == "GetObject"
                    assert after["status"] == 200
                    assert obj["Key"] not in json.dumps([before, after])
                    collector.close()
                    sock_path.unlink()
                    probe = dict(Bucket=obj["Bucket"], Key="audit-outage")
                    denied(client.put_object, code=503, **probe, IfNoneMatch="*", Body=payload)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as restarted:
                        restarted.settimeout(3)
                        restarted.bind(str(sock_path))
                        denied(client.get_object, code=404, **probe)
                        assert json.loads(restarted.recv(8192))["event"] == "s3_authenticated"
                        assert json.loads(restarted.recv(8192))["status"] == 404
                        client.put_object(**probe, IfNoneMatch="*", Body=payload)
                        assert json.loads(restarted.recv(8192))["event"] == "s3_authenticated"
                        assert json.loads(restarted.recv(8192))["status"] == 200
        print("Audit collector, rejected write during outage and live reconnect passed")
        with tempfile.TemporaryDirectory(dir="/tmp") as audit_dir:
            sock_path = Path(audit_dir) / "journal.sock"
            profile["audit_socket"] = str(sock_path)
            journal = root / "audit.journal"
            mac_key = root / "audit.key"
            mac_key.write_bytes(secrets.token_bytes(32))
            mac_key.chmod(0o600)
            verify = [sys.executable, "tools/audit_log.py", journal, "--key-file", mac_key]
            import time
            import select
            anchor = []
            for cycle in range(2):
                collector = subprocess.Popen([*verify, *anchor, "--socket", sock_path],
                                             stdout=subprocess.PIPE, text=True)
                try:
                    assert select.select([collector.stdout], [], [], 5)[0]
                    assert collector.stdout.readline().strip() == "ready"
                    with secure() as url:
                        administrator = sdk(url, "admin", admin)
                        denied(administrator.delete_object, **held, BypassGovernanceRetention=True)
                    for _ in range(100):
                        if len(journal.read_bytes().splitlines()) == (cycle+1)*3:
                            break
                        time.sleep(0.02)
                finally:
                    collector.terminate()
                    tips = collector.communicate(timeout=5)[0].splitlines()
                assert collector.returncode == 0 and len(tips) == 3
                anchor = ["--anchor", tips[-1]]
                assert subprocess.check_output(verify + anchor, text=True).strip() == tips[-1]
            lines = journal.read_bytes().splitlines(keepends=True)
            assert len(lines) == 6 and b'"status":403' in lines[-1]
            assert obj["Key"].encode() not in b"".join(lines)
            for altered in (lines[:-1], lines[1:], lines[::-1],
                            lines[:-1] + [lines[-1].replace(b"403", b"200")]):
                journal.write_bytes(b"".join(altered))
                assert subprocess.run(verify + anchor, capture_output=True).returncode != 0
            journal.write_bytes(b"".join(lines))
            mac_key.write_bytes(secrets.token_bytes(32))
            assert subprocess.run(verify, capture_output=True).returncode != 0
        print("Audit journal restart, changed records, wrong key and truncation checks passed")
        with tempfile.TemporaryDirectory(dir="/tmp") as audit_dir:
            from concurrent.futures import ThreadPoolExecutor
            sock_path = Path(audit_dir) / "receipt.sock"
            profile["audit_socket"] = str(sock_path)
            profile["audit_ack_timeout_ms"] = 1000
            config.write_text(json.dumps(dict(profile, audit_ack_timeout_ms=0)))
            assert b"audit_ack_timeout_ms" in reject_start(env)
            config.write_text(json.dumps({k: v for k, v in profile.items() if k != "audit_socket"}))
            assert b"audit_ack_timeout_ms" in reject_start(env)
            journal = root / "receipts.journal"
            verify = [sys.executable, "tools/audit_log.py", journal, "--key-file", mac_key]
            collect = [*verify, "--socket", sock_path, "--ack"]
            proc = subprocess.Popen(collect, stdout=subprocess.PIPE, text=True)
            try:
                assert select.select([proc.stdout], [], [], 5)[0]
                assert proc.stdout.readline().strip() == "ready"
                with secure() as url:
                    client = sdk(url, "admin", admin)
                    assert client.get_object(**obj)["Body"].read() == payload
                    denied(client.delete_object, **held)
                    assert len(journal.read_bytes().splitlines()) == 5
            finally:
                proc.terminate()
                tips = proc.communicate(timeout=5)[0].splitlines()
            assert proc.returncode == 0 and len(tips) == 5
            result = json.loads(subprocess.check_output([*verify, "--reconcile", "--anchor", tips[-1]]))
            assert result["matched"] == 2 and result["missing_responses"] == 0
            assert result["matched_successes"] == 1 and sum(result["tls_groups"].values()) == 2
            if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1":
                strict = json.loads(subprocess.check_output(
                    [*verify, "--reconcile", "--anchor", tips[-1], "--require-hybrid"]))
                assert strict["hybrid_passed"] and strict["tls_groups"]["X25519MLKEM768"] == 2
            # A valid chain prefix can still end with an unpaired request.
            lines = journal.read_bytes().splitlines(keepends=True)
            journal.write_bytes(b"".join(lines[:-1]))
            gap = subprocess.run([*verify, "--reconcile"], capture_output=True)
            assert gap.returncode != 0 and json.loads(gap.stdout)["missing_responses"] == 1

            def receive(actions):
                for action in actions:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        with conn.makefile("rb") as stream:
                            raw = stream.read()
                        if action == "timeout":
                            time.sleep(0.35)
                        elif action == "wrong":
                            conn.sendall(bytes(32))
                        else:
                            conn.sendall(hashlib.sha256(raw).digest())

            profile["audit_ack_timeout_ms"] = 250
            config.write_text(json.dumps(profile))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, ThreadPoolExecutor(1) as pool:
                listener.bind(str(sock_path))
                listener.listen(8)
                listener.settimeout(5)
                future = pool.submit(receive, ["wrong"])
                reject_start(env)
                future.result()
                # Startup, then two rejected writes, GET, committed write with lost receipt, GET.
                future = pool.submit(receive, ["ok", "wrong", "ok", "timeout", "ok",
                                               "ok", "ok", "ok", "wrong", "ok", "ok"])
                with secure() as url:
                    client = sdk(url, "admin", admin)
                    probe = dict(Bucket="archive", Key="unconfirmed")
                    for _ in range(2):
                        denied(client.put_object, code=503, **probe, Body=payload, IfNoneMatch="*")
                    denied(client.get_object, code=404, **probe)
                    client.put_object(**probe, Body=payload, IfNoneMatch="*")
                    assert client.get_object(**probe)["Body"].read() == payload
                future.result()
                assert "audit request delivery failed" in log.read_text()
                assert "audit response delivery failed" in log.read_text()
        print("Audit fsync receipts, missing pair, timeout, incorrect receipt and committed write passed")
