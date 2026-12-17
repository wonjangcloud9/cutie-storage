"""Exercise the external key provider with an isolated SoftHSM token only."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from unittest.mock import patch

import pkcs11
from botocore.exceptions import ClientError
from local_store import binary, test_certificate
from provider_archive import ProviderArchive
from recovery import secret, server


def manage(cmd, *args, success=True):
    result = subprocess.run([*cmd, *args], check=False, capture_output=True, timeout=15)
    assert (result.returncode == 0) == success and not result.stdout, result.stderr


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    tokens = root / "tokens"
    tokens.mkdir()
    conf = root / "softhsm.conf"
    conf.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\n")
    os.environ["SOFTHSM2_CONF"] = str(conf)
    module = Path(sys.argv[1]).resolve(strict=True)
    if module.name not in ("libsofthsm2.so", "libsofthsm2.dylib"):
        raise SystemExit("Only a test SoftHSM module is accepted")
    subprocess.run(["softhsm2-util", "--module", module, "--init-token", "--free", "--label", "fixture",
                    "--so-pin", "12345678", "--pin", "123456"], check=True)
    pin = root / "pin"
    pin.write_text("123456")
    token = pkcs11.lib(str(module)).get_token(token_label="fixture")
    with token.open(user_pin="123456", rw=True) as session:
        for label in ("wrapping", "next", "short", "exportable", "duplicate", "duplicate"):
            session.generate_key(pkcs11.KeyType.AES, 128 if label == "short" else 256,
                                 label=label, store=True,
                                 template={pkcs11.Attribute.EXTRACTABLE: label == "exportable",
                                           pkcs11.Attribute.SENSITIVE: True})

    def command(label, path, context="site-1"):
        return [sys.executable, str(Path("tools/pkcs11_key.py").resolve()), "--module", str(module),
                "--token", "fixture", "--label", label, "--pin-file", str(pin),
                "--context", context, str(path)]

    raw = root / "db.key"
    raw.write_bytes(secrets.token_bytes(32))
    wrapped, rotated = root / "db.wrapped", root / "db.next"
    old_cmd, new_cmd = command("wrapping", wrapped), command("next", rotated)
    manage(old_cmd, "--seal", raw)
    assert subprocess.check_output(old_cmd) == raw.read_bytes()
    raw.unlink()
    ciphertext = wrapped.read_bytes()
    assert len(ciphertext) == 60 and wrapped.stat().st_mode & 0o077 == 0
    test_certificate(root / "cert", root / "private")
    profile = root / "profile.json"
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"

    offline = root / "offline.json"
    def configure(cmd):
        offline.write_text(json.dumps({"db_key_command": cmd}))
        profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                                           db_key_command=cmd, hybrid_only=hybrid, users=[], protected_buckets=[])))

    source, copy = root / "data", root / "restored"
    target = dict(Bucket="hsm-fixture", Key="sample")
    configure(old_cmd)
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        (root / "audit").open("wb") as log,
        server(source, security=root, error_log=log) as (client, _),
    ):
        client.create_bucket(Bucket=target["Bucket"], ObjectLockEnabledForBucket=True)
        client.put_bucket_encryption(Bucket=target["Bucket"], ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        version = client.put_object(**target, Body=b"sealed", ObjectLockLegalHoldStatus="ON")["VersionId"]
        held = dict(**target, VersionId=version)
        client.put_object(**target, Body=b"latest")
        session = dict(**target, UploadId=client.create_multipart_upload(**target, ServerSideEncryption="AES256")["UploadId"])
        client.upload_part(**session, PartNumber=1, Body=b"pending")
        archive = ProviderArchive(root, source, dict(os.environ, CUTIE_SECURITY_FILE=str(offline),
                                               CUTIE_RECOVERY_RESERVE_MIB="1"), resume=True)
        client.put_object(**target, Body=b"after checkpoint")
    archive.seal_version(target, version, b"sealed")
    archive.seal_bucket(target, version, 2)
    renewal = command("next", root / "renewal.wrapped", "delivery")
    raw.write_bytes(secrets.token_bytes(32))
    manage(renewal, "--seal", raw)
    raw.unlink()
    archive.rotate_delivery(renewal)
    (root / "renewal.wrapped").rename(root / "missing")
    archive.verify_delivery(refuse=True)
    (root / "missing").rename(root / "renewal.wrapped")
    archive.verify_delivery()
    archive.advance(source)
    settings = {"SOFTHSM2_CONF": str(conf)}
    if sys.platform == "darwin" and "DYLD_LIBRARY_PATH" in os.environ:
        settings["DYLD_LIBRARY_PATH"] = os.environ["DYLD_LIBRARY_PATH"]
    preflight = archive.provider_profile(settings)
    archive.verify_source(source, provider=preflight)
    damaged = root / "damaged"
    damaged.write_bytes(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
    for label in ("wrapping", "missing", "short", "exportable", "duplicate"):
        manage(old_cmd, "--rewrap", label, rotated, success=False)
        assert not rotated.exists()
    for bad in (command("wrapping", damaged), command("wrapping", wrapped, "wrong")):
        manage(bad, "--rewrap", "next", rotated, success=False)
        assert not rotated.exists()

    manage(old_cmd, "--rewrap", "next", rotated)
    saved = rotated.read_bytes()
    assert len(saved) == 60 and saved != ciphertext and rotated.stat().st_mode & 0o077 == 0
    manage(old_cmd, "--rewrap", "next", rotated, success=False)
    manage(old_cmd, "--rewrap", "next", wrapped, success=False)
    assert wrapped.read_bytes() == ciphertext and rotated.read_bytes() == saved

    # A KEK change alone must never satisfy the database rotation check.
    original = root / "original.json"
    original.write_bytes(offline.read_bytes())
    configure(new_cmd)
    rekeyed = root / "rekeyed"
    rotate = [binary, "--rotate-key", source / "cutie.db", original]
    rotation_env = dict(os.environ, CUTIE_DATA=str(rekeyed), CUTIE_SECURITY_FILE=str(offline))
    result = subprocess.run(rotate, env=rotation_env, capture_output=True, timeout=30, check=False)
    assert result.returncode and b"different database key" in result.stderr
    assert not (rekeyed / "cutie.db").exists() and not (rekeyed / "cutie.encrypting").exists()
    fresh_cmd = command("next", root / "fresh")
    raw.write_bytes(secrets.token_bytes(32))
    manage(fresh_cmd, "--seal", raw)
    raw.unlink()
    configure(fresh_cmd)
    result = subprocess.run(rotate, env=rotation_env, capture_output=True, timeout=30, check=True)
    status, receipt = map(json.loads, result.stdout.splitlines())
    assert status["verified"] and receipt["bytes"] == (rekeyed / "cutie.db").stat().st_size
    renewed = root / "part-keys"
    for action in ("--rotate-body-keys", "--verify-body-rotation"):
        subprocess.run([binary, action, source / "cutie.db", original],
                       env=dict(rotation_env, CUTIE_DATA=str(renewed)), capture_output=True, timeout=30, check=True)
    report = subprocess.check_output([binary, "--check-encryption", target["Bucket"], "--require-explicit-uploads"],
                                     env=dict(rotation_env, CUTIE_DATA=str(renewed)), timeout=30)
    inspection = json.loads(report)
    assert inspection["authenticated_readback"] and inspection["pending_parts"] == 1
    print("Provider recovered explicit bucket rule and authenticated multipart initiation")
    with server(renewed, security=root, error_log=subprocess.DEVNULL) as (client, _):
        history = client.get_object(**held)
        assert history["ServerSideEncryption"] == "AES256" and history["Body"].read() == b"sealed"
        assert client.get_part(**session, PartNumber=1)["Body"].read() == b"pending"
    print("SoftHSM body key rotation and GetPart passed")
    configure(command("wrapping", damaged))
    archive.extract_version(root / "bad-version", refuse=True)
    archive.check_bucket(refuse=True)
    archive.restore(root / "bad-archive", refuse=True)
    archive.restore(root / "bad-point", refuse=True, earlier=True)
    configure(new_cmd)
    wrapped.rename(root / "offline-wrapped")
    archive.extract_version(root / "version")
    archive.check_bucket()
    archive.restore(root / "tip")
    archive.restore(copy, earlier=True)
    (root / "offline-wrapped").rename(wrapped)
    env = dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(copy),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret, CUTIE_BIND="127.0.0.1:0")
    for bad in (command("wrapping", damaged), command("wrapping", rotated), command("next", wrapped)):
        configure(bad)
        denied = subprocess.run([binary], env=env, check=False, capture_output=True, timeout=15)
        assert denied.returncode and not denied.stdout and b"provider failed" in denied.stderr

    for store, cmd in ((copy, new_cmd), (root / "tip", new_cmd), (source, old_cmd), (rekeyed, fresh_cmd)):
        configure(cmd)
        with (root / "audit").open("ab") as log, server(store, security=root, error_log=log) as (client, _):
            expected = b"latest" if store == copy else b"after checkpoint"
            assert client.get_part(**session, PartNumber=1)["Body"].read() == b"pending"
            assert client.get_object(**target)["Body"].read() == expected
            assert client.get_object(**held)["Body"].read() == b"sealed"
            assert client.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
            try:
                client.delete_object(**held, BypassGovernanceRetention=True)
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
            else:
                raise AssertionError("lost legal hold after rewrap")
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert [e["status"] for e in events if e["status"] >= 400] == [403, 403, 403, 403]
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("SoftHSM seal, rewrap, distinct DB key rotation, policy checks, tamper rejection, signed archive restore and rollback passed")
