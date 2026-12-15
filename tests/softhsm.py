"""Exercise the external key provider with an isolated SoftHSM token only."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

import boto3
import pkcs11
from local_store import binary, test_certificate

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
        session.generate_key(pkcs11.KeyType.AES, 256, label="wrapping", store=True,
                             template={pkcs11.Attribute.EXTRACTABLE: False,
                                       pkcs11.Attribute.SENSITIVE: True})
    raw = root / "db.key"
    raw.write_bytes(secrets.token_bytes(32))
    wrapped = root / "db.wrapped"
    cmd = [sys.executable, str(Path("tools/pkcs11_key.py").resolve()), "--module", str(module),
           "--token", "fixture", "--label", "wrapping", "--pin-file", str(pin),
           "--context", "site-1", str(wrapped)]
    subprocess.run([*cmd, "--seal", raw], check=True)
    assert subprocess.check_output(cmd) == raw.read_bytes()
    raw.unlink()
    cert, private, profile = root / "cert", root / "private", root / "profile"
    test_certificate(cert, private)
    profile.write_text(json.dumps(dict(certificate=str(cert), private_key=str(private),
                                       db_key_command=cmd, hybrid_only=False, users=[], protected_buckets=[])))
    env = dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(root / "data"),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_BIND="127.0.0.1:0")
    for attempt in range(2):
        proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE)
        try:
            line = proc.stdout.readline().decode()
            assert "HTTPS " in line
            endpoint = "https://" + line.split("HTTPS ")[1].split()[0]
            client = boto3.client("s3", endpoint_url=endpoint, verify=str(cert), region_name="us-east-1",
                                  aws_access_key_id="test", aws_secret_access_key=env["CUTIE_SECRET_KEY"])
            target = dict(Bucket="hsm-fixture", Key="sample")
            if attempt == 0:
                client.create_bucket(Bucket=target["Bucket"])
                client.put_object(**target, Body=b"sealed")
            assert client.get_object(**target)["Body"].read() == b"sealed"
        finally:
            proc.terminate()
            proc.wait(timeout=12)
    ciphertext = wrapped.read_bytes()
    wrapped.write_bytes(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
    denied = subprocess.run([binary], env=env, capture_output=True, timeout=15)
    assert denied.returncode != 0 and b"HTTPS " not in denied.stdout
    print("SoftHSM non-exportable AES key, restart and tamper rejection passed")
