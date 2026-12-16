"""Optional 256 MiB upgrade and rollback with a trusted prior executable."""
import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from local_store import binary, test_certificate
from recovery import server
from botocore.exceptions import ClientError

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("previous_binary", type=Path)
previous = parser.parse_args().previous_binary.resolve(strict=True)
os.environ.pop("CUTIE_PUT_MIB", None)

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(secrets.token_bytes(32))
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=True, users=[], protected_buckets=[])))
    folder = root / "db"
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32),
               CUTIE_DATA=str(folder), CUTIE_SECURITY_FILE=str(profile), CUTIE_BIND="127.0.0.1:0")
    obj = dict(Bucket="maximum", Key="held")
    with (root / "audit").open("wb") as log:
        with patch("recovery.release", previous), server(folder, security=root, error_log=log) as (s3, _):
            s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
            old = s3.put_object(**obj, Body=b"previous", ObjectLockLegalHoldStatus="ON")
        with (root / "payload").open("wb") as data:
            for _ in range(256):
                data.write(os.urandom(1024**2))
        with (root / "payload").open("rb") as data:
            checksum = base64.b64encode(hashlib.file_digest(data, "sha256").digest()).decode()
        os.environ["CUTIE_PUT_MIB"] = "256"
        with server(folder, security=root, error_log=log, read_timeout=90) as (s3, _):
            with (root / "payload").open("rb") as data:
                start = time.monotonic()
                new = s3.put_object(**obj, Body=data, IfMatch=old["ETag"], ObjectLockLegalHoldStatus="ON",
                                    ChecksumAlgorithm="SHA256")
                assert new["ChecksumSHA256"] == checksum
                print("256 MiB PUT", round(time.monotonic() - start, 2), flush=True)
        del os.environ["CUTIE_PUT_MIB"]
        for release in (previous, binary):
            with patch("recovery.release", release), server(folder, security=root, error_log=log, read_timeout=60) as (s3, _):
                saved = s3.get_object(**obj, ChecksumMode="ENABLED")
                assert saved["VersionId"] == new["VersionId"] and saved["ChecksumSHA256"] == checksum
                sha = hashlib.sha256()
                for block in saved["Body"].iter_chunks(1024**2):
                    sha.update(block)
                assert base64.b64encode(sha.digest()).decode() == checksum
                assert s3.get_object(**obj, VersionId=old["VersionId"])["Body"].read() == b"previous"
                for version in (old, new):
                    try:
                        s3.delete_object(**obj, VersionId=version["VersionId"])
                    except ClientError as error:
                        assert error.response["Error"]["Code"] == "AccessDenied"
                    else:
                        raise AssertionError("held version deleted")
            print("both versions retained", flush=True)
    assert json.loads(subprocess.check_output([binary, "--check-all"], env=env))["verified"]
    rows = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert rows and all(row["tls_group"] == "X25519MLKEM768" for row in rows)
    print("Upgrade, prior release read, protected deletes and complete integrity check passed")
