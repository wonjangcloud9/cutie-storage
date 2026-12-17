"""Host-to-isolated-Linux body key rotation with byte-for-byte validation back on host."""

import argparse
import hashlib
import json
import os
from contextlib import ExitStack
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from offline import docker
from sealed_parts import OBJ, create, put, setup, staged
from recovery import server
from sealed_version import call


def run(root, stack, image):
    live = root / "source"
    old, new = setup(root / "old"), setup(root / "new")
    data = os.urandom(5 * 1024**2 + 301)
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        server(live, security=old.parent, error_log=subprocess.DEVNULL) as (s3, _),
    ):
        s3.create_bucket(Bucket=OBJ["Bucket"], ObjectLockEnabledForBucket=True)
        bucket = {"Bucket": OBJ["Bucket"]}
        rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
        s3.put_bucket_encryption(
            **bucket, ServerSideEncryptionConfiguration={"Rules": [rule]}
        )
        held = s3.put_object(**OBJ, Body=b"old", ObjectLockLegalHoldStatus="ON")[
            "VersionId"
        ]
        session = create(s3)
        put(s3, session, 1, b"old")
        first = put(s3, session, 1, data)
        last = put(s3, session, 2, b"last")
    filename = live / "cutie.db"
    assert not (live / "cutie.db-wal").exists()
    volume = docker("volume", "create").decode().strip()
    stack.callback(docker, "volume", "rm", volume)
    flags = [
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v",
        volume + ":/data",
    ]

    def transfer(path, payload):
        docker(
            *flags,
            "--entrypoint",
            "/bin/bash",
            image,
            "-ec",
            'umask 077; set -C; mkdir -p /data/source; cat > "/data/$1"',
            "install",
            path,
            data=payload,
        )

    transfer("source/cutie.db", filename.read_bytes())
    for label in ("old", "new"):
        transfer(label, (root / label / "key").read_bytes())
        transfer(
            label + ".json", json.dumps({"db_key_file": "/data/" + label}).encode()
        )
    secure = [
        *flags,
        "-e",
        "CUTIE_DATA=/data/rotated",
        "-e",
        "CUTIE_SECURITY_FILE=/data/new.json",
        "-e",
        "CUTIE_RECOVERY_RESERVE_MIB=1",
        image,
    ]
    args = ["/data/source/cutie.db", "/data/old.json"]
    scan, receipt = map(
        json.loads, docker(*secure, "--rotate-body-keys", *args).splitlines()
    )
    assert scan["sealed_live_v1"] == scan["sealed_history_v1"] == 1
    assert scan["verified"] and scan["sealed_parts_v1"] == 2
    assert json.loads(docker(*secure, "--verify-body-rotation", *args))["verified"]
    report = json.loads(docker(*secure, "--check-encryption", OBJ["Bucket"]))
    assert report["verified"] and report["authenticated_readback"]
    assert report["uploads_without_explicit_aes256"] == 1
    copied = docker(*flags, "--entrypoint", "/bin/cat", image, "/data/rotated/cutie.db")
    assert hashlib.sha256(copied).hexdigest() == receipt["snapshot_sha256"]
    backup = root / "returned"
    backup.mkdir(mode=0o700)
    (backup / "cutie.db").write_bytes(copied)
    assert call(backup, new, "--verify-body-rotation", filename, old)[
        "body_key_rotation"
    ]
    (old.parent / "key").unlink()
    with server(backup, security=new.parent, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_object(**OBJ, VersionId=held)["Body"].read() == b"old"
        assert (
            s3.get_object_legal_hold(**OBJ, VersionId=held)["LegalHold"]["Status"]
            == "ON"
        )
        rules = s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"][
            "Rules"
        ]
        assert rules[0]["BucketKeyEnabled"] is False
        staged(s3, session, 1, data)
        staged(s3, session, 2, b"last")
        v = s3.complete_multipart_upload(
            **session, MultipartUpload={"Parts": [first, last]}
        )["VersionId"]
        assert s3.get_object(**OBJ, VersionId=v)["Body"].read() == data + b"last"
        assert (
            s3.get_object_legal_hold(**OBJ, VersionId=v)["LegalHold"]["Status"] == "ON"
        )
    print(
        "Host to isolated Linux and back, held version and two CRC32C parts rekeyed, verified twice, completed under hold"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="preloaded Linux server image")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        run(Path(work).resolve(), stack, args.image)
