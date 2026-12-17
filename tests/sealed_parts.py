"""Pending part encryption, cold migration and independent recovery on temporary stores."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError, ConnectionClosedError
from crc_reference import crc32c, encode
from local_store import test_certificate
from recovery import release, secret, server
from sealed_version import call, interrupt, profile

MIB = 1024**2
OBJ = dict(Bucket="records", Key="staged/보존 + %")
ROTATE = "--rotate-part-keys"


def setup(root):
    config = profile(root)
    test_certificate(root / "cert", root / "private")
    (root / "profile.json").write_text(
        json.dumps(
            dict(
                certificate=str(root / "cert"),
                private_key=str(root / "private"),
                db_key_file=str(root / "key"),
                users=[],
                protected_buckets=[],
                hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            )
        )
    )
    return config


def refused(folder, config=None):
    env = dict(
        os.environ,
        CUTIE_DATA=str(folder),
        CUTIE_SEAL_PARTS="1",
        CUTIE_BIND="127.0.0.1:0",
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
    )
    env.pop("CUTIE_SECURITY_FILE", None)
    if config:
        env["CUTIE_SECURITY_FILE"] = str(config.parent / "profile.json")
    proc = subprocess.run([release], env=env, capture_output=True, timeout=15)
    assert proc.returncode and b"part encryption requires SQLCipher" in proc.stderr


def staged(s3, session, n, payload):
    part = dict(**session, PartNumber=n)
    assert s3.get_part(**part)["Body"].read() == payload
    if payload:
        for offset in (0, 262139, 524287):
            if offset < len(payload):
                response = s3.get_part(
                    **part, Range=f"bytes={offset}-{offset + 300000}"
                )
                assert response["Body"].read() == payload[offset : offset + 300001]


def create(s3):
    up = s3.create_multipart_upload(
        **OBJ,
        ObjectLockLegalHoldStatus="ON",
        Tagging="class=private",
        Metadata={"audit": "test"},
        ChecksumAlgorithm="CRC32C",
    )
    return dict(**OBJ, UploadId=up["UploadId"])


def put(s3, session, n, data):
    part = s3.upload_part(
        **session, PartNumber=n, Body=data, ChecksumCRC32C=encode(crc32c(data))
    )
    return dict(PartNumber=n, ETag=part["ETag"], ChecksumCRC32C=part["ChecksumCRC32C"])


def run(root, log):
    old, first, second, vault = [
        setup(root / n) for n in ("old", "first", "second", "vault")
    ]
    original, origin, rotated = [root / n for n in ("source", "origin", "rotated")]
    refused(root / "plain")
    before = Path(os.environ.get("CUTIE_PRE_PART_KEYS_BIN", release)).resolve(
        strict=True
    )
    data = os.urandom(5 * MIB + 11)
    source = dict(Bucket=OBJ["Bucket"], Key="source")
    with (
        patch("recovery.release", before),
        server(original, security=old.parent, error_log=log) as (s3, _),
    ):
        s3.create_bucket(Bucket=OBJ["Bucket"], ObjectLockEnabledForBucket=True)
        s3.put_object(**source, Body=data)
        session = create(s3)
        first_part = put(s3, session, 1, data)
        put(s3, session, 2, b"obsolete")
    refused(original, old)
    args = (ROTATE, original / "cutie.db", old)
    call(origin, old, *args, fail=True)
    call(origin, first, *args, reserve=str(2**40), fail=True)
    interrupted = root / "interrupted"
    interrupt(interrupted, first, "part-keys", args)
    assert not (interrupted / "cutie.db").exists()
    with server(original, security=old.parent, error_log=log) as (s3, _):
        staged(s3, session, 1, data)
        call(origin, first, *args, fail=True)
    call(origin, first, *args)
    assert "sealed_parts_v1" not in call(original, old, "--check-all")
    assert call(origin, first, "--check-all")["sealed_parts_v1"] == 2
    verify = "--verify-part-rotation"
    assert call(origin, first, verify, *args[1:])["verified"]
    call(origin, old, verify, *args[1:], fail=True)
    if before != Path(release).resolve():
        env = dict(
            os.environ,
            CUTIE_DATA=str(origin),
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=secret,
            CUTIE_SECURITY_FILE=str(first.parent / "profile.json"),
        )
        proc = subprocess.run([before], env=env, capture_output=True, timeout=15)
        assert proc.returncode and b"cutie_part_writer" in proc.stderr
    # Crash after overwriting the ciphertext but before persisting its new key.
    # The original ciphertext/key pair must survive the replacement as a unit.
    with server(origin, "part-before-key", security=first.parent, error_log=log) as (
        s3,
        proc,
    ):
        try:
            put(s3, session, 1, bytes(len(data)))
        except ConnectionClosedError:
            assert proc.wait(timeout=15) == 86
        else:
            raise AssertionError("missing part write interruption")
    # Activation persists without inheriting any switch from the old writer.
    snapshot = ("--snapshot", origin / "cutie.db", first)
    base, tip = root / "base", root / "tip"
    with server(origin, security=first.parent, error_log=log) as (s3, _):
        staged(s3, session, 1, data)
        staged(s3, session, 2, b"obsolete")
        zero = create(s3)
        put(s3, zero, 1, b"")
        staged(s3, zero, 1, b"")
        receipt = call(base, vault, *snapshot)
        s3.abort_multipart_upload(**zero)
        assert put(s3, session, 1, data) == first_part
        copy = s3.upload_part_copy(
            **session,
            PartNumber=2,
            CopySource=source,
            CopySourceRange="bytes=11-1048587",
        )["CopyPartResult"]
        tail = data[11:1048588]
        last = dict(
            PartNumber=2, ETag=copy["ETag"], ChecksumCRC32C=copy["ChecksumCRC32C"]
        )
        staged(s3, session, 2, tail)
        tip_pin = call(
            tip, vault, *snapshot, base / "cutie.db", receipt["snapshot_sha256"]
        )
    with server(
        base, security=vault.parent, error_log=log, snapshot=receipt["snapshot_sha256"]
    ) as (s3, _):
        staged(s3, session, 2, b"obsolete")
        staged(s3, zero, 1, b"")
    call(
        root / "restore",
        vault,
        "--restore-snapshot",
        tip / "cutie.db",
        tip_pin["snapshot_sha256"],
    )
    call(rotated, second, ROTATE, root / "restore/cutie.db", vault)
    restored = root / "restore/cutie.db"
    assert call(rotated, second, verify, restored, vault)["part_key_rotation"]
    # A DB-key-only rotation preserves the inner material. Reject that receipt.
    outer = root / "outer"
    call(outer, second, "--rotate-key", restored, vault)
    call(outer, second, verify, restored, vault, fail=True)
    call(rotated, second, verify, original / "cutie.db", old, fail=True)
    for config in (old, first, vault):
        (config.parent / "key").unlink()
    with server(rotated, security=second.parent, error_log=log) as (s3, _):
        staged(s3, session, 1, data)
        staged(s3, session, 2, tail)
        version = s3.complete_multipart_upload(
            **session, MultipartUpload={"Parts": [first_part, last]}
        )["VersionId"]
        held = dict(**OBJ, VersionId=version)
        assert s3.get_object(**held)["Body"].read() == data + tail
        assert s3.head_object(**held)["Metadata"] == {"audit": "test"}
        assert s3.get_object_tagging(**held)["TagSet"] == [
            {"Key": "class", "Value": "private"}
        ]
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        try:
            s3.delete_object(**held, BypassGovernanceRetention=True)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("hold lost")
    assert call(rotated, second, "--check-all")["sealed_parts_v1"] == 0
    print(
        "Part key migration, two interruptions, CRC32C, retry, zero, ranged copy, incremental restore, rotation and hold passed"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        with (root / "audit").open("wb") as log:
            run(root, log)
