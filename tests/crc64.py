"""Full-object CRC64/NVME, independent reference and encrypted recovery."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile

from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server


def entry(value):
    for _ in range(8):
        value = (value >> 1) ^ (0x9A6C9329AC4BC9B5 if value & 1 else 0)
    return value


table = tuple(map(entry, range(256)))


def checksum(*chunks):
    mask = (1 << 64) - 1
    value = mask
    for data in chunks:
        for byte in data:
            value = table[(value ^ byte) & 255] ^ (value >> 8)
    return base64.b64encode((value ^ mask).to_bytes(8, "big")).decode()


def reject(code, method, **kwargs):
    try:
        method(**kwargs)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
    else:
        raise AssertionError(f"expected {code}")


def run(path, *args, profile=None, ok=True):
    env = dict(
        os.environ, CUTIE_DATA=str(path), CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32)
    )
    env.pop("CUTIE_SECURITY_FILE", None)
    if profile:
        env["CUTIE_SECURITY_FILE"] = str(profile)
    result = subprocess.run([binary, *args], capture_output=True, env=env, timeout=90)
    assert (result.returncode == 0) == ok, (args, result.stderr[:200])
    return result.stdout


def verify(s3, obj, body, expected):
    for method in [s3.head_object, s3.get_object]:
        response = method(**obj, ChecksumMode="ENABLED")
        assert response["ChecksumCRC64NVME"] == expected and response["ChecksumType"] == "FULL_OBJECT"
        assert "ChecksumCRC32" not in response
        if "Body" in response:
            assert response["Body"].read() == body
    attrs = s3.get_object_attributes(**obj, ObjectAttributes=["Checksum", "ObjectSize"])
    assert attrs["Checksum"] == dict(ChecksumCRC64NVME=expected, ChecksumType="FULL_OBJECT")
    assert attrs["ObjectSize"] == len(body)


algorithm = dict(ChecksumAlgorithm="CRC64NVME")
full = dict(ChecksumType="FULL_OBJECT")
bucket = dict(Bucket="archive")
obj = dict(**bucket, Key="evidence")
data = b"123456789"
known = checksum(data)
assert base64.b64decode(known).hex() == "ae8b14860a799888"
zero = checksum(b"")
first = b"x" * (5 * 1024**2 + 17)
last = b"end" * 23
sums = [checksum(first), checksum(last)]
whole = checksum(first, last)

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    plain = root / "source"
    with start(plain, Path(os.getenv("CUTIE_PRE_CRC64_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        old = s3.put_object(**obj, Body=b"before", ChecksumAlgorithm="CRC32", ObjectLockLegalHoldStatus="ON")
        held = dict(**obj, VersionId=old["VersionId"])
        legacy = dict(**bucket, Key="legacy")
        old_upload = dict(
            **legacy, UploadId=s3.create_multipart_upload(**legacy, ChecksumAlgorithm="SHA256")["UploadId"]
        )
        part = s3.upload_part(**old_upload, PartNumber=1, Body=data, ChecksumAlgorithm="SHA256")
    with start(plain) as (s3, _, _):
        s3.complete_multipart_upload(
            **old_upload, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=part["ETag"])]}
        )
        assert s3.get_object(**legacy)["Body"].read() == data
        for body in [b"", data]:
            value = checksum(body)
            result = s3.put_object(**obj, Body=body, **algorithm, ChecksumCRC64NVME=value)
            assert result["ChecksumCRC64NVME"] == value
            verify(s3, obj, body, value)
        single = dict(**obj, VersionId=result["VersionId"])
        reject("BadDigest", s3.put_object, **obj, Body=data, ChecksumCRC64NVME=zero)
        reject(
            "InvalidRequest",
            s3.put_object,
            **obj,
            Body=data,
            ChecksumCRC64NVME=known,
            ChecksumCRC32="y/Q5Jg==",
        )
        reject("NotImplemented", s3.create_multipart_upload, **obj, **algorithm, ChecksumType="COMPOSITE")
        upload = s3.create_multipart_upload(**obj, **algorithm, **full)
        assert upload["ChecksumType"] == "FULL_OBJECT"
        session = dict(**obj, UploadId=upload["UploadId"])
        assert s3.list_multipart_uploads(**bucket)["Uploads"][0]["ChecksumType"] == "FULL_OBJECT"
        reject(
            "InvalidRequest", s3.upload_part, **session, PartNumber=1, Body=data, ChecksumAlgorithm="CRC32"
        )
        a = s3.upload_part(**session, PartNumber=1, Body=first, ChecksumCRC64NVME=sums[0])
        reject("BadDigest", s3.upload_part, **session, PartNumber=1, Body=data, ChecksumCRC64NVME=zero)
        s3.put_object(**bucket, Key="tail", Body=last, ChecksumCRC64NVME=sums[1])
        b = s3.upload_part_copy(**session, PartNumber=2, CopySource=dict(**bucket, Key="tail"))[
            "CopyPartResult"
        ]
        page = s3.list_parts(**session)
        assert (
            page["ChecksumType"] == "FULL_OBJECT" and [p["ChecksumCRC64NVME"] for p in page["Parts"]] == sums
        )
        parts = [
            dict(PartNumber=n, ETag=r["ETag"], ChecksumCRC64NVME=r["ChecksumCRC64NVME"])
            for n, r in enumerate([a, b], 1)
        ]
        assert [p["ChecksumCRC64NVME"] for p in parts] == sums
        reject(
            "InvalidPart",
            s3.complete_multipart_upload,
            **session,
            MultipartUpload={"Parts": [parts[0], dict(parts[1], ChecksumCRC64NVME=known)]},
        )
        complete = dict(**session, MultipartUpload={"Parts": parts}, MpuObjectSize=len(first) + len(last))
        reject("InvalidRequest", s3.complete_multipart_upload, **complete, ChecksumType="COMPOSITE")
        reject("BadDigest", s3.complete_multipart_upload, **complete, **full, ChecksumCRC64NVME=zero)
        assert (
            s3.head_object(**obj)["VersionId"] == single["VersionId"]
            and len(s3.list_parts(**session)["Parts"]) == 2
        )
        completed = s3.complete_multipart_upload(**complete, **full, ChecksumCRC64NVME=whole)
        assert completed["ChecksumType"] == "FULL_OBJECT" and completed["ChecksumCRC64NVME"] == whole
        multi = dict(**obj, VersionId=completed["VersionId"])
        verify(s3, multi, first + last, whole)
        attrs = s3.get_object_attributes(**multi, ObjectAttributes=["ObjectParts", "Checksum"])
        assert [p["ChecksumCRC64NVME"] for p in attrs["ObjectParts"]["Parts"]] == sums
        for n, block in enumerate([first, last], 1):
            response = s3.get_object(**multi, PartNumber=n, ChecksumMode="ENABLED")
            assert response["ChecksumCRC64NVME"] == sums[n - 1] and response["Body"].read() == block
        partial = s3.get_object(**multi, Range="bytes=0-9", ChecksumMode="ENABLED")
        assert "ChecksumCRC64NVME" not in partial and partial["Body"].read() == first[:10]
        destination = dict(**bucket, Key="copy")
        copied = s3.copy_object(**destination, CopySource=multi)["CopyObjectResult"]
        assert copied["ChecksumCRC64NVME"] == whole
        verify(s3, destination, first + last, whole)
        converted = s3.copy_object(**destination, CopySource=multi, ChecksumAlgorithm="SHA256")[
            "CopyObjectResult"
        ]
        assert converted["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(first + last).digest()).decode()
        assert s3.copy_object(**destination, CopySource=held, **algorithm)["CopyObjectResult"][
            "ChecksumCRC64NVME"
        ] == checksum(b"before")
        pending = dict(**bucket, Key="pending")
        partial = dict(**pending, UploadId=s3.create_multipart_upload(**pending, **algorithm)["UploadId"])
        staged = s3.upload_part_copy(**partial, PartNumber=1, CopySource=multi)["CopyPartResult"]
        assert staged["ChecksumCRC64NVME"] == whole
    assert json.loads(run(plain, "--check-all"))["pending_uploads"] == 1
    for index, change in enumerate(
        [
            "UPDATE upload_parts SET crc32=zeroblob(8)",
            "UPDATE history SET crc32=zeroblob(8) WHERE typeof(crc32)='blob'",
            "UPDATE object_checksums SET crc32=zeroblob(8) WHERE key='evidence'",
            "UPDATE object_parts SET crc32=zeroblob(8)",
            "UPDATE history_parts SET crc32=zeroblob(8)",
            "UPDATE history_parts SET crc32=NULL",
        ]
    ):
        damaged = root / str(index)
        shutil.copytree(plain, damaged)
        with sqlite3.connect(damaged / "cutie.db") as db:
            assert db.execute(change).rowcount > 0
        db.close()
        run(damaged, "--check-all", ok=False)
        with start(damaged) as (s3, _, _):
            if index == 0:
                reject(
                    "BadDigest",
                    s3.complete_multipart_upload,
                    **partial,
                    MultipartUpload={"Parts": [dict(PartNumber=1, ETag=staged["ETag"])]},
                )
                assert len(s3.list_parts(**partial)["Parts"]) == 1
            if index in (1, 4, 5):
                reject("BadDigest", s3.copy_object, **destination, CopySource=multi)
                assert s3.get_object(**destination)["Body"].read() == b"before"
    profiles = []
    for name in ("primary", "secondary"):
        directory = root / name
        directory.mkdir()
        test_certificate(directory / "cert", directory / "private")
        (directory / "key").write_bytes(os.urandom(32))
        cfg = directory / "profile.json"
        cfg.write_text(
            json.dumps(
                dict(
                    certificate=str(directory / "cert"),
                    private_key=str(directory / "private"),
                    db_key_file=str(directory / "key"),
                    hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
                    protected_buckets=[],
                    users=[],
                )
            )
        )
        profiles.append(cfg)
    initial, rotated = profiles
    encrypted, restore = root / "encrypted", root / "restored"
    run(encrypted, "--encrypt-copy", plain / "cutie.db", profile=initial)
    run(restore, "--encrypt-copy", encrypted / "cutie.db", initial, profile=rotated)
    run(restore, "--verify-copy", plain / "cutie.db", profile=rotated)
    run(restore, "--check-all", profile=initial, ok=False)
    with (root / "log").open("wb") as log, server(restore, security=rotated.parent, error_log=log) as (s3, _):
        verify(s3, single, data, known)
        verify(s3, multi, first + last, whole)
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        reject("AccessDenied", s3.delete_object, **held)
        assert s3.head_object(**held, ChecksumMode="ENABLED")["ChecksumCRC32"] == old["ChecksumCRC32"]
        done = s3.complete_multipart_upload(
            **partial, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=staged["ETag"])]}
        )
        assert done["ChecksumCRC64NVME"] == whole
        verify(s3, pending, first + last, whole)
        s3.delete_object(**multi)
        verify(s3, obj, data, known)
    assert json.loads(run(restore, "--check-all", profile=rotated))["verified"]
    print(
        "CRC64NVME whole object, staged parts, signed copy, historical projection, six damage checks and key rotation passed"
    )
