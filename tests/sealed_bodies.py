"""Cold migration, atomic S3 writes, key separation and historical recovery."""

import os
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError, ConnectionClosedError
from recovery import release, secret, server
from sealed_parts import MIB, OBJ, create, put, setup, staged
from sealed_version import call, interrupt

ROTATE = "--rotate-body-keys"
VERIFY = "--verify-body-rotation"


def read(s3, obj, data):
    assert s3.get_object(**obj)["Body"].read() == data
    if len(data) > 262144:
        assert (
            s3.get_object(**obj, Range="bytes=262139-524299")["Body"].read()
            == data[262139:524300]
        )


def run(root, log):
    old, first, new, vault = [
        setup(root / name) for name in ("old", "first", "new", "vault")
    ]
    source, live, rotated = [root / name for name in ("source", "live", "rotated")]
    before = Path(os.environ.get("CUTIE_PRE_BODY_KEYS_BIN", release)).resolve(
        strict=True
    )
    plain = dict(Bucket="ordinary", Key="billing/notes")
    empty = dict(Bucket=plain["Bucket"], Key="empty")
    copied = dict(Bucket=OBJ["Bucket"], Key="copy")
    block = os.urandom(5 * MIB + 91)
    tail = block[131071:611117]
    with (
        patch("recovery.release", before),
        server(source, security=old.parent, error_log=log) as (s3, _),
    ):
        s3.create_bucket(Bucket=OBJ["Bucket"], ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket=plain["Bucket"])
        s3.put_object(**plain, Body=block, Metadata={"a": "b"})
        s3.put_object(**empty, Body=b"")
        s3.put_object_annotation(
            **plain, AnnotationName="memo", AnnotationPayload=b"keep"
        )
        v = s3.put_object(**OBJ, Body=block, ObjectLockLegalHoldStatus="ON")[
            "VersionId"
        ]
        held = dict(OBJ, VersionId=v)
        s3.put_object(**OBJ, Body=b"current")
        session = create(s3)
        first_part = put(s3, session, 1, block)
    args = (ROTATE, source / "cutie.db", old)
    call(live, old, *args, fail=True)
    call(live, first, *args, reserve=str(2**40), fail=True)
    interrupted = root / "interrupted"
    interrupt(interrupted, first, "body-keys", args)
    assert not (interrupted / "cutie.db").exists()
    call(live, first, *args)
    assert call(live, first, VERIFY, *args[1:])["body_key_rotation"]
    status = call(live, first, "--check-all")
    assert (
        status["sealed_live_v1"],
        status["sealed_history_v1"],
        status["sealed_parts_v1"],
    ) == (3, 2, 1)
    assert "sealed_live_v1" not in call(source, old, "--check-all")
    if before != Path(release).resolve():
        env = dict(
            os.environ,
            CUTIE_DATA=str(live),
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=secret,
            CUTIE_SECURITY_FILE=str(first.parent / "profile.json"),
        )
        result = subprocess.run([before], env=env, capture_output=True, timeout=15)
        assert result.returncode and b"cutie_body_writer" in result.stderr
    print("Cold migration, interrupted rotation, count and source checks passed")
    with server(live, "body-before-key", security=first.parent, error_log=log) as (
        s3,
        proc,
    ):
        try:
            s3.put_object(**OBJ, Body=b"uncommitted")
        except ConnectionClosedError:
            assert proc.wait(timeout=15) == 86
        else:
            raise AssertionError("missing publication interruption")
    snapshot = ("--snapshot", live / "cutie.db", first)
    base, tip = root / "base", root / "tip"
    with server(live, security=first.parent, error_log=log) as (s3, _):
        read(s3, OBJ, b"current")
        read(s3, held, block)
        read(s3, empty, b"")
        staged(s3, session, 1, block)
        base_pin = call(base, vault, *snapshot)["snapshot_sha256"]
        s3.copy_object(
            **plain, CopySource=plain, MetadataDirective="REPLACE", Metadata={"a": "c"}
        )
        read(s3, plain, block)
        assert s3.head_object(**plain)["Metadata"] == {"a": "c"}
        assert s3.list_object_annotations(**plain)["AnnotationCount"] == 1
        s3.copy_object(**copied, CopySource=plain)
        read(s3, copied, block)
        s3.put_bucket_versioning(
            Bucket=plain["Bucket"], VersioningConfiguration={"Status": "Enabled"}
        )
        s3.put_object(**plain, Body=b"changed")
        read(s3, dict(plain, VersionId="null"), block)
        read(s3, dict(empty, VersionId="null"), b"")
        copy = s3.upload_part_copy(
            **session,
            PartNumber=2,
            CopySource=held,
            CopySourceRange="bytes=131071-611116",
        )["CopyPartResult"]
        staged(s3, session, 2, tail)
        last = dict(
            PartNumber=2, ETag=copy["ETag"], ChecksumCRC32C=copy["ChecksumCRC32C"]
        )
        complete = s3.complete_multipart_upload(
            **session, MultipartUpload={"Parts": [first_part, last]}
        )
        version = dict(OBJ, VersionId=complete["VersionId"])
        read(s3, version, block + tail)
        assert s3.get_object(**version, PartNumber=2)["Body"].read() == tail
        until = (datetime.now(UTC) + timedelta(days=2)).replace(microsecond=0)
        s3.put_object_retention(
            **version, Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until}
        )
        s3.put_object_legal_hold(**version, LegalHold={"Status": "OFF"})
        s3.copy_object(**copied, CopySource=version, ChecksumAlgorithm="SHA256")
        marker = s3.delete_object(**OBJ)["VersionId"]
        s3.delete_object(**OBJ, VersionId=marker)
        read(s3, OBJ, block + tail)
        read(s3, copied, block + tail)
        tip_pin = call(tip, vault, *snapshot, base / "cutie.db", base_pin)[
            "snapshot_sha256"
        ]
    print(
        "Atomic restart, copy, null version, multipart, lock, marker reveal and incremental snapshot passed"
    )
    with server(base, security=vault.parent, error_log=log, snapshot=base_pin) as (
        s3,
        _,
    ):
        read(s3, OBJ, b"current")
        staged(s3, session, 1, block)
    restore = root / "restore"
    call(restore, vault, "--restore-snapshot", tip / "cutie.db", tip_pin)
    archived = (tip / "cutie.db", tip_pin, vault)
    export = root / "export"
    result = call(
        export,
        new,
        "--seal-bucket-versions",
        *archived,
        selection={"bucket": OBJ["Bucket"]},
    )
    pins = (export / "versions", result["manifest_sha256"])
    assert call(
        None,
        new,
        "--check-bucket-versions",
        *archived,
        *pins,
        selection={"bucket": OBJ["Bucket"]},
    )["verified"]
    call(
        root / "read",
        new,
        "--recover-from-set",
        *pins,
        selection=dict(bucket=OBJ["Bucket"], key=OBJ["Key"], version_id=v),
    )
    assert (root / "read/body").read_bytes() == block
    original = (restore / "cutie.db", vault)
    call(rotated, new, ROTATE, *original)
    assert call(rotated, new, VERIFY, *original)["verified"]
    outer = root / "outer"
    call(outer, new, "--rotate-part-keys", *original)
    call(outer, new, VERIFY, *original, fail=True)
    for cfg in [old, first, vault]:
        (cfg.parent / "key").unlink()
    with server(rotated, security=new.parent, error_log=log) as (s3, _):
        read(s3, held, block)
        read(s3, copied, block + tail)
        read(s3, version, block + tail)
        for item in [held, version]:
            try:
                s3.delete_object(**item)
            except ClientError as e:
                assert e.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("lost retention")
        s3.delete_object(**copied, VersionId=s3.head_object(**copied)["VersionId"])
        read(s3, copied, block)
    assert call(rotated, new, "--check-all")["verified"]
    print(
        "Read-only standby, sealed delivery, independent rotation, COMPLIANCE and hold passed"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        with (root / "audit").open("wb") as log:
            run(root, log)
