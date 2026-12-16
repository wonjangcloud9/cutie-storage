"""Change admission limits across restarts and interrupt the history BLOB write."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import binary, start
from recovery import server

bucket = dict(Bucket="capacity")
obj = dict(**bucket, Key="report")
mib = 1024 * 1024
previous = Path(os.getenv("CUTIE_PRE_LIMIT_BIN", binary))


def reject(call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "EntityTooLarge", exc
    else:
        raise AssertionError("limit ignored")


def unchanged(c):
    assert c.get_object(**obj)["Body"].read() == b"protected"
    assert c.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
    assert [v["VersionId"] for v in c.list_object_versions(**bucket)["Versions"]] == [prior]
    assert [p["ETag"] for p in c.list_parts(**session)["Parts"]] == [p["ETag"] for p in parts]


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    for value in ("", "nan", "31", "769"):
        env = dict(os.environ, CUTIE_MULTIPART_MIB=value, CUTIE_BIND="127.0.0.1:0",
                   CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=os.urandom(32).hex(), CUTIE_DATA=str(root))
        run = subprocess.run([binary], capture_output=True, env=env, timeout=5)
        assert run.returncode and b"CUTIE_MULTIPART_MIB" in run.stderr

    with start(root, previous) as (s3, _, _):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        prior = s3.put_object(**obj, Body=b"protected", ObjectLockLegalHoldStatus="ON")["VersionId"]
        upload = s3.create_multipart_upload(**obj, ObjectLockLegalHoldStatus="ON",
                                           ChecksumAlgorithm="SHA256", Metadata={"state": "resumed"})
        session = dict(**obj, UploadId=upload["UploadId"])
        parts = []
        expected = hashlib.sha256()
        for number, size in enumerate((17, 16), 1):
            data = os.urandom(size * mib)
            expected.update(data)
            part = s3.upload_part(**session, PartNumber=number, Body=data, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=number, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
    completion = dict(**session, MultipartUpload={"Parts": parts})
    with patch.dict(os.environ, CUTIE_MULTIPART_MIB="32"), start(root) as (s3, _, _):
        reject(s3.complete_multipart_upload, **completion)
        reject(s3.upload_part, **session, PartNumber=2, Body=data, ChecksumAlgorithm="SHA256")
        reject(s3.upload_part_copy, **session, PartNumber=3, CopySource=obj)
        unchanged(s3)
    with patch.dict(os.environ, CUTIE_MULTIPART_MIB="33"):
        with server(root, "history-copy") as (s3, proc):
            try:
                s3.complete_multipart_upload(**completion)
            except ConnectionClosedError:
                assert proc.wait(timeout=5) == 86
            else:
                raise AssertionError("expected history interruption")
        with start(root) as (s3, _, _):
            unchanged(s3)
            version = s3.complete_multipart_upload(**completion)["VersionId"]
            assert version != prior
            s3.put_object(**obj, Body=b"")
    with patch.dict(os.environ, CUTIE_MULTIPART_MIB="32"), start(root) as (s3, _, _):
        assert s3.get_object(**obj)["Body"].read() == b""
        held = s3.get_object(**obj, VersionId=version, ChecksumMode="ENABLED")
        assert held["ObjectLockLegalHoldStatus"] == "ON"
        assert held["Metadata"] == {"state": "resumed"}
        assert hashlib.sha256(held["Body"].read()).digest() == expected.digest()
        assert s3.get_object(**obj, VersionId=version, PartNumber=2)["Body"].read() == data
        assert not s3.list_multipart_uploads(**bucket).get("Uploads")
    print("Multipart admission, hold, interrupted version copy, resume and smaller limit reads passed")
