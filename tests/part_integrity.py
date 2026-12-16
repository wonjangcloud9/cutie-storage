"""Damage a staged checksum in a private offline fixture before conditional completion."""
import os
from pathlib import Path
import sqlite3
import tempfile

from botocore.exceptions import ClientError
from local_store import binary, start
from check_bodies import check, digest

obj = dict(Bucket="integrity", Key="reports")
for algorithm in ["CRC32", "SHA256"]:
    with tempfile.TemporaryDirectory() as folder:
        with start(folder, Path(os.getenv("CUTIE_PRE_STREAM_BIN", binary))) as (s3, _, _):
            s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
            old = s3.put_object(**obj, Body=b"old", ObjectLockLegalHoldStatus="ON")
            upload = s3.create_multipart_upload(**obj, ChecksumAlgorithm=algorithm)
            session = dict(**obj, UploadId=upload["UploadId"])
            body = os.urandom(1024 * 1024 + 17)
            part = s3.upload_part(**session, Body=body, PartNumber=1, ChecksumAlgorithm=algorithm)
            request = dict(**session, IfMatch=old["ETag"], MultipartUpload={
                "Parts": [dict(PartNumber=1, ETag=part["ETag"])]})

        def change(value):
            db = sqlite3.connect(Path(folder) / "cutie.db")
            with db:
                assert db.execute(f"UPDATE upload_parts SET {algorithm}=?", (value,)).rowcount == 1
            db.close()

        stats = check(folder, obj["Bucket"])["pending"]
        assert stats == dict(uploads=1, parts=1, verified_bytes=len(body), mismatched=0)
        for invalid in ["invalid", None]:
            change(invalid)
            before = digest(Path(folder))
            damaged = check(folder, obj["Bucket"], verified=False)
            assert damaged["pending"]["mismatched"] == 1
            assert damaged["pending"]["verified_bytes"] == 0
            assert damaged["live"]["mismatched"] == damaged["history"]["mismatched"] == 0
            assert before == digest(Path(folder))
            with start(folder) as (s3, _, _):
                try:
                    s3.complete_multipart_upload(**request)
                except ClientError as exc:
                    assert exc.response["Error"]["Code"] == "BadDigest", exc
                else:
                    raise AssertionError(f"inconsistent {algorithm} published")
                assert s3.get_object(**obj)["Body"].read() == b"old"
                assert s3.head_object(**obj)["VersionId"] == old["VersionId"]
                assert len(s3.list_parts(**session)["Parts"]) == 1
        change(part["Checksum" + algorithm])
        with start(folder) as (s3, _, _):
            s3.complete_multipart_upload(**request)
            assert s3.get_object(**obj)["Body"].read() == body
            assert s3.get_object(**obj, VersionId=old["VersionId"])["ObjectLockLegalHoldStatus"] == "ON"
print("Staged CRC32 and SHA256 damage rejected, conditional retry and held version passed")
