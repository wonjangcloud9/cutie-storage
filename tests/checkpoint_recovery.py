"""Kill an isolated server after S3 success but before the large WAL checkpoint."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

from botocore.exceptions import ClientError
from check_bodies import check
from local_store import test_certificate
from recovery import server


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder).resolve()
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
        db_key_file=str(root / "key"), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
        users=[], protected_buckets=[])))
    bucket = dict(Bucket="archive")
    obj = dict(**bucket, Key="large")
    marker = root / "db" / "awaiting-checkpoint"
    with (root / "audit").open("wb") as log, server(root / "db", fault="pause-checkpoint",
                                                    security=root, error_log=log) as (s3, proc):
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        prior = s3.put_object(**obj, Body=b"original", ObjectLockLegalHoldStatus="ON")
        upload = s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256", ObjectLockLegalHoldStatus="ON")
        session = dict(**obj, UploadId=upload["UploadId"])
        parts = []
        digest = hashlib.sha256()
        for n in (1, 2):
            data = os.urandom(16 * 1024**2)
            digest.update(data)
            part = s3.upload_part(**session, PartNumber=n, Body=data, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=n, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
        completed = s3.complete_multipart_upload(**session, IfMatch=prior["ETag"], MultipartUpload=dict(Parts=parts))
        deadline = time.monotonic() + 5
        while not marker.exists():
            assert time.monotonic() < deadline, "not paused before checkpoint"
            time.sleep(0.02)
        assert (root / "db" / "cutie.db-wal").stat().st_size > 32 * 1024**2
        assert s3.head_object(**obj)["VersionId"] == completed["VersionId"]
        proc.kill()
        proc.wait(timeout=10)
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    done, = [e for e in events if e["request"]["operation"] == "CompleteMultipartUpload"]
    assert done["status"] == 200 and done["result"]["checkpoint_deferred"] is True
    # Only copy the stopped directory, including its committed WAL.
    shutil.copytree(root / "db", root / "copy")
    report = check(root / "copy", "archive", profile=profile)
    assert report["history"]["bodies"] == 2 and report["pending"]["uploads"] == 0
    with (root / "audit").open("ab") as log, server(root / "copy", security=root, error_log=log) as (s3, _):
        versions = s3.list_object_versions(**bucket)["Versions"]
        assert [v["VersionId"] for v in versions] == [completed["VersionId"], prior["VersionId"]]
        for v in versions:
            assert s3.get_object_legal_hold(**obj, VersionId=v["VersionId"])["LegalHold"]["Status"] == "ON"
        assert s3.get_object(**obj, VersionId=prior["VersionId"])["Body"].read() == b"original"
        read = s3.get_object(**obj, ChecksumMode="ENABLED")
        assert read["ChecksumSHA256"] == completed["ChecksumSHA256"]
        assert hashlib.sha256(read["Body"].read()).digest() == digest.digest()
        try:
            s3.complete_multipart_upload(**session, MultipartUpload=dict(Parts=parts))
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "NoSuchUpload"
        else:
            raise AssertionError("committed upload reused")
        s3.put_object(**bucket, Key="next", Body=b"after crash")
    print("Acknowledged encrypted WAL survived pre-checkpoint kill, held versions and SHA256 verified")
