"""Optional 300 MiB managed upload, encrypted restore and legal hold. Allow 5 GiB free."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

from botocore.exceptions import ReadTimeoutError

from check_bodies import check
from local_store import test_certificate
from recovery import server


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=True, users=[], protected_buckets=[])))
    obj = dict(Bucket="archive", Key="report.bin")
    expected = hashlib.sha256()
    with (root / "report").open("wb") as out:
        for n in range(300):
            block = os.urandom(1024 * 1024)
            expected.update(block)
            out.write(block)
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        attempt = os.urandom(16).hex()
        timed_out = False
        try:
            s3.upload_file(str(root / "report"), **obj, ExtraArgs={
                "CacheControl": "private", "ContentDisposition": 'attachment; filename="report.bin"',
                "Metadata": {"attempt": attempt}, "ObjectLockLegalHoldStatus": "ON"})
        except ReadTimeoutError:
            # Preserve the original failure even when the write is later visible.
            timed_out = True
            deadline = time.monotonic() + 30
            while not s3.list_object_versions(Bucket=obj["Bucket"], Prefix=obj["Key"]).get("Versions"):
                if time.monotonic() >= deadline:
                    print("No version observed within 30 seconds after SDK timeout")
                    raise
                time.sleep(0.25)
        head = s3.head_object(**obj)
        assert head["Metadata"]["attempt"] == attempt
        assert head["ContentLength"] == 300 * 1024 * 1024
        version = head["VersionId"]
        s3.put_object(**obj, Body=b"replacement")
    shutil.copytree(root / "db", root / "restore")
    report = check(root / "restore", obj["Bucket"], profile=root / "profile.json")
    assert report["history"]["verified_bytes"] == 300 * 1024 * 1024 + len(b"replacement")
    assert report["live"]["verified_bytes"] == len(b"replacement")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == b"replacement"
        old = s3.get_object(**obj, VersionId=version)
        assert old["CacheControl"] == "private" and old["ContentDisposition"] == 'attachment; filename="report.bin"'
        assert old["ObjectLockLegalHoldStatus"] == "ON" and old["Metadata"]["attempt"] == attempt
        actual = hashlib.sha256()
        for block in old["Body"].iter_chunks(1024 * 1024):
            actual.update(block)
        assert actual.digest() == expected.digest()
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    if timed_out:
        raise AssertionError("SDK timeout, but committed version, hold and SHA256 verified after restore")
    completion, = [e for e in events if (e["request"] or {}).get("operation") == "CompleteMultipartUpload"]
    times = completion["result"]["multipart_ms"]
    assert 0 <= times["total"] - sum(v for k, v in times.items() if k != "total") < 8
    print("Completion phases (ms)", times)
    print("300 MiB managed upload, offline body check, encrypted restart, retained version SHA256 and headers passed")
