"""Optional 300 MiB managed upload, encrypted restore and legal hold. Allow 5 GiB free."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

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
        s3.upload_file(str(root / "report"), **obj, ExtraArgs={
            "CacheControl": "private", "ContentDisposition": 'attachment; filename="report.bin"',
            "ObjectLockLegalHoldStatus": "ON"})
        version = s3.head_object(**obj)["VersionId"]
        s3.put_object(**obj, Body=b"replacement")
    shutil.copytree(root / "db", root / "restore")
    report = check(root / "restore", obj["Bucket"], profile=root / "profile.json")
    assert report["history"]["verified_bytes"] == 300 * 1024 * 1024 + len(b"replacement")
    assert report["live"]["verified_bytes"] == len(b"replacement")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == b"replacement"
        old = s3.get_object(**obj, VersionId=version)
        assert old["CacheControl"] == "private" and old["ContentDisposition"] == 'attachment; filename="report.bin"'
        assert old["ObjectLockLegalHoldStatus"] == "ON"
        actual = hashlib.sha256()
        for block in old["Body"].iter_chunks(1024 * 1024):
            actual.update(block)
        assert actual.digest() == expected.digest()
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("300 MiB managed upload, offline body check, encrypted restart, retained version SHA256 and headers passed")
