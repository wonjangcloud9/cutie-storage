"""Read-only body verification on isolated restore copies."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile

from local_store import binary, start, test_certificate
from recovery import test_binary


def check(folder, bucket, *, profile=None, verified=True):
    env = dict(os.environ, CUTIE_DATA=str(folder), CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32))
    env.pop("CUTIE_SECURITY_FILE", None)
    if profile:
        env["CUTIE_SECURITY_FILE"] = str(profile)
    result = subprocess.run([binary, "--check-bodies", bucket], env=env, capture_output=True, timeout=90)
    assert b"private-name" not in result.stdout + result.stderr
    assert (result.returncode == 0) == verified, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["verified"] is verified
    return report


def digest(folder):
    return hashlib.sha256((folder / "cutie.db").read_bytes()).digest()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "source"
        bucket = dict(Bucket="archive")
        obj = dict(**bucket, Key="private-name")
        with start(source, Path(os.getenv("CUTIE_PRE_BODIES_BIN", binary))) as (s3, _, _):
            s3.create_bucket(**bucket)
            s3.put_object(**obj, Body=b"")
        assert check(source, "archive")["live"]["bodies"] == 1
        with start(source) as (s3, _, _):
            s3.put_bucket_versioning(**bucket, VersioningConfiguration=dict(Status="Enabled"))
            upload = s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
            session = dict(**obj, UploadId=upload["UploadId"])
            parts = []
            size = 5 * 1024 * 1024 + 11
            for n, block in enumerate([os.urandom(size), b"end"], 1):
                part = s3.upload_part(**session, Body=block, PartNumber=n, ChecksumAlgorithm="SHA256")
                parts.append(dict(PartNumber=n, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
            s3.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
            s3.delete_object(**obj)
            s3.put_object(**bucket, Key="live", Body=b"data", ChecksumAlgorithm="CRC32")
            s3.create_multipart_upload(**bucket, Key="empty")
            pending = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")["UploadId"])
            s3.upload_part(**pending, PartNumber=1, Body=b"pending", ChecksumAlgorithm="CRC32")
            s3.create_bucket(Bucket="separate")
            s3.create_multipart_upload(Bucket="separate", Key="another")
        before = digest(source)
        good = check(source, "archive")
        assert good["pending"] == dict(uploads=2, parts=1, verified_bytes=7, mismatched=0)
        assert check(source, "separate")["pending"] == dict(uploads=1, parts=0, verified_bytes=0, mismatched=0)
        assert good["live"]["verified_bytes"] == 4 and good["history"]["verified_bytes"] == size + 7
        assert good["history"]["bodies"] == 3 and before == digest(source)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        profile = root / "profile.json"
        profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                                           db_key_file=str(root / "key"), hybrid_only=False, users=[], protected_buckets=[])))
        encrypted = root / "encrypted"
        env = dict(os.environ, CUTIE_DATA=str(encrypted), CUTIE_ACCESS_KEY="test",
                   CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_SECURITY_FILE=str(profile))
        subprocess.run([binary, "--encrypt-copy", source / "cutie.db"], env=env, check=True, timeout=30)
        assert check(encrypted, "archive", profile=profile) == good
        for point in ["file-synced", "link-synced"]:
            interrupted = root / point
            crash_env = dict(env, CUTIE_TEST_FAULT=point, CUTIE_DATA=str(interrupted),
                             CUTIE_TEST_SOURCE=str(source / "cutie.db"))
            result = subprocess.run([test_binary(), "--ignored", "--exact", "recovery::convert"],
                                    env=crash_env, capture_output=True, timeout=30)
            assert result.returncode == 86, result.stderr
            staging = interrupted / "cutie.encrypting"
            final = interrupted / "cutie.db"
            assert staging.exists() and final.exists() == (point == "link-synced")
            if final.exists():
                assert final.samefile(staging)
                assert check(interrupted, "archive", profile=profile) == good
            refused = subprocess.run([binary], env=dict(crash_env, CUTIE_BIND="127.0.0.1:0"),
                                     capture_output=True, timeout=10)
            assert refused.returncode and b"unfinished encrypted copy" in refused.stderr
            assert digest(source) == before
        print("Interrupted encrypted conversion refused startup before and after final link")
        for i, (sql, field) in enumerate([
            ("UPDATE upload_parts SET data=zeroblob(length(data))", "pending"),
            ("UPDATE history SET data=zeroblob(length(data)) WHERE sha256 IS NOT NULL", "history"),
            ("UPDATE history SET sha256='bad' WHERE sha256 IS NOT NULL", "history"),
            ("UPDATE objects SET data=zeroblob(4) WHERE key='live'", "live"),
            ("UPDATE object_checksums SET crc32='bad'", "live"),
            ("UPDATE history_parts SET sha256='incorrect' WHERE number=1", "history"),
            ("UPDATE history_parts SET sha256=NULL WHERE number=2", "history"),
            ("DELETE FROM history_parts", "missing_layout"),
            ("DELETE FROM objects WHERE key='live'", "projection_errors"),
            ("UPDATE objects SET mime='stale'", "projection_errors"),
        ]):
            damaged = root / str(i)
            shutil.copytree(source, damaged)
            db = sqlite3.connect(damaged / "cutie.db")
            # Simulate an inconsistent offline restore on a disposable fixture.
            db.create_function("cutie_history_writer", 0, lambda: 1)
            with db:
                assert db.execute(sql).rowcount
            db.close()
            before = digest(damaged)
            with tempfile.TemporaryDirectory(dir=root) as rejected:
                proc = subprocess.run([binary, "--encrypt-copy", damaged / "cutie.db"],
                                      env=dict(env, CUTIE_DATA=rejected), timeout=30, capture_output=True, check=False)
                assert proc.returncode and not (Path(rejected) / "cutie.db").exists()
                assert b"private-name" not in proc.stderr + proc.stdout
            report = check(damaged, "archive", verified=False)
            assert before == digest(damaged)
            if field == "projection_errors":
                assert report[field] == 1
            elif field == "missing_layout":
                assert report["history"][field] == 1
            else:
                assert report[field]["mismatched"] == 1
        print("Body verification passed encrypted copy and rejected ten inconsistent restore fixtures")

        # The legacy exception is limited to missing part boundaries. It
        # must still check live objects and pending parts that can be read.
        legacy = root / "pre-layout"
        shutil.copytree(source, legacy)
        with sqlite3.connect(legacy / "cutie.db") as db:
            for table in ("completed_parts", "history_parts", "object_parts"):
                db.execute(f"DROP TABLE {table}")
            assert db.execute("UPDATE upload_parts SET data=zeroblob(length(data))").rowcount
        db.close()
        rejected = root / "legacy-blocked"
        proc = subprocess.run([binary, "--encrypt-legacy-copy", legacy / "cutie.db"],
                              env=dict(env, CUTIE_DATA=str(rejected)), capture_output=True, timeout=30, check=False)
        assert proc.returncode and b"cannot be verified" in proc.stderr
        assert not (rejected / "cutie.db").exists()
        print("Legacy conversion refused a damaged staged part even without multipart layouts")
