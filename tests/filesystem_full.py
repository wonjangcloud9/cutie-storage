"""Run only on a fresh, isolated 64 MiB test mount. Never fill the host filesystem."""
import json
import os
import secrets
import subprocess
from functools import partial
from pathlib import Path
import sys
import tempfile

from local_store import test_certificate
from recovery import (assert_completed, assert_original, check_integrity,
                      expect_full, prepare, release, secret, server)

MIB = 1024 * 1024


def available(path):
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize


def exercise(folder, security=None):
    launch = partial(server, security=security)
    with launch(folder) as (client, _):
        session, parts, previous = prepare(client)
        if security:
            bucket = dict(Bucket=session["Bucket"])
            client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
            client.put_object_lock_configuration(**bucket, ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}}})
    completion = dict(**session, MultipartUpload={"Parts": parts}, IfMatch=previous["ETag"])
    wal = folder / "cutie.db-wal"
    with launch(folder, capture_errors=True) as (client, proc):
        assert_original(client, session, parts, previous)
        before = wal.stat().st_size
        # Reserve capacity with a disposable file, leaving room for a partial WAL write.
        with tempfile.TemporaryFile(dir=folder) as reserve:
            chunk = b"R" * MIB
            for _ in range(64):
                if available(folder) <= 2 * MIB:
                    break
                reserve.write(chunk)
                reserve.flush()
            os.fsync(reserve.fileno())
            free = available(folder)
            assert 0 < free <= 2 * MIB, free
            expect_full(client.complete_multipart_upload, **completion)
            after = wal.stat().st_size
            remaining = available(folder)
            print(f"Free bytes {free} -> {remaining}, WAL bytes {before} -> {after}")
            assert after > before and remaining == 0
            assert_original(client, session, parts, previous)
            # No graceful checkpoint. Release only our reservation after the crash.
            proc.kill()
            proc.wait(timeout=10)
    diagnostics = proc.stderr.read()
    assert "storage error: SQLITE_FULL" in diagnostics, diagnostics
    with launch(folder) as (client, _):
        assert_original(client, session, parts, previous)
        if security:
            versions = client.list_object_versions(**bucket)["Versions"]
            assert [item["VersionId"] for item in versions] == ["null"]
        client.complete_multipart_upload(**completion)
    with launch(folder) as (client, _):
        assert_completed(client)
    if security:
        # Plain SQLite cannot check an encrypted database. Export to a fresh path
        # with SQLCipher's integrity and foreign key checks, then verify the copy.
        restored = security / "restored"
        profile = security / "profile.json"
        env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret,
                   CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(restored))
        subprocess.run([release, "--encrypt-copy", folder / "cutie.db", profile],
                       check=True, env=env, timeout=30)
        with launch(restored) as (client, _):
            assert_completed(client)
            versions = client.list_object_versions(**bucket)["Versions"]
            assert len(versions) == 2 and versions[-1]["VersionId"] == "null"
            assert client.head_object(**bucket, Key=session["Key"])["ObjectLockMode"] == "COMPLIANCE"
    else:
        check_integrity(folder)
    print("Filesystem full during WAL write, crash, retry and restart passed")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve(strict=True)
    info = os.statvfs(root)
    if (not root.is_mount() or (sys.platform == "linux" and any(root.iterdir())) or root == root.parent or
            not 60 * MIB <= info.f_blocks * info.f_frsize <= 64 * MIB or
            available(root) < 55 * MIB):
        raise SystemExit("Requires a fresh isolated 64 MiB mount")
    with tempfile.TemporaryDirectory(dir=root) as directory:
        exercise(Path(directory))
    with tempfile.TemporaryDirectory(dir=root) as directory, tempfile.TemporaryDirectory() as keys:
        security = Path(keys)
        test_certificate(security / "cert", security / "private")
        (security / "key").write_bytes(secrets.token_bytes(32))
        (security / "profile.json").write_text(json.dumps(dict(
            certificate=str(security / "cert"), private_key=str(security / "private"),
            db_key_file=str(security / "key"), hybrid_only=False, users=[], protected_buckets=[])))
        print("Repeating on TLS 1.3 with SQLCipher")
        exercise(Path(directory), security)
