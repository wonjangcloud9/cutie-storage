"""Run only on a fresh, isolated 64 MiB test mount. Never fill the host filesystem."""
import json
from concurrent.futures import ThreadPoolExecutor
import time
from botocore.exceptions import ClientError
import os
import secrets
import signal
import subprocess
from functools import partial
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

from local_store import test_certificate
from recovery import (assert_completed, assert_original, check_integrity,
                      expect_full, prepare, release, secret, server)

MIB = 1024 * 1024


def available(path):
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize


def preflight(folder, security):
    launch = partial(server, security=security)
    bucket = dict(Bucket="preflight")
    obj = dict(**bucket, Key="private-source")
    payload = b"V" * (4 * MIB)
    with launch(folder) as (client, _):
        client.create_bucket(**bucket)
        client.put_object(**obj, Body=payload)
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret,
               CUTIE_DATA=str(folder))
    env.pop("CUTIE_SECURITY_FILE", None)
    if security:
        env["CUTIE_SECURITY_FILE"] = str(security / "profile.json")
    cmd = [release, "--check-versioning", bucket["Bucket"]]
    plan = json.loads(subprocess.check_output(cmd, env=env, timeout=10))
    assert plan["sufficient"] and plan["inventory"]["body_bytes"] == len(payload)
    with launch(folder) as (client, _):
        with tempfile.TemporaryFile(dir=folder) as reserve:
            # Enough space for the body alone, insufficient for WAL and checkpoint.
            chunk = b"R" * MIB
            for _ in range(64):
                if available(folder) < 8 * MIB:
                    break
                reserve.write(chunk)
                reserve.flush()
            os.fsync(reserve.fileno())
            low = subprocess.run(cmd, env=env, capture_output=True, timeout=10)
            assert low.returncode != 0 and b"private-source" not in low.stdout
            report = json.loads(low.stdout)
            free = report["space"]["available_bytes"]
            assert len(payload) < free < report["estimated_required_bytes"]
            assert not report["sufficient"] and report["shortfall_bytes"] == report["estimated_required_bytes"] - free
            wal = folder / "cutie.db-wal"
            before = wal.stat().st_size
            try:
                client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
                raise AssertionError("versioning enabled below headroom threshold")
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "InvalidRequest", exc
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 400
            assert wal.stat().st_size == before
            assert "Status" not in client.get_bucket_versioning(**bucket)
            assert client.get_object(**obj)["Body"].read() == payload
            print("Versioning refused before WAL growth", free, report["estimated_required_bytes"])
    with launch(folder) as (client, _):
        assert "Status" not in client.get_bucket_versioning(**bucket)
        client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
    with launch(folder) as (client, _):
        assert client.get_object(**obj, VersionId="null")["Body"].read() == payload
        assert client.get_bucket_versioning(**bucket)["Status"] == "Enabled"
    print("Versioning retry after releasing reservation passed")


def write_guard(folder, security):
    """Hold space on the private mount only. Verify recovery without a restart."""
    obj = dict(Bucket="reserve", Key="receipt")
    with patch.dict(os.environ, CUTIE_RESERVE_MIB="2"), server(folder, security=security) as (client, _):
        client.create_bucket(Bucket="reserve")
        client.put_object(**obj, Body=b"original")
        with tempfile.TemporaryFile(dir=folder) as scratch:
            block = b"Q" * MIB
            for _ in range(64):
                if available(folder) < 8 * MIB:
                    break
                scratch.write(block)
                scratch.flush()
            os.fsync(scratch.fileno())
            assert 6 * MIB < available(folder) < 8 * MIB
            wal = folder / "cutie.db-wal"
            before = wal.stat().st_size
            try:
                client.put_object(**obj, Body=block)
                raise AssertionError("large write admitted below configured reserve")
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "ServiceUnavailable", exc
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
            assert wal.stat().st_size == before
            assert client.get_object(**obj)["Body"].read() == b"original"
            client.put_object(Bucket="reserve", Key="small", Body=b"small")
        client.put_object(**obj, Body=block)
        assert client.get_object(**obj)["Body"].read() == block
    print("Admission before WAL growth, smaller write and in-process retry passed")


def exhaust_after_check(folder, security):
    from version_capacity import bucket, obj, enable, verify

    launch = partial(server, security=security)
    data = secrets.token_bytes(10 * MIB)
    with launch(folder) as (client, _):
        client.create_bucket(**bucket)
        previous = client.put_object(**obj, Body=data, ChecksumAlgorithm="SHA256",
                                     Metadata={"generation": "original"})
    marker = folder / "checked"
    wal = folder / "cutie.db-wal"
    with launch(folder, "version-space", capture_errors=True) as (client, proc):
        with tempfile.TemporaryFile(dir=folder) as reserve, ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(expect_full, client.put_bucket_versioning, **enable)
            deadline = time.monotonic() + 6
            while not marker.exists():
                if task.done():
                    task.result()
                    raise AssertionError("capacity check was not reached")
                assert time.monotonic() < deadline
                time.sleep(0.01)
            before = wal.stat().st_size
            for _ in range(64):
                if available(folder) <= 2 * MIB:
                    break
                reserve.write(b"R" * MIB)
                reserve.flush()
            os.fsync(reserve.fileno())
            assert 0 < available(folder) <= 2 * MIB
            marker.unlink()
            task.result(timeout=15)
            assert available(folder) == 0 and wal.stat().st_size > before
            verify(client, data, previous, False)
            proc.kill()
            proc.wait(timeout=10)
    assert "storage error: SQLITE_FULL" in proc.stderr.read()
    with launch(folder) as (client, _):
        verify(client, data, previous, False)
        client.put_bucket_versioning(**enable)
    with launch(folder) as (client, _):
        verify(client, data, previous, True)
    print("Versioning WAL exhaustion after successful check, crash and retry passed")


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


def stage_full(folder, security):
    """After 100 Continue, consume space on this isolated volume only."""
    import select
    import socket
    import ssl
    from urllib.parse import urlsplit

    obj = dict(Bucket="frames", Key="retained")
    with patch.dict(os.environ, CUTIE_PUT_MIB="33", CUTIE_RESERVE_MIB="0"), server(
        folder, security=security, error_log=subprocess.DEVNULL
    ) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        prior = client.put_object(**obj, Body=b"previous", ObjectLockLegalHoldStatus="ON")
        url = urlsplit(client.generate_presigned_url("put_object", Params=obj))
        raw = socket.create_connection((url.hostname, url.port), timeout=10)
        ctx = ssl.create_default_context(cafile=str(security / "cert"))
        with ctx.wrap_socket(raw, server_hostname=url.hostname) as conn, conn.makefile("rb") as stream:
            conn.sendall((f"PUT {url.path}?{url.query} HTTP/1.1\r\nHost: {url.netloc}\r\n"
                          f"Content-Length: {33*MIB}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").encode())
            assert stream.readline().split()[1] == b"100"
            while stream.readline() not in (b"\r\n", b""):
                pass
            with tempfile.TemporaryFile(dir=folder) as reserve:
                block = b"R" * MIB
                for _ in range(64):
                    if available(folder) < 2 * MIB:
                        break
                    reserve.write(block)
                    reserve.flush()
                os.fsync(reserve.fileno())
                assert 0 < available(folder) <= 2 * MIB
                for _ in range(20):
                    conn.sendall(block[:MIB // 4])
                    if select.select([conn], [], [], 0.1)[0]:
                        break
                assert stream.readline().split()[1] == b"503"
        assert not list(folder.glob(".upload-*"))
        saved = client.get_object(**obj)
        assert saved["VersionId"] == prior["VersionId"]
        assert saved["ObjectLockLegalHoldStatus"] == "ON"
        assert saved["Body"].read() == b"previous"
        client.put_object(**obj, Body=b"retry")
    with server(folder, security=security, error_log=subprocess.DEVNULL) as (client, _):
        assert client.get_object(**obj)["Body"].read() == b"retry"
        assert client.get_object(**obj, VersionId=prior["VersionId"])["Body"].read() == b"previous"
    print("Temporary upload exhaustion after admission, encrypted hold, retry and restart passed")


def lock_full(folder, security):
    """A failed metadata rewrite must leave both original protections in place."""
    from datetime import UTC, datetime, timedelta

    obj = dict(Bucket="protected", Key="evidence")
    payload = secrets.token_bytes(6 * MIB + 1)
    until = datetime.now(UTC).replace(microsecond=0) + timedelta(days=1)
    launch = partial(server, security=security)
    with launch(folder) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        held = client.put_object(**obj, Body=payload, ObjectLockLegalHoldStatus="ON",
                                 ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)
    target = dict(**obj, VersionId=held["VersionId"])

    def verify(status):
        saved = client.get_object(**target)
        assert saved["ObjectLockLegalHoldStatus"] == status
        assert saved["ObjectLockMode"] == "COMPLIANCE"
        assert saved["ObjectLockRetainUntilDate"] == until
        assert saved["Body"].read() == payload

    with tempfile.TemporaryFile(dir=folder) as reserve, launch(folder, capture_errors=True) as (client, proc):
        verify("ON")
        for _ in range(64):
            if available(folder) < 3 * MIB:
                break
            reserve.write(b"Q" * MIB)
            reserve.flush()
        os.fsync(reserve.fileno())
        assert 0 < available(folder) <= 3 * MIB
        expect_full(client.put_object_legal_hold, **target, LegalHold={"Status":"OFF"})
        proc.kill()
        proc.wait(timeout=10)
        assert "SQLITE_FULL" in proc.stderr.read()
    with launch(folder) as (client, _):
        verify("ON")
        for status in ("OFF", "ON"):
            client.put_object_legal_hold(**target, LegalHold={"Status":status})
            verify(status)
    print("Legal hold WAL exhaustion, process kill, COMPLIANCE preservation and retry passed")


def consume_recovery_space(dest, competing):
    for _ in range(64):
        if available(dest) < 18 * MIB:
            break
        competing.write(b"x" * MIB)
        competing.flush()
    os.fsync(competing.fileno())
    assert 15 * MIB < available(dest) < 22 * MIB


def recovery_floor(dest, security):
    """Reduce space only on the isolated mount, after the live view is pinned."""
    source = security / "live"
    key = security / "recovery-key"
    key.write_bytes(secrets.token_bytes(32))
    config = security / "recovery.json"
    config.write_text(json.dumps({"db_key_file": str(key)}))
    env = dict(os.environ, CUTIE_SECURITY_FILE=str(config),
               CUTIE_DATA=str(dest / "first"), CUTIE_RECOVERY_RESERVE_MIB="22")
    for name in ("CUTIE_ACCESS_KEY", "CUTIE_SECRET_KEY"):
        env.pop(name, None)
    cmd = [release, "--snapshot", source / "cutie.db", security / "profile.json"]
    obj = {"Bucket": "evidence", "Key": "held"}
    data = secrets.token_bytes(4 * MIB)
    with server(source, security=security, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="evidence", ObjectLockEnabledForBucket=True)
        version = s3.put_object(**obj, Body=data, ObjectLockLegalHoldStatus="ON")
        with tempfile.TemporaryFile(dir=dest) as competing, subprocess.Popen(
                cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
            line = worker.stderr.readline()
            assert line.strip() == b"Snapshot read view pinned", line
            worker.send_signal(signal.SIGSTOP)
            try:
                consume_recovery_space(dest, competing)
            finally:
                worker.send_signal(signal.SIGCONT)
            out, error = worker.communicate(timeout=60)
            assert worker.returncode and b"recovery reserve exhausted" in error, error
            assert not out and not (dest / "first" / "cutie.db").exists()
            assert (dest / "first" / "cutie.snapshot").is_file()
        reply = s3.get_object(**obj, VersionId=version["VersionId"])
        assert reply["ObjectLockLegalHoldStatus"] == "ON" and reply["Body"].read() == data
        env["CUTIE_DATA"] = str(dest / "retry")
        report = subprocess.check_output(cmd, env=env, timeout=60)
        assert json.loads(report.splitlines()[0])["verified"]
        assert json.loads(subprocess.check_output([release, "--check-all"], env=env, timeout=60))["verified"]
    print("Snapshot reserve exhausted after pin, no published DB, held source and fresh retry verified")
    # Pause the sender after admission. A failed receive must leave no generation
    # or temporary copy and the identical authenticated stream must be retryable.
    transport = security / "transport"
    transport.write_bytes(secrets.token_bytes(32))
    transport.chmod(0o600)
    archive = dest / "archive"
    archive.mkdir(mode=0o700)
    tool = [sys.executable, "tools/standby.py", "--key-file", transport, "--stream", "space"]
    digest = json.loads(report.splitlines()[-1])["snapshot_sha256"]
    payload = subprocess.check_output([*tool, "send", dest / "retry" / "cutie.db",
                                       "--generation", "1", "--sha256", digest], env=env, timeout=30)
    receive = [*tool, "receive", "--root", archive, "--binary", release,
               "--max-bytes", str(len(payload)), "--timeout", "30"]
    with tempfile.TemporaryFile(dir=dest) as competing, subprocess.Popen(
            receive, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
        offset = MIB + 4096
        worker.stdin.write(payload[:offset])
        worker.stdin.flush()
        for _ in range(500):
            if any(p.stat().st_size >= MIB for p in archive.glob(".incoming-*/cutie.db")):
                break
            time.sleep(0.01)
        else:
            raise AssertionError("no staged first block")
        consume_recovery_space(dest, competing)
        out, error = worker.communicate(payload[offset:], timeout=45)
        assert worker.returncode and b"recovery reserve exhausted" in error, error
        assert not out and set(os.listdir(archive)) == {".lock"}
    receipt = subprocess.check_output(receive, input=payload, env=env, timeout=45)
    assert json.loads(receipt)["snapshot_sha256"] == digest
    print("Mid-stream reserve exhaustion, archive cleanup and identical generation retry passed")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve(strict=True)
    info = os.statvfs(root)
    if (not root.is_mount() or (sys.platform == "linux" and any(root.iterdir())) or root == root.parent or
            not 60 * MIB <= info.f_blocks * info.f_frsize <= 64 * MIB or
            available(root) < 55 * MIB):
        raise SystemExit("Requires a fresh isolated 64 MiB mount")
    with tempfile.TemporaryDirectory(dir=root) as directory:
        preflight(Path(directory), None)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        write_guard(Path(directory), None)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        exhaust_after_check(Path(directory), None)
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
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            recovery_floor(Path(isolated), security)
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            preflight(Path(isolated), security)
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            write_guard(Path(isolated), security)
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            exhaust_after_check(Path(isolated), security)
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            stage_full(Path(isolated), security)
        with tempfile.TemporaryDirectory(dir=root) as isolated:
            lock_full(Path(isolated), security)
        exercise(Path(directory), security)
