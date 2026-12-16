"""Exercise the actual acknowledged journal while HTTPS requests overlap."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server, tls_workers


@contextmanager
def collector(command, tips):
    args = ["--anchor", tips[-1]] if tips else []
    proc = subprocess.Popen([*command, *args], stdout=subprocess.PIPE, text=True)
    try:
        assert select.select([proc.stdout], [], [], 5)[0]
        assert proc.stdout.readline().strip() == "ready"
        yield
    finally:
        proc.terminate()
        tips.extend(proc.communicate(timeout=5)[0].splitlines())
        assert proc.returncode == 0


def burst(pool, operation):
    barrier = threading.Barrier(4, timeout=5)

    def together(number):
        barrier.wait()
        return operation(number)

    return list(pool.map(together, range(4)))


def refused(code, operation, **params):
    try:
        operation(**params)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == code, exc
        return
    raise AssertionError(operation.__name__)


if os.name != "posix":
    sys.exit(0)

with tempfile.TemporaryDirectory(dir="/tmp") as directory, ThreadPoolExecutor(4) as pool:
    root = Path(directory)
    test_certificate(root / "cert", root / "private")
    for name in ("database", "mac"):
        (root / name).write_bytes(secrets.token_bytes(32))
        (root / name).chmod(0o600)
    path = str(root / "events")
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"),
        db_key_file=str(root / "database"), hybrid_only=False, users=[], protected_buckets=[],
        audit_socket=path, audit_ack_timeout_ms=600)))
    verify = [sys.executable, "tools/audit_log.py", root / "journal", "--key-file", root / "mac"]
    collect = [*verify, "--socket", path, "--ack"]
    tips = []
    bucket = dict(Bucket="journal")
    with ExitStack() as stack:
        initial = stack.enter_context(ExitStack())
        initial.enter_context(collector(collect, tips))
        stderr = root / "server.log"
        log = stack.enter_context(stderr.open("wb"))
        client, _ = stack.enter_context(server(root / "data", security=root, error_log=log))
        workers = tls_workers(stack, client, root, 4)
        client.create_bucket(**bucket, ObjectLockEnabledForBucket=True)

        def write(n):
            return workers[n % 4].put_object(**bucket, Key=str(n), Body=bytes([n]), IfNoneMatch="*")["VersionId"]

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as partial:
            partial.connect(path)
            partial.sendall(b'{"event":')
            ids = burst(pool, write)
            partial.settimeout(3)
            assert not partial.recv(32)
        # A peer that disconnected halfway through a record must not stop collection.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as malformed:
            malformed.settimeout(3)
            malformed.connect(path)
            malformed.sendall(b'{"event":')
            malformed.shutdown(socket.SHUT_WR)
            assert not malformed.recv(32)
        initial.close()
        assert len(tips) == 11
        burst(pool, lambda n: refused(503, workers[n].put_object, **bucket,
                                     Key=str(n), Body=b"unconfirmed"))
        with collector(collect, tips):
            def read(n):
                result = workers[n].get_object(**bucket, Key=str(n))
                assert result["VersionId"] == ids[n] and result["Body"].read() == bytes([n])
            burst(pool, read)
            assert len(client.list_object_versions(**bucket)["Versions"]) == 4
            burst(pool, lambda n: write(n + 4))
            assert len(client.list_object_versions(**bucket)["Versions"]) == 8

    report = json.loads(subprocess.check_output([*verify, "--anchor", tips[-1], "--reconcile"]))
    assert report["matched"] == 15 and len(tips) == 31, report
    print("Parallel audit receipts, four rejected overwrites, live restart and 15 verified pairs passed")

    def compare(*files, success=False):
        args = [*verify, "--anchor", tips[-1], "--reconcile"]
        for file in files:
            args.extend(["--server-log", file])
        result = subprocess.run(args, capture_output=True, timeout=10)
        assert (result.returncode == 0) == success, result
        assert b"access_key_sha256" not in result.stdout and b"journal.sock" not in result.stdout
        return json.loads(result.stdout)["responses"]

    # The stopped collector missed both sides of four requests. The journal
    # alone still has a complete MAC chain and no unmatched authenticated events.
    records = [json.loads(line) for line in stderr.read_bytes().splitlines() if line.startswith(b"{")]
    refused_ids = {r["id"] for r in records if r["status"] == 503}
    assert len(refused_ids) == 4
    gaps = compare(stderr)
    assert gaps["identical"] == 15 and gaps["missing_from_journal"] == 4
    assert set(gaps["sample_ids"]) == refused_ids
    delivered = [r for r in records if r["id"] not in refused_ids]
    early, late = root / "early.log", root / "late.log"

    def write_log(path, rows):
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))

    write_log(early, delivered[:6])
    write_log(late, delivered[6:])
    assert compare(late, early, success=True)["identical"] == 15
    assert compare(late)["missing_from_server"] == 6
    assert compare(late, early, early)["duplicate_server"] == 6
    write_log(early, [dict(delivered[0], status=500), *delivered[1:6]])
    altered = compare(early, late)
    assert altered["different"] == 1 and altered["sample_ids"] == [delivered[0]["id"]]
    early.write_bytes(b'{"event":"s3","private":"not-for-output"')
    bad = subprocess.run([*verify, "--reconcile", "--server-log", early], capture_output=True)
    assert bad.returncode and not bad.stdout and b"not-for-output" not in bad.stderr
    print("Server log comparison found all four absent responses, rotations, duplicates and changed status")

    # Committed result fields must not change the authenticated request fingerprint.
    with collector(collect, tips), stderr.open("ab") as log, server(
            root / "data", security=root, error_log=log) as (client, _):
        batch = client.delete_objects(**bucket, Delete={"Objects": [
            {"Key": "0", "ETag": "stale"}, {"Key": "1", "VersionId": ids[1]}]})
        assert len(batch["Errors"]) == len(batch["Deleted"]) == 1
    report = json.loads(subprocess.check_output([*verify, "--anchor", tips[-1], "--reconcile"]))
    assert report["matched"] == 16 and report["mismatched_requests"] == 0, report
    assert compare(stderr)["identical"] == 16
    print("Partial batch deletion reconciled with the authenticated journal")

    # Stream checkpoints to a file so a full stdout pipe cannot stall fsync receipts.
    prefix = root / "rotating"
    transcript = root / "rotation.log"
    manifest = root / "rotation.json"
    source = [sys.executable, "tools/audit_log.py", prefix, "--key-file", root / "mac"]
    with transcript.open("xb") as output:
        transcript.chmod(0o600)
        proc = subprocess.Popen([*source, "--socket", path, "--ack", "--rotate-mib", "1"], stdout=output)
        try:
            deadline = time.monotonic() + 5
            while not transcript.stat().st_size and time.monotonic() < deadline and proc.poll() is None:
                time.sleep(0.01)
            assert transcript.read_bytes() == b"ready\n"
            with ExitStack() as active:
                log = active.enter_context(stderr.open("wb"))
                main, _ = active.enter_context(server(root / "data", security=root, error_log=log))
                workers = tls_workers(active, main, root, 4)

                def read_version(n):
                    for _ in range(350):
                        head = workers[n].head_object(**bucket, Key="0", VersionId=ids[0])
                        assert head["VersionId"] == ids[0]

                burst(pool, read_version)
        finally:
            proc.terminate()
            assert proc.wait(timeout=5) == 0
    trusted = hashlib.sha256(transcript.read_bytes()).hexdigest()
    sealed = json.loads(subprocess.check_output([
        *source, "--create-manifest", manifest, "--rotation-log", transcript, "--rotation-sha256", trusted]))
    assert sealed["journals"] >= 2, sealed
    summary = json.loads(subprocess.check_output([
        sys.executable, "tools/audit_log.py", "--manifest", manifest,
        "--manifest-sha256", sealed["manifest_sha256"], "--reconcile", "--server-log", stderr]))
    assert summary["matched"] == summary["responses"]["identical"] == 1400, summary
    print("Concurrent HTTPS reads reconciled over", sealed["journals"], "rotated journals")
