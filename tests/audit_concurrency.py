"""Exercise the actual acknowledged journal while HTTPS requests overlap."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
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

from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server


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
        client, _ = stack.enter_context(server(root / "data", security=root))
        client.create_bucket(**bucket, ObjectLockEnabledForBucket=True)

        def write(n):
            return client.put_object(**bucket, Key=str(n), Body=bytes([n]), IfNoneMatch="*")["VersionId"]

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
        burst(pool, lambda n: refused(503, client.put_object, **bucket,
                                     Key=str(n), Body=b"unconfirmed"))
        with collector(collect, tips):
            def read(n):
                result = client.get_object(**bucket, Key=str(n))
                assert result["VersionId"] == ids[n] and result["Body"].read() == bytes([n])
            burst(pool, read)
            assert len(client.list_object_versions(**bucket)["Versions"]) == 4
            burst(pool, lambda n: write(n + 4))
            assert len(client.list_object_versions(**bucket)["Versions"]) == 8

    report = json.loads(subprocess.check_output([*verify, "--anchor", tips[-1], "--reconcile"]))
    assert report["matched"] == 15 and len(tips) == 31, report
    print("Parallel audit receipts, four rejected overwrites, live restart and 15 verified pairs passed")
