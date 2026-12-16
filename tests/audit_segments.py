"""Exercise actual fsync receipts, segment limits and independent checkpoint recovery."""
import hashlib
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

tool = [sys.executable, "tools/audit_log.py"]
mib = 1024**2


def call(*args, ok=True):
    r = subprocess.run([*tool, *args], capture_output=True, timeout=15)
    assert (r.returncode == 0) == ok and b"Traceback" not in r.stderr, r
    return json.loads(r.stdout) if r.stdout else None


def send(event, success=True):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(str(endpoint))
        sock.sendall(event)
        sock.shutdown(socket.SHUT_WR)
        reply = sock.makefile("rb").read(32)
        assert reply == (hashlib.sha256(event).digest() if success else b"")


def run(name, collide=False):
    prefix = root / name
    first = root / f"{name}.00000001"
    second = root / f"{name}.00000002"
    if collide:
        second.symlink_to(key)
    output = root / f"{name}.tips"
    command = [prefix, "--key-file", key, "--socket", endpoint, "--ack", "--rotate-mib", "1"]
    with output.open("xb") as stream:
        output.chmod(0o600)
        proc = subprocess.Popen([*tool, *command], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert proc.stdout.readline() == b"ready\n"
            stream.write(b"ready\n")
            # Exactly 16 records fit. The request ends the first journal.
            for n in range(16):
                event = dict(event="audit_start", n=n) if n < 15 else request
                data = json.dumps(event).encode().ljust(65536 - 66)
                send(data)
                stream.write(proc.stdout.readline())
            assert first.stat().st_size == mib
            send(json.dumps(response).encode(), success=not collide)
            if collide:
                assert proc.wait(timeout=5) == 1 and second.is_symlink()
                assert b"Traceback" not in proc.stderr.read()
                return
            stream.write(proc.stdout.readline())
            assert first.stat().st_size == mib and 0 < second.stat().st_size < mib
            assert first.stat().st_mode & 0o077 == second.stat().st_mode & 0o077 == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                assert proc.wait(timeout=5) == 0
    assert not endpoint.exists()
    call(*command, ok=False)
    call(*command, "--anchor", "bad", ok=False)
    call(*command[:-1], "0", ok=False)
    transcript = output.read_bytes()
    digest = hashlib.sha256(transcript).hexdigest()
    manifest = root / "trusted"
    create = [prefix, "--key-file", key, "--create-manifest", manifest, "--rotation-log", output,
              "--rotation-sha256"]
    call(*create, "0" * 64, ok=False)
    lines = transcript.splitlines(keepends=True)
    for altered in (b"".join(lines[1:]), b"".join(lines[:4]+lines[5:]), transcript[:-1],
                    transcript.replace(b".00000002", b".00000003"), transcript.replace(b".00000001", b".00000002")):
        output.write_bytes(altered)
        call(*create, hashlib.sha256(altered).hexdigest(), ok=False)
        assert not manifest.exists()
    output.write_bytes(transcript)
    entries = call(*create, digest)
    assert entries["records"] == 17 and entries["journals"] == 2
    assert call(*create, digest, "--resume")["reused_existing"]
    check = ["--manifest", manifest, "--manifest-sha256", entries["manifest_sha256"],
             "--require-hybrid", "--reconcile"]
    stats = call(*check)
    assert stats["matched"] == 1 and stats["hybrid_passed"]
    second.write_bytes(second.read_bytes()[:-1])
    call(*check, ok=False)
    call(*create, digest, "--resume", ok=False)


with tempfile.TemporaryDirectory(dir="/tmp") as folder:
    root = Path(folder)
    key, endpoint = root / "key", root / "socket"
    material = secrets.token_bytes(32)
    key.write_bytes(material)
    key.chmod(0o600)
    request = dict(event="s3_authenticated", id="11-2-3", request=dict(operation="PutObject"),
                   tls_group="X25519MLKEM768")
    response = dict(request, event="s3", status=200)
    run("run")
    run("collision", collide=True)
    assert key.read_bytes() == material and not endpoint.exists()
    print("Audit size boundary, cross-segment pair, trusted inventory, retry and collision without receipt passed")
