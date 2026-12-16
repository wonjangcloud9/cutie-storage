"""Exercise closed audit journals with different keys and a request across rotation."""
import hashlib
import json
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile

tool = [sys.executable, "tools/audit_log.py"]


def write_private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def record(root, number, events):
    journal, key = root / f"log-{number}", root / f"key-{number}"
    write_private(key, secrets.token_bytes(32))
    path = str(root / "socket")
    proc = subprocess.Popen([*tool, journal, "--key-file", key, "--socket", path, "--ack"],
                            stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        for event in events:
            data = json.dumps(event).encode()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(path)
                client.sendall(data)
                client.shutdown(socket.SHUT_WR)
                assert client.makefile("rb").read(32) == hashlib.sha256(data).digest()
            tip = proc.stdout.readline().strip()
    finally:
        proc.terminate()
        assert proc.wait(timeout=5) == 0
    return dict(journal=str(journal), key_file=str(key), checkpoint=tip)


with tempfile.TemporaryDirectory(dir="/tmp") as folder:
    root = Path(folder)
    path, server = root / "manifest", root / "stderr"
    request = dict(event="s3_authenticated", id="11-2-3", request=dict(operation="PutObject"))
    response = dict(request, event="s3", status=200)
    second = dict(request, id="11-2-4")
    reply = dict(second, event="s3", status=204)
    first = record(root, 1, [request, second])
    last = record(root, 2, [reply, response])
    replay = record(root, 3, [request, response])
    write_private(server, (json.dumps(response) + "\n" + json.dumps(reply) + "\n").encode())

    def check(entries, *extra, trusted=None, success=False):
        data = json.dumps(entries).encode()
        write_private(path, data)
        result = subprocess.run([*tool, "--reconcile", "--manifest", path, "--manifest-sha256",
                                 trusted or hashlib.sha256(data).hexdigest(), "--work-dir", root,
                                 *extra], capture_output=True, timeout=10)
        assert result.returncode == (0 if success else 1), result
        assert not list(root.glob("cutie-check-*"))
        assert b"Traceback" not in result.stderr
        return json.loads(result.stdout) if result.stdout else None

    entries = [first, last]
    summary = check(entries, "--server-log", server, "--max-index-mib", "1", success=True)
    assert summary["journals"] == 2 and summary["records"] == 4
    assert summary["matched"] == summary["responses"]["identical"] == 2
    digest = summary["manifest_sha256"]
    changed = record(root, 4, [dict(request, tls_group="X25519MLKEM768"),
                               dict(response, tls_group="X25519")])
    assert check([changed])["mismatched_requests"] == 1
    assert check([first])["missing_responses"] == 2
    assert check([last])["missing_requests"] == 2
    assert check([last, first])["missing_requests"] == 2
    assert check([first, last, replay])["duplicate_responses"] == 1
    assert check([last, first], trusted=digest) is None
    assert check([first], trusted=digest) is None
    assert check(entries, trusted="한" * 64) is None
    assert check([]) is None
    assert check([dict(first, journal="relative"), last]) is None
    assert check([first, last, first]) is None
    assert check([first, dict(last, key_file=first["key_file"])]) is None
    # A prefix is valid for collector restart, never for a sealed segment.
    log = Path(last["journal"])
    original = log.read_bytes()
    prefix = "1:" + original.split(b" ", 1)[0].decode()
    assert check([first, dict(last, checkpoint=prefix)]) is None
    log.write_bytes(original.splitlines(keepends=True)[0])
    assert check(entries) is None
    log.write_bytes(original.replace(b"204", b"205"))
    assert check(entries) is None
    log.write_bytes(original)
    log.chmod(0o644)
    assert check(entries) is None
    log.chmod(0o600)
    assert check(entries, trusted=digest, success=True)["matched"] == 2
    print("Rotated audit journals, key change, cross-file pairs, replay and sealed tips passed")

    def command(destination, segments):
        args = [*tool, "--create-manifest", destination]
        for item in segments:
            args.extend(["--segment", item["journal"], item["key_file"], item["checkpoint"]])
        return args

    target = root / "sealed.json"
    for bad in ([first, dict(last, checkpoint=prefix)],
                [first, dict(last, key_file=first["key_file"])],
                [first, first], [first, dict(last, journal="relative")]):
        failed = subprocess.run(command(target, bad), capture_output=True, timeout=10)
        assert failed.returncode == 1 and not failed.stdout and not target.exists()
    for extra in (["--socket", root / "unused"], ["--reconcile"], ["--anchor", prefix]):
        invalid = subprocess.run(command(target, entries) + extra, capture_output=True, timeout=10)
        assert invalid.returncode == 2 and not target.exists()
    # Contending archive jobs must not replace each other's inventories.
    writers = [subprocess.Popen(command(target, entries), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
               for _ in range(2)]
    results = [writer.communicate(timeout=10) for writer in writers]
    codes = [writer.returncode for writer in writers]
    assert sorted(codes) == [0, 1], results
    assert not results[codes.index(1)][0]
    created = json.loads(results[codes.index(0)][0])
    sealed = target.read_bytes()
    assert target.stat().st_mode & 0o777 == 0o600 and json.loads(sealed) == entries
    assert created == dict(journals=2, records=4, manifest_sha256=hashlib.sha256(sealed).hexdigest())
    assert not list(root.glob(".cutie-manifest-*"))
    verified = subprocess.run([*tool, "--reconcile", "--manifest", target, "--manifest-sha256",
                               created["manifest_sha256"], "--server-log", server],
                              check=True, capture_output=True, timeout=10)
    assert json.loads(verified.stdout)["matched"] == 2
    link = root / "alias"
    link.symlink_to(target)
    for destination in (target, link):
        refused = subprocess.run(command(destination, [replay]), capture_output=True, timeout=10)
        assert refused.returncode == 1 and not refused.stdout and target.read_bytes() == sealed
    assert link.is_symlink() and not list(root.glob(".cutie-manifest-*"))
    print("Verified manifest generation, competing writers, symlink refusal and reconciliation passed")

    hybrid = "X25519MLKEM768"
    strict = "--require-hybrid"
    start = record(root, 5, [dict(event="audit_start"), dict(request, tls_group=hybrid)])
    finish = record(root, 6, [dict(response, tls_group=hybrid)])
    joined = check([start, finish], strict, success=True)
    assert joined["hybrid_passed"] and joined["matched_successes"] == 1
    assert sum(joined["tls_groups"].values()) == joined["tls_groups"][hybrid] == 1
    internal = dict(second, peer=None, tls_group=None,
                    request=dict(actor="lifecycle", operation="LifecycleAbortMultipartUpload"))
    done = dict(internal, event="s3", status=204)
    cleanup = record(root, 81, [internal, done])
    assert not check([cleanup], strict)["hybrid_passed"]
    combined = check([start, cleanup, finish], strict, success=True)
    assert combined["lifecycle_responses"] == 1 and combined["matched_successes"] == 1
    delivery = dict(internal, id="11-2-9", request=dict(actor="inventory", operation="InventoryDelivery"))
    delivered = dict(delivery, event="s3", status=200)
    job = record(root, 83, [delivery, delivered])
    assert not check([job], strict)["hybrid_passed"]
    combined = check([start, cleanup, job, finish], strict, success=True)
    assert combined["inventory_responses"] == combined["lifecycle_responses"] == combined["matched_successes"] == 1
    for n, invalid in enumerate((dict(delivered, peer="127.0.0.1:1234"),
                                 {k:v for k,v in delivered.items() if k != "tls_group"},
                                 dict(delivered, request=dict(actor="other", operation="InventoryDelivery")),
                                 dict(delivered, request=dict(actor="inventory", operation="GetObject")))):
        wrong_job = record(root, 84+n, [delivery, invalid])
        assert not check([start, wrong_job, finish], strict)["hybrid_passed"]
    invalid_transport = record(root, 88, [dict(delivery, tls_group=hybrid), dict(delivered, tls_group=hybrid)])
    assert not check([invalid_transport], strict)["hybrid_passed"]
    assert not check([start, invalid_transport, finish], strict)["hybrid_passed"]
    wrong = record(root, 82, [internal, dict(done, peer="127.0.0.1:1234")])
    assert not check([start, wrong, finish], strict)["hybrid_passed"]
    assert not check([start, finish], strict, "--server-log", server)["hybrid_passed"]
    assert not check(entries, strict)["hybrid_passed"]
    assert summary["tls_groups"]["missing"] == 2
    console = dict(event="console", status=401, request=None)
    mixed = record(root, 7, [dict(console, id=f"12-2-{i}", tls_group=group)
                             for i, group in enumerate(("X25519", "secp256r1", "secp384r1",
                                                        None, "untrusted-group-name"))])
    report = check([start, finish, mixed], strict)
    assert report["tls_groups"] == {hybrid: 1, "X25519": 1, "secp256r1": 1,
                                    "secp384r1": 1, "missing": 1, "other": 1}
    assert "untrusted-group-name" not in json.dumps(report) and not report["hybrid_passed"]
    denied = record(root, 8, [dict(request, tls_group=hybrid), dict(response, tls_group=hybrid, status=403)])
    assert not check([denied], strict)["hybrid_passed"]
    assert not check([record(root, 9, [dict(event="audit_start")])], strict)["hybrid_passed"]
    pair = [dict(request, tls_group=hybrid), dict(response, tls_group=hybrid)]
    for index, events in enumerate((pair, pair * 2), 10):
        item = record(root, index, events)
        args = [*tool, item["journal"], "--key-file", item["key_file"], "--reconcile", strict]
        assert subprocess.run(args, capture_output=True).returncode == 2
        prefix = "1:" + Path(item["journal"]).read_bytes().split(b" ", 1)[0].decode()
        stale = subprocess.run([*args, "--anchor", prefix], capture_output=True)
        assert stale.returncode == 1 and not stale.stdout
        result = subprocess.run([*args, "--anchor", item["checkpoint"]], capture_output=True)
        assert result.returncode == index - 10
        assert json.loads(result.stdout)["hybrid_passed"] == (index == 10)
    print("Hybrid audit policy, cross-file pairs, mixed groups, denied-only and replay checks passed")

    # Stop a subprocess at real filesystem boundaries, with no production fault switches.
    interrupt = """
import errno, os, runpy, signal, stat, sys
point = sys.argv.pop(1)
sys.argv.pop(0)
sync = os.fsync
def boundary(fd):
    directory = stat.S_ISDIR(os.fstat(fd).st_mode)
    if point == "directory-error" and directory:
        raise OSError(errno.EIO, "simulated directory sync failure")
    sync(fd)
    if point == ("after-directory" if directory else "before-link"):
        os.kill(os.getpid(), signal.SIGKILL)
link = os.link
def publish(*args, **kwargs):
    link(*args, **kwargs)
    if point == "after-link":
        os.kill(os.getpid(), signal.SIGKILL)
os.fsync, os.link = boundary, publish
runpy.run_path(sys.argv[0], run_name="__main__")
"""
    for point in ("before-link", "after-link", "after-directory", "directory-error"):
        directory = root / point
        directory.mkdir()
        destination = directory / "inventory.json"
        args = command(destination, entries)
        stopped = subprocess.run([sys.executable, "-c", interrupt, point, *args[1:]],
                                 capture_output=True, timeout=10)
        assert stopped.returncode == (1 if point == "directory-error" else -signal.SIGKILL), stopped
        assert not stopped.stdout
        published = point != "before-link"
        assert destination.exists() == published
        if published:
            assert destination.read_bytes() == sealed
            inode = destination.stat().st_ino
        leftovers = list(directory.glob(".cutie-manifest-*"))
        assert len(leftovers) == int(point in ("before-link", "after-link"))
        retry = subprocess.run([*args, "--resume"], capture_output=True, timeout=10, check=True)
        assert json.loads(retry.stdout) == dict(created, reused_existing=published)
        if published:
            assert destination.stat().st_ino == inode
        assert destination.read_bytes() == sealed and all(p.exists() for p in leftovers)
        assert json.loads(subprocess.check_output(
            [*tool, "--reconcile", "--manifest", destination, "--manifest-sha256",
             created["manifest_sha256"], "--server-log", server], timeout=10))["matched"] == 2
    partial = root / "partial"
    write_private(partial, sealed[:-1])
    for destination, segments in ((partial, entries), (link, entries), (target, entries[::-1]),
                                  (target, [dict(first, key_file=last["key_file"]), last])):
        failed = subprocess.run([*command(destination, segments), "--resume"], capture_output=True, timeout=10)
        assert failed.returncode == 1 and not failed.stdout, failed
    assert target.read_bytes() == sealed and link.is_symlink() and partial.read_bytes() == sealed[:-1]
    print("Manifest retry after three process kills and directory sync error passed")
