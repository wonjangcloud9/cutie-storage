"""Verify a large backlog without reading an operator journal or filling a volume."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

COUNT = 24000
MEASURE = """
import atexit, resource, runpy, sys
@atexit.register
def report():
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print("peak_rss_bytes", peak if sys.platform == "darwin" else peak * 1024, file=sys.stderr)
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def payload(number, response):
    event = dict(event="s3" if response else "s3_authenticated",
                 id=f"1797378895151108000-16771-{number}",
                 request=dict(operation="PutObject", actor="service-" + str(number),
                              bucket="offline-" + "x" * 80, key_sha256=f"{number:064x}",
                              access_key_sha256="0" * 64))
    if response:
        event["status"] = 200
    return json.dumps(event, separators=(",", ":")).encode()


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(65536):
            hasher.update(block)
    return hasher.digest()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    key = secrets.token_bytes(32)
    keyfile, journal, log, scratch = [root / name for name in ("key", "journal", "server", "scratch")]
    scratch.mkdir()
    keyfile.write_bytes(key)
    keyfile.chmod(0o600)
    sequence = 0
    previous = bytes(32)
    with journal.open("wb") as stream, log.open("wb") as server:
        journal.chmod(0o600)
        for response in (False, True):
            for index in range(COUNT):
                data = payload(index, response)
                sequence += 1
                previous = hmac.digest(key, b"cutie-audit-v1\0" + previous +
                                       sequence.to_bytes(8, "big") + data, "sha256")
                stream.write(previous.hex().encode() + b" " + data + b"\n")
                if response:
                    server.write(data + b"\n")
    anchor = f"{sequence}:{previous.hex()}"
    args = [journal, "--key-file", keyfile, "--anchor", anchor, "--reconcile", "--server-log", log]
    before = digest(journal)
    command = [sys.executable, "-c", MEASURE]
    if old := os.getenv("CUTIE_PREVIOUS_AUDIT"):
        baseline = subprocess.run([*command, old, *args], capture_output=True, check=True, timeout=90)
        assert json.loads(baseline.stdout)["matched"] == COUNT
        print("Previous audit", baseline.stderr.decode().strip())
    check = [*command, "tools/audit_log.py", *args, "--work-dir", scratch, "--max-index-mib"]
    limited = subprocess.run([*check, "1"], capture_output=True, timeout=90)
    assert limited.returncode != 0 and b"index full" in limited.stderr and not limited.stdout, limited
    assert not any(scratch.iterdir())
    # The pending request index alone must also honor the limit.
    limited = subprocess.run([*command, "tools/audit_log.py", *args[:-2],
                              "--work-dir", scratch, "--max-index-mib", "1"],
                             capture_output=True, timeout=90)
    assert limited.returncode != 0 and b"index full" in limited.stderr and not limited.stdout
    assert not any(scratch.iterdir())
    run = subprocess.run([*check, "16"], capture_output=True, check=True, timeout=90)
    report = json.loads(run.stdout)
    assert report["matched"] == report["responses"]["identical"] == COUNT
    assert report["tls_groups"]["missing"] == report["matched_successes"] == COUNT
    assert 1024**2 < report["index_bytes"] <= 16 * 1024**2
    assert report["checkpoint"] == anchor and not any(scratch.iterdir())
    assert digest(journal) == before
    print(f"Audit {COUNT} pending pairs, index {report['index_bytes']} bytes,", run.stderr.decode().strip())
    print("Audit index limit, cleanup, retry and original journal digest passed")
