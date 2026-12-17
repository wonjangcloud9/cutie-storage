"""Crash boundaries and untrusted files for the monitor's local checkpoint archive."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from replica_archive import advance, history_digest, wire

SITES = dict(
    endpoint="https://source.invalid",
    bucket="private",
    replica_endpoint="https://backup.invalid",
    replica_bucket="vault",
    prefix="docs/",
)
SCOPE = dict(
    protocol="cutie-version-replay-v1",
    source=SITES["endpoint"],
    bucket="private",
    replica=SITES["replica_endpoint"],
    replica_bucket="vault",
    prefix="docs/",
    source_lock=True,
)


def entry(version):
    row = dict(key="docs/secret.txt", marker=False, version=version)
    return dict(source=row, target=dict(row, version="copy-" + version), source_hash="a" * 64)


def prepare(root, versions, anchor=None):
    rows = [entry(v) for v in versions]
    state = dict(complete=True, pending=None, rows=rows, scope=SCOPE)
    pin = hashlib.sha256(wire(state)).hexdigest()
    path = root / (pin + ".json")
    path.write_bytes(wire(dict(state=state, sha256=pin)))
    path.chmod(0o600)
    args = SimpleNamespace(
        archive_dir=root / "local",
        require_anchor=anchor or pin,
        initialize_archive=anchor is None,
        archive_point=path,
        expected_sites=SITES,
        max_age_seconds=60,
        archive_max_points=None,
        archive_reserve_mib=0,
    )
    report = dict(
        checkpoint_sha256=pin,
        confirmed_history_sha256=history_digest(SCOPE, rows),
        verified=len(rows),
        markers=0,
    )
    return args, report


def attempt(pair, age=0):
    try:
        advance(*pair, datetime.now(UTC) - timedelta(seconds=age))
        return True
    except (ValueError, OSError):
        return False


def crash(root, boundary):
    _, report = prepare(root, "A")
    pair = prepare(root, "AB", report["checkpoint_sha256"])
    sync = os.fsync
    calls = 0

    def stop(fd):
        nonlocal calls
        sync(fd)
        calls += 1
        if calls == boundary:
            os._exit(77)

    with patch.object(os, "fsync", stop):
        advance(*pair, datetime.now(UTC))
    raise AssertionError("missing sync boundary")


def exercise(root):
    archive = root / "local"
    archive.mkdir(mode=0o700)
    first = prepare(root, "A")
    pin = first[1]["checkpoint_sha256"]
    head = archive / "HEAD"
    args, report = prepare(root, "AB", pin)
    new = report["checkpoint_sha256"]
    sites = root / "sites.json"
    sites.write_text(json.dumps(SITES))
    export = root / "out"
    export.mkdir(mode=0o700)

    def check(tip, *options, ok=True):
        result = subprocess.run(
            [
                sys.executable,
                "-S",
                TOOLS / "replica_archive.py",
                "--sites",
                sites,
                "--archive-dir",
                archive,
                "--checkpoint-sha256",
                tip,
                *options,
            ],
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == (0 if ok else 1)
        assert b"secret.txt" not in result.stdout + result.stderr
        if ok:
            return json.loads(result.stdout)
        assert result.stderr and not result.stdout

    assert not attempt((args, report))
    for boundary in (1, 2):  # versions.json, then its staging directory
        failures = [None] * (boundary - 1) + [OSError("sync failed")]
        with patch.object(os, "fsync", side_effect=failures) as sync:
            assert not attempt(first)
            assert sync.call_count == boundary
        assert not list(archive.iterdir())
    assert attempt(first) and not attempt(first)
    assert check(pin)["rows"] == 1
    assert not attempt(prepare(root, "XZ", pin))
    assert not attempt((args, dict(report, markers=1)))
    assert not attempt((args, dict(report, confirmed_history_sha256="0" * 64)))
    args.archive_max_points = 1
    assert not attempt((args, report))
    args.archive_max_points = 2
    args.archive_reserve_mib = 2**50
    assert not attempt((args, report))
    assert not (archive / new).exists()
    args.archive_reserve_mib = 1
    assert not attempt((args, report), age=120)
    assert head.read_text().strip() == pin
    assert attempt((args, report))
    check(pin, ok=False)
    check(new, "--historical-sha256", "../" + pin, ok=False)
    check(new, "--export-dir", archive, ok=False)
    check(new, "--export-dir", export, "--reserve-mib", str(2**50), ok=False)
    assert not list(export.iterdir())
    print("Archive count and space limits preserved the previous pointer and blocked a low-space export")
    assert check(new, "--historical-sha256", pin, "--export-dir", export)["later_rows"] == 1
    assert list(export.iterdir()) == [export / pin]
    assert (export / pin / "versions.json").read_bytes() == first[0].archive_point.read_bytes()
    extra = export / pin / "secret.txt"
    extra.write_bytes(b"preserve")
    check(new, "--historical-sha256", pin, "--export-dir", export, ok=False)
    assert extra.read_bytes() == b"preserve"
    assert (export / pin / "versions.json").read_bytes() == first[0].archive_point.read_bytes()
    target = extra.rename(root / "secret.txt")
    extra.symlink_to(target)
    check(new, "--historical-sha256", pin, "--export-dir", export, ok=False)
    assert extra.readlink() == target and target.read_bytes() == b"preserve"
    assert (export / pin / "versions.json").read_bytes() == first[0].archive_point.read_bytes()
    extra.unlink()
    assert check(new, "--historical-sha256", pin, "--export-dir", export)["later_rows"] == 1
    check(new, "--export-dir", export, ok=False)
    sites.write_text(json.dumps(dict(SITES, prefix="")))
    check(new, ok=False)
    sites.write_text(json.dumps(SITES))
    current = archive / new / "versions.json"
    saved = current.read_bytes()
    current.write_bytes(saved[:-1])
    check(new, ok=False)
    current.unlink()
    current.symlink_to(args.archive_point)
    check(new, ok=False)
    current.unlink()
    os.link(args.archive_point, current)
    check(new, ok=False)
    current.unlink()
    current.write_bytes(saved)
    current.chmod(0o600)
    archive.chmod(0o755)
    check(new, ok=False)
    archive.chmod(0o700)
    backup = head.rename(root / "saved-head")
    head.symlink_to(backup)
    check(new, ok=False)
    head.unlink()
    backup.rename(head)
    assert check(new)["rows"] == 2
    candidates = [prepare(root, "AB" + v, new) for v in "CDEF"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(attempt, candidates))
    assert sum(results) == 1
    winner = candidates[results.index(True)][1]["checkpoint_sha256"]
    assert check(winner)["rows"] == 3
    print(
        "Private archive verified single winner, expiry, divergent history, tamper, links and historical export"
    )

    for boundary in range(1, 6):
        run = root / str(boundary)
        (run / "local").mkdir(parents=True, mode=0o700)
        assert attempt(prepare(run, "A"))
        assert (
            subprocess.run(
                [sys.executable, "-S", __file__, str(run), str(boundary)], timeout=10, check=False
            ).returncode
            == 77
        )
        after = (run / "local" / "HEAD").read_text().strip()
        assert after == (new if boundary == 5 else pin)
        if after == pin:
            assert attempt(prepare(run, "AB", pin))
        assert (run / "local" / new / "versions.json").read_bytes() == saved
        assert (run / "local" / pin / "versions.json").read_bytes() == first[0].archive_point.read_bytes()
    print("Five process exits at fsync boundaries preserved complete old or new checkpoint and allowed retry")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        crash(Path(sys.argv[1]), int(sys.argv[2]))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp))
