"""Exercise signed report verification with only Python, OpenSSL and bundled helpers."""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from replica_health import output_report, prepare_signer


def exercise(root):
    openssl = shutil.which("openssl")
    assert openssl
    key = root / "monitor.pem"
    subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
    key.chmod(0o600)
    ledger = root / "consumed"
    ledger.mkdir(mode=0o700)
    sites = root / "sites.json"
    profile = dict(
        endpoint="https://origin.invalid",
        bucket="archive",
        replica_endpoint="https://standby.invalid",
        replica_bucket="copy",
        prefix="private/",
    )
    sites.write_text(json.dumps(profile))
    args = argparse.Namespace(
        **profile,
        openssl=openssl,
        signing_key=key,
        replica_only=False,
        check_backlog=True,
        report_challenge=secrets.token_hex(32),
    )
    args.report_public = prepare_signer(args)

    def run(raw):
        result = subprocess.run(
            [
                sys.executable,
                "-S",
                TOOLS / "replica_health.py",
                "--max-age-seconds",
                "60",
                "--backlog-public",
                args.report_public,
                "--openssl",
                openssl,
                "--challenge-dir",
                ledger,
                "--report-challenge",
                args.report_challenge,
                "--sites",
                sites,
            ],
            input=raw,
            capture_output=True,
            check=False,
            timeout=20,
        )
        if result.returncode == 1:
            assert (
                not result.stdout
                and result.stderr == b"Invalid, inconsistent or missing replication evidence.\n"
            )
        else:
            assert result.returncode in (0, 3)
            status = json.loads(result.stdout)
            assert status["signatures_verified"] and status["scope"] == "backlog"
            assert status["within_limits"] == (result.returncode == 0)
        return result.returncode

    now = datetime.now(UTC)
    stamp = now.isoformat()
    report = dict(
        scope="backlog",
        verified=2,
        remaining=0,
        markers=1,
        requires_reconciliation=False,
        started_at=stamp,
        observed_at=stamp,
        clock_skew_detected=False,
        pending_markers=0,
        pending_bytes=0,
        oldest_pending_at=None,
        oldest_pending_seconds=None,
        confirmed_history_sha256="a" * 64,
        source_history_sha256="a" * 64,
        checkpoint_sha256="b" * 64,
    )
    raw = output_report(args, report).encode()
    assert b"private/" not in raw and b"origin.invalid" not in raw
    for invalid in (
        b"",
        raw + raw,
        b'{"payload":null,' + raw[1:],
        raw + b" " * 16384,
        raw.replace(b'"verified": 2', b'"verified": 3'),
    ):
        assert run(invalid) == 1
    backup = sites.rename(root / "original.json")
    sites.symlink_to(backup)
    assert run(raw) == 1
    sites.unlink()
    os.mkfifo(sites)
    assert run(raw) == 1
    backup.replace(sites)
    assert not list(ledger.iterdir())
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sorted(pool.map(run, [raw] * 4)) == [0, 1, 1, 1]
    assert run(raw) == 1
    for changes, expected in [
        (dict(started_at=(now - timedelta(minutes=10)).isoformat()), 3),
        (dict(checkpoint_sha256=None, requires_reconciliation=True), 3),
        (dict(source_history_sha256="0" * 64), 1),
        (dict(observed_at=(now + timedelta(days=1)).isoformat()), 1),
    ]:
        args.report_challenge = secrets.token_hex(32)
        assert run(output_report(args, dict(report, **changes)).encode()) == expected
    assert len(list(ledger.iterdir())) == 3
    print(
        "Offline Ed25519 backlog checks passed: one of four consumers accepted, stale and incomplete evidence alerted"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
