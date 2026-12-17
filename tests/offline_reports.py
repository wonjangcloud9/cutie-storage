"""Exercise signed report verification with only Python, OpenSSL and bundled helpers."""

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from replica_health import output_report, prepare_signer


def scrape_textfiles(binary, directory, change):
    log = directory.parent / "exporter.log"
    with (
        log.open("wb") as errors,
        subprocess.Popen(
            [
                binary,
                "--web.listen-address=127.0.0.1:0",
                "--collector.disable-defaults",
                "--collector.textfile",
                f"--collector.textfile.directory={directory}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=errors,
        ) as process,
    ):
        try:
            for _ in range(200):
                match = re.search(rb"address=127[.]0[.]0[.]1:(\d+)", log.read_bytes())
                if match and b"TLS is disabled" in log.read_bytes():
                    break
                assert process.poll() is None
                time.sleep(0.05)
            else:
                raise AssertionError("exporter did not start on loopback")
            for result in (0, 3, 0):
                change(result)
                client = HTTPConnection("127.0.0.1", int(match[1]), timeout=5)
                try:
                    client.request("GET", "/metrics")
                    response = client.getresponse()
                    assert response.status == 200
                    lines = response.read().decode().splitlines()
                finally:
                    client.close()
                assert "node_textfile_scrape_error 0" in lines
                data = [l for l in lines if l.startswith("cutie_replication_")]
                assert len(data) == 10
                assert 'cutie_replication_within_limits{route="site_a"} ' + str(int(result == 0)) in data
                assert 'cutie_replication_pending_markers{route="site_a"} ' + str(int(result == 3)) in data
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
    print("Node exporter collected all ten gauges across healthy, delete marker alarm and recovery")


def exercise(root, node_exporter=None):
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

    def run(raw, *extra, samples=None):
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
                *extra,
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
        elif "--textfile-dir" in extra:
            assert result.returncode in (0, 3) and not result.stdout and not result.stderr
        elif samples is not None:
            assert result.returncode in (0, 3) and not result.stderr
            rows = result.stdout.decode().splitlines()
            assert len(rows) == 30
            for help_line, header, line in zip(rows[::3], rows[1::3], rows[2::3], strict=True):
                name, value = line.split()
                base, label = name.split("{")
                assert help_line.startswith(f"# HELP {base} ")
                assert header == f"# TYPE {base} gauge" and label == 'route="site_a"}'
                assert base.startswith("cutie_replication_")
                samples[base.removeprefix("cutie_replication_")] = int(value)
            assert len(samples) == 10 and samples["within_limits"] == (result.returncode == 0)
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
    args.report_challenge = secrets.token_hex(32)
    current = output_report(args, report).encode()
    for bad in ('a"b', "a\nb", "a" * 49, "a/b", ""):
        assert run(current, "--prometheus", bad) == 1
    assert run(current, "--max-pending-bytes", "-1") == 1
    assert run(current, "--observer-report", sites) == 1
    assert run(current, "--observer-public", args.report_public) == 1
    options = ["--prometheus", "site_a", "--max-lag-seconds", "300", "--max-pending-markers", "0"]
    samples = {}
    assert run(current, *options, samples=samples) == 0
    assert samples["scan_started_timestamp_seconds"] == int(now.timestamp())
    assert samples["oldest_pending_timestamp_seconds"] == 0
    assert samples["checked_timestamp_seconds"] >= samples["scan_started_timestamp_seconds"]
    assert not samples["observer_compared"] and not samples["restore_compared"]
    assert not samples["anchor_compared"]
    args.report_challenge = secrets.token_hex(32)
    anchored = output_report(args, dict(report, anchor_sha256="e" * 64)).encode()
    assert run(anchored, *options, "--require-anchor", "f" * 64) == 1
    assert run(anchored, *options, "--require-anchor", "e" * 64, samples=samples) == 0
    assert samples["anchor_compared"] == 1
    args.report_challenge = secrets.token_hex(32)
    old = now - timedelta(seconds=5)
    pending = dict(
        report,
        remaining=1,
        checkpoint_sha256=None,
        requires_reconciliation=True,
        oldest_pending_at=old.isoformat(),
        oldest_pending_seconds=5,
        pending_markers=1,
        source_history_sha256="c" * 64,
    )
    alert = output_report(args, pending).encode()
    assert run(alert, *options, samples=samples) == 3
    assert samples["pending_rows"] == samples["pending_markers"] == 1 and samples["pending_bytes"] == 0
    assert samples["oldest_pending_timestamp_seconds"] == int(old.timestamp())
    assert run(alert, *options) == 1
    print(
        "Signed Prometheus textfile verified healthy and marker-only alarms, unsafe labels and replay refused"
    )
    directory = root / "textfiles"
    directory.mkdir(mode=0o750)
    output = directory / "cutie_replication_site_a.prom"
    publish = [*options, "--textfile-dir", directory]

    def stamped(base, seconds):
        args.report_challenge = secrets.token_hex(32)
        return output_report(
            args, dict(base, started_at=(now - timedelta(seconds=seconds)).isoformat())
        ).encode()

    assert run(stamped(report, 11), "--textfile-dir", directory) == 1
    directory.chmod(0o770)
    assert run(stamped(report, 10), *publish) == 1
    directory.chmod(0o750)
    output.symlink_to(sites)
    assert run(stamped(report, 9), *publish) == 1 and json.loads(sites.read_bytes()) == profile
    output.unlink()
    output.write_bytes(b"unrelated file")
    assert run(stamped(report, 8), *publish) == 1 and output.read_bytes() == b"unrelated file"
    output.unlink()
    assert run(stamped(report, 7), *publish) == 0
    assert output.stat().st_mode & 0o777 == 0o640
    assert 'within_limits{route="site_a"} 1' in output.read_text()
    link = directory / "alias"
    os.link(output, link)
    assert run(stamped(pending, 6), *publish) == 1
    link.unlink()
    assert run(stamped(pending, 4), *publish) == 3
    saved = output.read_bytes()
    assert b'within_limits{route="site_a"} 0' in saved
    assert run(stamped(report, 5), *publish) == 1
    assert run(stamped(report, 4), *publish) == 1
    assert output.read_bytes() == saved and list(directory.iterdir()) == [output]
    assert run(stamped(report, 2), *publish) == 0
    assert 'within_limits{route="site_a"} 1' in output.read_text()
    print("Atomic textfile publication verified recovery, older and tied scans, links and unsafe directories")
    if node_exporter:
        offsets = iter([1.5, 1, 0.5])

        def change(result):
            raw = stamped(report if result == 0 else pending, next(offsets))
            assert run(raw, *publish) == result

        scrape_textfiles(node_exporter, directory, change)
    print(
        "Offline Ed25519 backlog checks passed: one of four consumers accepted, stale and incomplete evidence alerted"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-exporter", type=Path, help="trusted local binary for a loopback scrape")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), options.node_exporter)
