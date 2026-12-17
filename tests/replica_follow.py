"""Append while a real HTTPS copy is in flight, then recover an older cold cut."""

import argparse
import hashlib
import json
import os
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from replicate_versions import login, profile
from sealed_parts import setup
from sealed_version import call

from recovery import server

# Pause after a real S3 success, before the caller can record it. The parent
# performs concurrent writes via its own admin client, never via the relay.
HOOK = """import os,runpy,sys,time
from pathlib import Path
from botocore.client import BaseClient
from botocore.exceptions import ClientError, ReadTimeoutError
gate=Path(sys.argv[1])
operation=sys.argv[2]
original=BaseClient._make_api_call
def intercept(self,name,params):
    refusal=os.environ.get('TEST_REFUSAL')
    if refusal and name==operation:
        with gate.open('a') as log:
            log.write('!')
        status=403 if refusal=='AccessDenied' else 503
        raise ClientError(dict(ResponseMetadata=dict(HTTPStatusCode=status),Error=dict(Code=refusal)),name)
    result=original(self,name,params)
    if name==operation and not gate.exists():
        gate.touch()
        for _ in range(3000):
            if gate.with_suffix('.go').exists():
                break
            time.sleep(.01)
        else:
            raise RuntimeError()
        if os.environ.get('TEST_LOST'):
            raise ReadTimeoutError(endpoint_url='https://127.0.0.1')
    return result
BaseClient._make_api_call=intercept
sys.argv=sys.argv[3:]
sys.path.insert(0,str(Path(sys.argv[0]).parent))
runpy.run_path(sys.argv[0],run_name='__main__')
"""


def exercise(root, previous):
    left, right = root / "left", root / "right"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    journal, points = root / "journal", root / "points"
    for folder in (journal, points):
        folder.mkdir(mode=0o700)
    env = dict(os.environ)
    tool = "tools/replicate_versions.py"
    audit = root / "audit"
    with (
        audit.open("wb") as log,
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (src, _),
        server(root / "dst", security=right, error_log=log) as (dst, _),
    ):
        for site, keys, role, password, prefix in [
            (src, left, "replica_reader", reader, "AWS_"),
            (dst, right, "replica_writer", writer, "CUTIE_REPLICA_"),
        ]:
            site.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
            env.update({prefix + k: v for k, v in login(site, keys, role, password).items()})
        args = [
            "--endpoint",
            src.meta.endpoint_url,
            "--ca",
            left / "cert",
            "--bucket",
            "archive",
            "--replica-endpoint",
            dst.meta.endpoint_url,
            "--replica-ca",
            right / "cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "docs/",
            "--state-dir",
            journal,
        ]
        follow = ["--follow-seconds", "1", "--points-dir", points, "--passes", "1"]

        def invoke(*extra, expected=0, action=None, op="PutObject", loss=False, refusal="", script=tool):
            gate = root / secrets.token_hex(8)
            cmd = [sys.executable]
            if action or refusal:
                cmd.extend(["-c", HOOK, gate, op])
            with subprocess.Popen(
                [*cmd, script, *args, *extra],
                env=dict(env, TEST_REFUSAL=refusal, TEST_LOST="1" if loss else ""),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as child:
                try:
                    if action:
                        for _ in range(3000):
                            if gate.exists():
                                action()
                                gate.with_suffix(".go").touch()
                                break
                            if child.poll() is not None:
                                break
                            time.sleep(0.01)
                        assert gate.exists(), "expected successful write"
                    stdout, stderr = child.communicate(timeout=100)
                finally:
                    if child.poll() is None:
                        child.kill()
            if refusal:
                assert gate.read_text() == ("!!!!" if refusal == "SlowDown" else "!")
            assert child.returncode == expected, (child.returncode, stdout, stderr)
            for secret in (
                reader,
                writer,
                env.get("CUTIE_REPLICA_SESSION_TOKEN", "not-a-session-token"),
                "secret-file",
                "hidden-body",
            ):
                assert secret.encode() not in stdout + stderr
            if expected == 1:
                assert not stdout and stderr
                return []
            assert not stderr, stderr
            return [json.loads(line) for line in stdout.splitlines()]

        def check(report, *extra, expected=0):
            result = subprocess.run(
                [sys.executable, "tools/replica_health.py", "--max-age-seconds", "600", *extra],
                check=False,
                input=json.dumps(report).encode(),
                capture_output=True,
                timeout=10,
            )
            assert result.returncode == expected, (result.returncode, result.stderr)
            if expected == 1:
                assert not result.stdout and result.stderr
            else:
                body = json.loads(result.stdout)
                assert body["within_limits"] is (expected == 0)
                assert body["restore_compared"] == ("--replica-report" in extra)

        obj = dict(Bucket="archive", Key="docs/secret-file")
        src.put_object(**obj, Body=b"hidden-body", ObjectLockLegalHoldStatus="ON")
        invoke("--passes", "1", expected=1)
        invoke(*follow, "--plan-sha256", "0" * 64, expected=1)
        invoke(*follow, "--passes", "0", expected=1)
        points.chmod(0o755)
        invoke(*follow, expected=1)
        points.chmod(0o700)
        assert not list(journal.iterdir()) and not dst.list_object_versions(Bucket="archive").get("Versions")
        (original,) = invoke(script=previous)
        (first,) = invoke(*follow)
        assert not first["advanced"] and first["checkpoint_sha256"] == original["checkpoint_sha256"]
        pin = first["checkpoint_sha256"]
        for code in ("AccessDenied", "ServiceUnavailable", "SlowDown"):
            invoke(*follow, expected=1, op="ListObjectVersions", refusal=code)
        print(
            "Injected AccessDenied and capacity refusal stopped immediately, SlowDown stopped after three retries"
        )
        cold_point = points / pin
        saved = (cold_point / "versions.json").read_bytes()
        assert stat.S_IMODE((cold_point / "versions.json").stat().st_mode) == 0o600
        with subprocess.Popen(
            [sys.executable, tool, *args, "--follow-seconds", "60", "--points-dir", points],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as worker:
            try:
                assert select.select([worker.stdout], [], [], 30)[0]
                assert json.loads(worker.stdout.readline())["checkpoint_sha256"] == pin
                invoke("--plan", expected=1)
                assert worker.poll() is None
            finally:
                worker.terminate()
        assert (journal / "versions.json").read_bytes() == saved
        vault = root / "vault"
        setup(vault)
        snapshot = call(
            root / "backup", vault / "key.json", "--snapshot", root / "dst/cutie.db", right / "key.json"
        )
        src.put_object(**obj, Body=b"second")

        sessions = root / "sessions"
        sessions.mkdir(mode=0o700)
        keys_used = []

        def renew():
            for site, host, role, filename in [
                (src, left, "replica_reader", "source.json"),
                (dst, right, "replica_writer", "replica.json"),
            ]:
                output = subprocess.check_output(
                    [
                        sys.executable,
                        "tools/session_credentials.py",
                        "--endpoint",
                        site.meta.endpoint_url,
                        "--ca-file",
                        host / "cert",
                        "--secret-file",
                        host / "password",
                        "--access-key",
                        role,
                        "--duration",
                        "900",
                    ],
                    timeout=20,
                )
                incoming = sessions / "next"
                incoming.write_bytes(output)
                incoming.chmod(0o600)
                incoming.replace(sessions / filename)
                if site is dst:
                    keys_used.append(hashlib.sha256(json.loads(output)["AccessKeyId"].encode()).hexdigest())

        renew()
        rolling = [*follow, "--session-dir", sessions]
        invoke(*rolling, expected=1)
        original_env = env
        env = {k: v for k, v in env.items() if not k.startswith(("AWS_", "CUTIE_REPLICA_"))}
        first_file = sessions / "source.json"
        issued = first_file.read_bytes()
        first_file.chmod(0o644)
        invoke(*rolling, expected=1)
        first_file.chmod(0o600)
        first_file.write_text(json.dumps(dict(json.loads(issued), Expiration="2001-01-01T00:00:00Z")))
        invoke(*rolling, expected=1)
        first_file.write_bytes(b'{"Version":1,' + issued.lstrip()[1:])
        invoke(*rolling, expected=1)
        other = first_file.rename(sessions / "other")
        first_file.symlink_to(other)
        invoke(*rolling, expected=1)
        other.replace(first_file)
        first_file.write_bytes(issued)

        def race():
            renew()
            src.delete_object(**obj)
            src.delete_object(**obj)
            src.put_object(**obj, Body=b"latest")
            src.put_object(Bucket="archive", Key="docs/a", Body=b"earlier-key")
            # The lock must cover both active work and the poll interval.
            with patch.dict(env, original_env):
                invoke("--plan", expected=1)

        changed, stable = invoke(*rolling, "--passes", "2", "--resume-from", pin, action=race)
        env = original_env
        events = [json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")]
        keys_seen = {
            (event.get("request") or {}).get("access_key_sha256")
            for event in events
            if (event.get("request") or {}).get("operation") == "PutObject" and event["status"] == 200
        }
        assert len(set(keys_used)) == 2 and set(keys_used) <= keys_seen
        print(
            "STS credentials rotated between passes, audit confirmed both identities, mixed, expired and exposed files refused"
        )
        assert changed["advanced"] == 1 and changed["remaining"] == 4 and changed["checkpoint_sha256"] is None
        assert changed["pending_bytes"] == 17 and changed["pending_markers"] == 2
        check(changed, expected=3)
        check(changed, "--max-lag-seconds", "600")
        check(stable)
        check(dict(stable, clock_skew_detected=True), expected=1)
        check(dict(stable, observed_at="2099-01-01T00:00:00Z"), expected=1)
        check(
            dict(stable, started_at="2000-01-01T00:00:00Z", attempt_started_at="2000-01-01T00:00:00Z"),
            expected=3,
        )
        assert stable["verified"] == 6 and stable["markers"] == 2 and stable["iteration"] == 2
        assert dst.get_object(**obj)["Body"].read() == b"latest"
        assert len(list(points.iterdir())) == 2
        second = stable["checkpoint_sha256"]
        assert second != pin and (cold_point / "versions.json").read_bytes() == saved
        stale = (journal / "versions.json").read_bytes()
        (journal / "versions.json").write_bytes(saved)
        invoke(*follow, "--resume-from", second, expected=1)
        (journal / "versions.json").write_bytes(stale)
        invoke(*follow, "--resume-from", "../" + second, expected=1)
        print(
            "Append-only follow caught two markers, a later body and an earlier key, rejected a stale journal and kept the first point"
        )

        src.put_object(**obj, Body=b"lost")
        (recovered,) = invoke(*follow, action=lambda: None, loss=True)
        assert recovered["retries"] == 1 and recovered["verified"] == 7
        src.delete_object(**obj)
        (deleted,) = invoke(*follow, op="DeleteObject", action=lambda: None, loss=True)
        assert deleted["retries"] == 1 and deleted["verified"] == 8 and deleted["markers"] == 3
        assert len(dst.list_object_versions(Bucket="archive")["DeleteMarkers"]) == 3
        (unchanged,) = invoke(*follow)
        assert unchanged["advanced"] == 0 and len(list(points.iterdir())) == 4
        print(
            "Lost PUT and delete replies reconciled with no duplicate writes, idle pass reused the same checkpoint"
        )

        for name in ("one", "two"):
            src.put_object(Bucket="archive", Key="docs/" + name, Body=b"batch")
        (partial,) = invoke(*follow, "--limit", "1", expected=3)
        assert partial["remaining"] == 1 and partial["checkpoint_sha256"] is None
        (final,) = invoke(*follow)
        assert final["verified"] == 10
        newest = points / final["checkpoint_sha256"] / "versions.json"
        valid = newest.read_bytes()
        newest.write_bytes(valid + b" ")
        invoke(*follow, expected=1)
        assert newest.read_bytes() == valid + b" "
        newest.write_bytes(valid)
        src.put_object(**obj, Body=b"mutate")
        held = src.list_object_versions(Bucket="archive", Prefix=obj["Key"])["Versions"][-1]["VersionId"]

        def release():
            src.put_object_legal_hold(**obj, VersionId=held, LegalHold={"Status": "OFF"})

        invoke(*follow, action=release, expected=1)
        assert len(list(points.iterdir())) == 5
        src.put_object_legal_hold(**obj, VersionId=held, LegalHold={"Status": "ON"})
        invoke(*follow)
        src.put_object(**obj, Body=b"gap")
        removable = src.put_object(Bucket="archive", Key="docs/to-remove", Body=b"missing")

        def remove():
            src.delete_object(Bucket="archive", Key="docs/to-remove", VersionId=removable["VersionId"])

        invoke(*follow, action=remove, expected=1)
        assert len(list(points.iterdir())) == 6
        print(
            "Batch boundary, damaged point, released historical hold and missing source version blocked readiness"
        )

    call(
        root / "restored",
        vault / "key.json",
        "--restore-snapshot",
        root / "backup/cutie.db",
        snapshot["snapshot_sha256"],
    )
    keys = root / "offline"
    password = profile(keys, "replica_reader")
    call(root / "rotated", keys / "key.json", "--rotate-key", root / "restored/cutie.db", vault / "key.json")
    with server(root / "rotated", security=keys, error_log=subprocess.DEVNULL) as (cold, _):
        credentials = login(cold, keys, "replica_reader", password)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CUTIE_REPLICA_"))}
        env.update({"CUTIE_REPLICA_" + k: v for k, v in credentials.items()})
        args = [
            "--replica-only",
            "--replica-endpoint",
            cold.meta.endpoint_url,
            "--replica-ca",
            keys / "cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "docs/",
        ]
        invoke("--state-dir", points / second, "--checkpoint-sha256", second, expected=1)
        (verified,) = invoke("--state-dir", cold_point, "--checkpoint-sha256", pin)
        assert verified["confirmed_history_sha256"] == first["confirmed_history_sha256"]
        proof = root / "restore.json"
        proof.write_text(json.dumps(verified))
        compare_args = ["--replica-report", proof, "--checkpoint-sha256", pin]
        check(first, *compare_args)
        check(stable, *compare_args, expected=1)
        check(first, "--replica-report", proof, expected=1)
        proof.write_text(json.dumps(dict(verified, confirmed_history_sha256="0" * 64)))
        check(first, *compare_args, expected=1)
        print("Lag, stale scan, future clock, independent pin and restored history evidence verified")
        assert cold.get_object(**obj)["Body"].read() == b"hidden-body"
        assert cold.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
        print(
            "Restored original locked point with rotated DB key after source shutdown and rejected newer history"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-tool", default="tools/replicate_versions.py")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        exercise(Path(tmp), args.previous_tool)
