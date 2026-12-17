"""Append while a real HTTPS copy is in flight, then recover an older cold cut."""

import argparse
import hashlib
import json
import os
import secrets
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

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


def exercise(root, previous, outage, rule):
    left, right = root / "left", root / "right"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    monitor = right / "monitor"
    monitor.write_text(secrets.token_hex(32))
    monitor.chmod(0o600)
    profile_path = right / "profile.json"
    config = json.loads(profile_path.read_bytes())
    config["users"].append(
        dict(
            config["users"][0],
            name="monitor",
            role="replica_reader",
            access_key="monitor",
            secret_file=str(monitor),
        )
    )
    profile_path.write_text(json.dumps(config))
    journal, points = root / "journal", root / "points"
    for folder in (journal, points):
        folder.mkdir(mode=0o700)
    env = dict(os.environ)
    tool = "tools/replicate_versions.py"
    audit = root / "audit"
    with (
        audit.open("wb") as log,
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (src, _),
        server(root / "dst", security=right, error_log=log) as (dst, receiver),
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
        if rule:
            from replication import ROLE, configuration

            cfg = configuration("docs/")
            cfg["Rules"][0]["Destination"]["Bucket"] = "arn:aws:s3:::archive"
            src.put_bucket_replication(Bucket="archive", ReplicationConfiguration=cfg)
            args.extend(["--replication-role", ROLE])
            print("Follow and checkpoint recovery bound to source replication rule")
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
                assert body["signatures_verified"] == (
                    "--follow-public" in extra or "--backlog-public" in extra
                )
                assert body["within_limits"] is (expected == 0)
                assert body["anchor_compared"] == ("--require-anchor" in extra)
                assert body["observer_compared"] == ("--observer-report" in extra)
                assert body["restore_compared"] == ("--replica-report" in extra)
                if "--archive-dir" in extra:
                    assert (
                        body["archived_checkpoint_sha256"] == report["payload"]["report"]["checkpoint_sha256"]
                    )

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
        openssl = shutil.which("openssl")
        assert openssl

        def signer(label):
            key = root / label
            subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            key.chmod(0o600)
            der = subprocess.check_output([openssl, "pkey", "-in", key, "-pubout", "-outform", "DER"])
            return key, der[-32:].hex()

        follow_key, follow_public = signer("follow.pem")
        restore_key, restore_public = signer("restore.pem")
        consumed = root / "consumed"
        consumed.mkdir(mode=0o700)
        challenge = secrets.token_hex(32)
        request = ["--openssl", openssl, "--report-challenge", challenge]
        signing = [*request, "--report-key", follow_key]
        sites = root / "sites.json"
        pinned = dict(
            endpoint=src.meta.endpoint_url,
            bucket="archive",
            replica_endpoint=dst.meta.endpoint_url,
            replica_bucket="archive",
            prefix="docs/",
        )
        if rule:
            pinned["replication_role"] = ROLE
        sites.write_text(json.dumps(pinned))
        validation = [
            *request,
            "--follow-public",
            follow_public,
            "--challenge-dir",
            consumed,
            "--sites",
            sites,
        ]
        invoke("--plan", *signing, expected=1)
        invoke(*follow, *signing, "--passes", "2", expected=1)
        invoke(*follow, *request, expected=1)
        follow_key.chmod(0o644)
        invoke(*follow, *signing, expected=1)
        follow_key.chmod(0o600)
        (signed,) = invoke(*follow, *signing)
        assert signed["payload"]["report"]["checkpoint_sha256"] == pin
        check(first, *validation, expected=1)
        check(signed, expected=1)
        check(signed, *validation, "--report-challenge", secrets.token_hex(32), expected=1)
        check(signed, *validation, "--follow-public", restore_public, expected=1)
        damaged = json.loads(json.dumps(signed))
        damaged["payload"]["report"]["verified"] += 1
        check(damaged, *validation, expected=1)
        sites.write_text(json.dumps(dict(pinned, prefix="other/")))
        check(signed, *validation, expected=1)
        sites.write_text(json.dumps(pinned))
        monitor_key, monitor_public = signer("monitor.pem")
        monitor_session = login(dst, right, "monitor", monitor.read_text())
        monitor_env = {"CUTIE_REPLICA_" + k: v for k, v in monitor_session.items()}
        triple = secrets.token_hex(32)
        direct = secrets.token_hex(32)
        observer_file = root / "observer.json"

        anchored = ["--check-backlog", "--points-dir", points, "--resume-from", pin]

        def observe(nonce):
            prior = (journal / "versions.json").read_bytes()
            with patch.dict(env, monitor_env):
                (observation,) = invoke(
                    *anchored, *request, "--report-challenge", nonce, "--report-key", monitor_key
                )
            assert prior == (journal / "versions.json").read_bytes()
            return observation

        archive = root / "independent"
        ledger = root / "archive-ledger"
        for folder in (archive, ledger):
            folder.mkdir(mode=0o700)
        head = archive / "HEAD"
        candidate = root / "candidate.json"
        evidence = root / "reader.json"

        def store_point(expected_pin, *options, expected=0):
            nonce = secrets.token_hex(32)
            (receipt,) = invoke(*follow, *signing, "--report-challenge", nonce)
            assert receipt["payload"]["report"]["checkpoint_sha256"] == expected_pin
            evidence.write_text(json.dumps(observe(nonce)))
            arguments = [
                *validation,
                "--challenge-dir",
                ledger,
                "--report-challenge",
                nonce,
                "--observer-report",
                evidence,
                "--observer-public",
                monitor_public,
                "--require-anchor",
                pin,
                "--archive-dir",
                archive,
                "--archive-point",
                candidate,
                *options,
            ]
            check(receipt, *arguments, expected=expected)
            check(receipt, *arguments, expected=1)

        candidate.write_bytes((points / pin / "versions.json").read_bytes())
        candidate.chmod(0o600)
        store_point(pin, expected=1)
        assert not list(archive.iterdir())
        store_point(pin, "--initialize-archive")
        store_point(pin)
        assert head.read_text() == pin + "\n"
        assert (archive / pin / "versions.json").read_bytes() == candidate.read_bytes()

        before_follow = observe(triple)
        (signed_final,) = invoke(*follow, *signing, "--report-challenge", triple)
        observer_args = ["--observer-report", observer_file, "--observer-public", monitor_public]
        verify_three = [*validation, "--report-challenge", triple, *observer_args, "--require-anchor", pin]
        observer_file.write_text(json.dumps(before_follow))
        check(signed_final, *verify_three, expected=1)
        if rule:
            cfg["Rules"][0]["ID"] = "changed"
            src.put_bucket_replication(Bucket="archive", ReplicationConfiguration=cfg)
            observer_file.write_text(json.dumps(observe(triple)))
            check(signed_final, *verify_three, expected=1)
            cfg["Rules"][0]["ID"] = "archive"
            src.put_bucket_replication(Bucket="archive", ReplicationConfiguration=cfg)
        observer_file.write_text(json.dumps(observe(triple)))
        check(signed_final, *verify_three, "--observer-public", follow_public, expected=1)
        check(signed_final, *verify_three, "--require-anchor", "0" * 64, expected=1)
        standalone = observe(direct)
        assert standalone["payload"]["report"]["anchor_sha256"] == pin
        single = secrets.token_hex(32)
        (live,) = invoke(*follow, *signing, "--report-challenge", single)
        check(live, *validation, "--report-challenge", single)
        check(live, *validation, "--report-challenge", single, expected=1)
        assert list(consumed.iterdir()) == [consumed / single]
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
        limits = [
            "--max-lag-seconds",
            "600",
            "--max-pending-bytes",
            "17",
            "--max-pending-rows",
            "4",
            "--max-pending-markers",
            "2",
        ]
        check(changed, *limits)
        for flag, bound in (("bytes", 17), ("rows", 4), ("markers", 2)):
            check(changed, *limits, "--max-pending-" + flag, str(bound - 1), expected=3)
        print("Independent lag, 17-byte, four-row and two-marker boundaries passed")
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
        invoke(*anchored, "--resume-from", second, expected=1)
        (journal / "versions.json").write_bytes(stale)
        invoke("--check-backlog", "--resume-from", second, expected=1)
        invoke("--check-backlog", "--points-dir", points, expected=1)
        invoke(*anchored, "--points-dir", journal, expected=1)
        invoke(*anchored, "--resume-from", "../" + second, expected=1)
        (progress,) = invoke(*anchored)
        assert progress["anchor_sha256"] == pin and progress["checkpoint_sha256"] == second
        assert (journal / "versions.json").read_bytes() == stale
        print("Anchored read-only backlog accepted a newer checkpoint and rejected a rolled-back journal")
        invoke(*follow, "--resume-from", "../" + second, expected=1)
        print(
            "Append-only follow caught two markers, a later body and an earlier key, rejected a stale journal and kept the first point"
        )

        store_point(second, expected=1)
        assert head.read_text().strip() == pin and not (archive / second).exists()
        candidate.write_bytes(stale)
        store_point(second, "--archive-max-points", "1", expected=1)
        store_point(second, "--archive-reserve-mib", str(2**50), expected=1)
        assert head.read_text().strip() == pin and not (archive / second).exists()
        store_point(second, "--archive-max-points", "2", "--archive-reserve-mib", "1")
        assert (
            head.read_text().strip() == second and (archive / second / "versions.json").read_bytes() == stale
        )
        store_point(second, expected=1)
        store_point(second, "--initialize-archive", expected=1)
        assert head.read_text().strip() == second
        print("Independent recovery archive seeded, advanced and refused a stale predecessor and wrong file")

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

        if outage:
            (baseline,) = invoke(*follow)
            before = set(points.iterdir())
            resume = [*follow, "--resume-from", baseline["checkpoint_sha256"]]
            lost = dict(Bucket="archive", Key="docs/outage")
            src.put_object(**lost, Body=b"confirmed-on-receiver", ObjectLockLegalHoldStatus="ON")

            def shutdown():
                receiver.kill()
                receiver.wait(timeout=10)

            invoke(*resume, action=shutdown, loss=True, expected=1)
            pending = (journal / "versions.json").read_bytes()
            assert set(points.iterdir()) == before
            for i in range(24):
                src.put_object(**lost, Body=str(i).encode())
                if i % 4 == 0:
                    src.delete_object(**lost)
            assert (journal / "versions.json").read_bytes() == pending
            port = urlsplit(dst.meta.endpoint_url).port
            with server(root / "dst", security=right, port=port, error_log=log) as (restarted, _):
                assert restarted.meta.endpoint_url == dst.meta.endpoint_url
                renewed = login(restarted, right, "replica_writer", writer)
                env.update({"CUTIE_REPLICA_" + k: v for k, v in renewed.items()})
                (lag,) = invoke("--check-backlog", expected=3)
                assert lag["remaining"] == 31 and lag["pending_markers"] == 6
                assert (journal / "versions.json").read_bytes() == pending
                reports = invoke(*resume, "--limit", "8", "--passes", "4")
                assert [r["remaining"] for r in reports] == [23, 15, 7, 0]
                assert all(r["checkpoint_sha256"] is None for r in reports[:-1])
                assert reports[-1]["confirmed_history_sha256"] == lag["source_history_sha256"]
                assert reports[-1]["verified"] == baseline["verified"] + 31
                assert len(set(points.iterdir()) - before) == 1
                entries = restarted.list_object_versions(Bucket="archive", Prefix=lost["Key"])
                assert len(entries["Versions"]) == 25 and len(entries["DeleteMarkers"]) == 6
                oldest = entries["Versions"][-1]["VersionId"]
                assert (
                    restarted.get_object_legal_hold(**lost, VersionId=oldest)["LegalHold"]["Status"] == "ON"
                )
                assert restarted.get_object(**lost)["Body"].read() == b"23"
                print(
                    "Receiver killed after successful PUT, 31 unconfirmed rows recovered in four batches with one held original and six markers"
                )

                replacement, new_public = signer("renewed.pem")
                src.put_object(**lost, Body=b"rotated")
                invoke(
                    *resume,
                    *signing,
                    "--report-challenge",
                    secrets.token_hex(32),
                    action=lambda: replacement.replace(follow_key),
                    expected=1,
                )
                next_nonce = secrets.token_hex(32)
                (fresh,) = invoke(*resume, *signing, "--report-challenge", next_nonce)
                assert fresh["payload"]["report"]["advanced"] == 0
                check(fresh, *validation, "--report-challenge", next_nonce, expected=1)
                check(fresh, *validation, "--report-challenge", next_nonce, "--follow-public", new_public)
                assert (
                    len(restarted.list_object_versions(Bucket="archive", Prefix=lost["Key"])["Versions"])
                    == 26
                )
                print(
                    "Signing key replaced during PUT, unsigned output refused and new public pin verified without duplicate writes"
                )

    # Restore without either the active worker journal or its points.
    shutil.rmtree(journal)
    shutil.rmtree(points)
    points = archive
    export = root / "export"
    export.mkdir(mode=0o700)
    command = [
        sys.executable,
        "-S",
        "tools/replica_archive.py",
        "--sites",
        sites,
        "--archive-dir",
        archive,
        "--checkpoint-sha256",
        second,
        "--historical-sha256",
        pin,
        "--export-dir",
        export,
    ]
    summary = json.loads(subprocess.check_output(command, timeout=10))
    assert summary["exported"] and summary["rows"] == 1 and summary["later_rows"] == 5
    assert summary["confirmed_history_sha256"] == first["confirmed_history_sha256"]
    assert {item.name for item in export.iterdir()} == {pin}
    cold_point = export / pin
    assert (cold_point / "versions.json").read_bytes() == saved
    print("Cold host received only the independently pinned historical checkpoint; five later rows excluded")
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
        print("Archived checkpoint restored after removing both original journal and points")
        print("Lag, stale scan, future clock, independent pin and restored history evidence verified")
        (restored,) = invoke(
            "--state-dir", cold_point, "--checkpoint-sha256", pin, *request, "--report-key", restore_key
        )
        sites.write_text(json.dumps(dict(pinned, restore_endpoint=cold.meta.endpoint_url)))
        both = [*validation, *compare_args, "--replica-public", restore_public]
        check(signed, *both, expected=1)
        proof.write_text(json.dumps(restored))
        check(signed, *both, "--replica-public", follow_public, expected=1)
        check(signed, *both, "--checkpoint-sha256", second, expected=1)
        sites.write_text(json.dumps(dict(pinned, restore_endpoint=pinned["endpoint"])))
        check(signed, *both, expected=1)
        sites.write_text(json.dumps(dict(pinned, restore_endpoint=cold.meta.endpoint_url)))
        consumed.chmod(0o755)
        check(signed, *both, expected=1)
        consumed.chmod(0o700)
        expected_nonces = {consumed / single}
        if outage:
            expected_nonces.add(consumed / next_nonce)
        assert set(consumed.iterdir()) == expected_nonces
        check(signed, *both)
        check(signed, *both, expected=1)
        assert set(consumed.iterdir()) == expected_nonces | {consumed / challenge}
        print(
            "Independent Ed25519 follow and restore signatures checked, swapped keys, tamper and replay refused"
        )
        for nonce in (triple, direct):
            (receipt,) = invoke(
                "--state-dir",
                cold_point,
                "--checkpoint-sha256",
                pin,
                *request,
                "--report-challenge",
                nonce,
                "--report-key",
                restore_key,
            )
            proof.write_text(json.dumps(receipt))
            comparison = [*compare_args, "--replica-public", restore_public]
            if nonce == triple:
                check(
                    signed_final, *verify_three, *comparison, "--observer-public", restore_public, expected=1
                )
                check(signed_final, *verify_three, *comparison)
                check(signed_final, *verify_three, *comparison, expected=1)
            else:
                readonly = [
                    *request,
                    "--report-challenge",
                    direct,
                    "--sites",
                    sites,
                    "--challenge-dir",
                    consumed,
                    "--backlog-public",
                    monitor_public,
                    *comparison,
                ]
                readonly.extend(["--require-anchor", pin])
                check(standalone, *readonly, "--require-anchor", second, expected=1)
                check(standalone, *readonly, "--checkpoint-sha256", second, expected=1)
                check(standalone, *readonly)
                check(standalone, *readonly, expected=1)
        assert set(consumed.iterdir()) == expected_nonces | {
            consumed / n for n in (challenge, triple, direct)
        }
        print("Three independent signatures and read-only comparison against a restored checkpoint passed")
        assert cold.get_object(**obj)["Body"].read() == b"hidden-body"
        assert cold.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
        print(
            "Restored original locked point with rotated DB key after source shutdown and rejected newer history"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule", action="store_true")
    parser.add_argument("--previous-tool", default="tools/replicate_versions.py")
    parser.add_argument(
        "--outage", action="store_true", help="kill and restart the receiver with an outstanding write"
    )
    args = parser.parse_args()
    if args.rule and args.previous_tool != "tools/replicate_versions.py":
        parser.error("rule mode needs the current worker")
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        exercise(Path(tmp), args.previous_tool, args.outage, args.rule)
