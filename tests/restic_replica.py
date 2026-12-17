"""Optional restic backup, increment, prune and read-only recovery on an isolated replica."""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from replicate_versions import login, profile

from recovery import server


def digest(path):
    return {
        str(p.relative_to(path)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in path.rglob("*")
        if p.is_file()
    }


def account(root, role):
    password = secrets.token_hex(32)
    key = root / role
    key.write_text(password)
    key.chmod(0o600)
    config = root / "profile.json"
    data = json.loads(config.read_bytes())
    data["users"].append(
        dict(
            name=role,
            access_key=role,
            role=role,
            buckets=["archive"],
            secret_file=str(key),
            session_tokens=True,
        )
    )
    config.write_text(json.dumps(data))
    return password


def variables(creds, prefix="AWS_"):
    return {prefix + key: value for key, value in creds.items()}


def exercise(root, follow, rule, archive):
    origin, receiver = root / "source", root / "receiver"
    reader = profile(origin, "replica_reader")
    writer = profile(receiver, "replica_writer")
    backup = account(origin, "backup")
    readonly = account(receiver, "reader")
    auditor = account(receiver, "replica_reader")
    folder = root / "files"
    folder.mkdir()
    (folder / "random.bin").write_bytes(os.urandom(12 * 1024**2))
    (folder / "계약서.txt").write_text("original")
    (folder / "obsolete").touch()
    first = digest(folder)
    journal = root / "checkpoint"
    journal.mkdir(mode=0o700)
    points = root / "points"
    points.mkdir(mode=0o700)
    base = dict(
        PATH=os.environ["PATH"],
        HOME=str(root),
        AWS_DEFAULT_REGION="us-east-1",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        NO_PROXY="127.0.0.1,localhost",
    )
    password = secrets.token_hex(32)
    subprocess.run(["restic", "version"], env=base, check=True)

    def restic(client, site, token, *args):
        repo = f"s3:{client.meta.endpoint_url}/archive/backup"
        return subprocess.check_output(
            ["restic", "--repo", repo, "--cacert", site / "cert", "--no-cache", "--retry-lock", "0s", *args],
            cwd=folder,
            text=True,
            timeout=90,
            env=dict(base, RESTIC_PASSWORD=password, **variables(token)),
        )

    tool = Path("tools/replicate_versions.py").resolve()

    def replay(client, token, *args, source=None, creds=None):
        env = dict(base, **variables(token, "CUTIE_REPLICA_"))
        command = [
            sys.executable,
            tool,
            "--replica-endpoint",
            client.meta.endpoint_url,
            "--replica-ca",
            receiver / "cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "backup/",
            "--state-dir",
            journal,
            *args,
        ]
        if source:
            if rule:
                command.extend(["--replication-role", ROLE])
            env.update(variables(creds))
            command.extend(
                ["--endpoint", source.meta.endpoint_url, "--ca", origin / "cert", "--bucket", "archive"]
            )
        output = subprocess.check_output(command, env=env, timeout=120)
        if "--follow-seconds" in args:
            return [json.loads(line) for line in output.splitlines()]
        return json.loads(output)

    with server(root / "target-db", security=receiver, error_log=subprocess.DEVNULL) as (target, _):
        target.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        sink = login(target, receiver, "replica_writer", writer)
        with server(root / "source-db", security=origin, error_log=subprocess.DEVNULL) as (source, _):
            source.create_bucket(Bucket="archive")
            source.put_bucket_versioning(Bucket="archive", VersioningConfiguration={"Status": "Enabled"})
            if rule:
                from replication import ROLE, configuration

                cfg = configuration("backup/")
                cfg["Rules"][0]["Destination"]["Bucket"] = "arn:aws:s3:::archive"
                source.put_bucket_replication(Bucket="archive", ReplicationConfiguration=cfg)
                print("Restic replay bound to enabled S3 rule")
            token = login(source, origin, "backup", backup)
            credentials = login(source, origin, "replica_reader", reader)

            if archive:
                openssl = shutil.which("openssl")
                assert openssl
                audit_token = login(target, receiver, "replica_reader", auditor)
                source_monitor = login(source, origin, "replica_reader", reader)
                monitor = root / "monitor"
                ledger = root / "consumed"
                monitor.mkdir(mode=0o700)
                ledger.mkdir(mode=0o700)
                sites = root / "sites.json"
                sites.write_text(
                    json.dumps(
                        dict(
                            endpoint=source.meta.endpoint_url,
                            bucket="archive",
                            replica_endpoint=target.meta.endpoint_url,
                            replica_bucket="archive",
                            prefix="backup/",
                            **({"replication_role": ROLE} if rule else {}),
                        )
                    )
                )

                def signer(label):
                    key = root / label
                    subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
                    key.chmod(0o600)
                    der = subprocess.check_output([openssl, "pkey", "-in", key, "-pubout", "-outform", "DER"])
                    return key, der[-32:].hex()

                worker_key, worker_public = signer("worker.pem")
                review_key, review_public = signer("observer.pem")

            def retain(pin, previous):
                nonce = secrets.token_hex(32)
                signature = ["--openssl", openssl, "--report-challenge", nonce]
                base_point = previous or pin
                anchor_args = ["--points-dir", points, "--resume-from", base_point]
                (final,) = replay(
                    target,
                    sink,
                    "--follow-seconds",
                    "1",
                    "--passes",
                    "1",
                    *anchor_args,
                    *signature,
                    "--report-key",
                    worker_key,
                    source=source,
                    creds=credentials,
                )
                observer = replay(
                    target,
                    audit_token,
                    "--check-backlog",
                    *anchor_args,
                    *signature,
                    "--report-key",
                    review_key,
                    source=source,
                    creds=source_monitor,
                )
                path = root / "observer.json"
                path.write_text(json.dumps(observer))
                result = subprocess.check_output(
                    [
                        sys.executable,
                        "-S",
                        tool.with_name("replica_health.py"),
                        *signature,
                        "--challenge-dir",
                        ledger,
                        "--sites",
                        sites,
                        "--follow-public",
                        worker_public,
                        "--observer-public",
                        review_public,
                        "--observer-report",
                        path,
                        "--require-anchor",
                        base_point,
                        "--max-age-seconds",
                        "600",
                        "--archive-dir",
                        monitor,
                        "--archive-point",
                        points / pin / "versions.json",
                        *([] if previous else ["--initialize-archive"]),
                    ],
                    env=base,
                    input=json.dumps(final).encode(),
                    timeout=30,
                )
                assert json.loads(result)["archived_checkpoint_sha256"] == pin
                assert (monitor / "HEAD").read_text().strip() == pin

            def copy(anchor=None):
                plan = replay(target, sink, "--plan", source=source, creds=credentials)
                if follow:
                    passes = (plan["pending"] + 2) // 3
                    results = replay(
                        target,
                        sink,
                        "--follow-seconds",
                        "1",
                        "--passes",
                        str(passes),
                        "--limit",
                        "3",
                        "--points-dir",
                        points,
                        *(["--resume-from", anchor] if anchor else []),
                        source=source,
                        creds=credentials,
                    )
                    report = results[-1]
                    assert len(results) == passes and report["checkpoint_sha256"]
                    assert all(r["remaining"] and not r["checkpoint_sha256"] for r in results[:-1])
                    assert sum(r["advanced"] for r in results) == plan["pending"] and not report["remaining"]
                    assert (points / report["checkpoint_sha256"] / "versions.json").read_bytes() == (
                        journal / "versions.json"
                    ).read_bytes()
                    if archive:
                        retain(report["checkpoint_sha256"], anchor)
                    print("restic follow", passes, "passes for", report["verified"], "versions")
                    return report
                report = replay(
                    target, sink, "--plan-sha256", plan["plan_sha256"], source=source, creds=credentials
                )
                assert report["advanced"] == plan["pending"] > 0 and not report["remaining"]
                print("restic replay", report["verified"], "versions including", report["markers"], "markers")
                return report

            restic(source, origin, token, "init")
            restic(source, origin, token, "backup", ".", "--tag", "initial")
            initial = copy()
            (folder / "계약서.txt").write_text("changed")
            (folder / "obsolete").unlink()
            (folder / "new.bin").write_bytes(os.urandom(1024**2))
            second = digest(folder)
            restic(source, origin, token, "backup", ".", "--tag", "second")
            updated = copy(initial["checkpoint_sha256"])
            assert updated["verified"] > initial["verified"]
            view = login(target, receiver, "reader", readonly)
            for tag, expected in (("initial", first), ("second", second)):
                restic(
                    target,
                    receiver,
                    view,
                    "--no-lock",
                    "restore",
                    "latest",
                    "--tag",
                    tag,
                    "--target",
                    root / tag,
                )
                assert digest(root / tag) == expected
            snapshots = json.loads(restic(source, origin, token, "snapshots", "--json"))
            obsolete = next(s["id"] for s in snapshots if s["tags"] == ["initial"])
            restic(source, origin, token, "forget", obsolete, "--prune")
            pruned = copy(updated["checkpoint_sha256"])
            assert pruned["markers"] > updated["markers"]
            assert not replay(target, sink, source=source, creds=credentials)["advanced"]
    if follow:
        assert len(list(points.iterdir())) == 3
        journal = points / pruned["checkpoint_sha256"]
    if archive:
        assert len(list(ledger.iterdir())) == 3
        shutil.rmtree(points)
        shutil.rmtree(root / "checkpoint")
        delivery = root / "delivery"
        delivery.mkdir(mode=0o700)
        summary = json.loads(
            subprocess.check_output(
                [
                    sys.executable,
                    "-S",
                    tool.with_name("replica_archive.py"),
                    "--archive-dir",
                    monitor,
                    "--sites",
                    sites,
                    "--checkpoint-sha256",
                    pruned["checkpoint_sha256"],
                    "--export-dir",
                    delivery,
                ],
                env=base,
                timeout=20,
            )
        )
        assert summary["rows"] == pruned["verified"] and summary["markers"] == pruned["markers"]
        journal = delivery / pruned["checkpoint_sha256"]
        print("Restic signed archive covered three points and recovered after loss of worker state")
    with server(root / "target-db", security=receiver, error_log=subprocess.DEVNULL) as (cold, _):
        audit = login(cold, receiver, "replica_reader", auditor)
        report = replay(cold, audit, "--replica-only", "--checkpoint-sha256", pruned["checkpoint_sha256"])
        assert report["verified"] == pruned["verified"]
        viewer = login(cold, receiver, "reader", readonly)
        restic(cold, receiver, viewer, "--no-lock", "check", "--read-data")
        snapshots = json.loads(restic(cold, receiver, viewer, "--no-lock", "snapshots", "--json"))
        assert len(snapshots) == 1 and snapshots[0]["tags"] == ["second"]
        restic(cold, receiver, viewer, "--no-lock", "restore", "latest", "--target", root / "cold")
        assert digest(root / "cold") == second
        print(
            "restic replica passed two restores, prune markers, source offline, receiver restart, full check and read-only restore"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule", action="store_true")
    parser.add_argument("--follow", action="store_true")
    parser.add_argument(
        "--archive", action="store_true", help="require independent checkpoints for every follow pass group"
    )
    options = parser.parse_args()
    if options.archive and not options.follow:
        parser.error("--archive requires --follow")
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        exercise(Path(tmp), options.follow, options.rule, options.archive)
