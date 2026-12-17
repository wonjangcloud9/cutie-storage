"""Version and marker replay over two independent encrypted HTTPS stores."""

import argparse
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import boto3
from botocore.exceptions import ClientError
from sealed_parts import setup
from sealed_version import call

from recovery import release, server


def profile(root, role):
    if not root.exists():
        setup(root)
    path = root / "profile.json"
    config = json.loads(path.read_bytes())
    password = secrets.token_hex(32)
    (root / "password").write_text(password)
    (root / "password").chmod(0o600)
    config["replica_max_retention_days"] = 14
    config["users"] = [
        dict(
            name=role,
            role=role,
            access_key=role,
            secret_file=str(root / "password"),
            buckets=["archive", "plain"],
            session_tokens=True,
        )
    ]
    path.write_text(json.dumps(config))
    return password


def login(admin, root, role, password):
    options = dict(endpoint_url=admin.meta.endpoint_url, verify=str(root / "cert"), region_name="us-east-1")
    with closing(
        boto3.client("sts", **options, aws_access_key_id=role, aws_secret_access_key=password)
    ) as sts:
        creds = sts.get_session_token(DurationSeconds=900)["Credentials"]
    return dict(
        ACCESS_KEY_ID=creds["AccessKeyId"],
        SECRET_ACCESS_KEY=creds["SecretAccessKey"],
        SESSION_TOKEN=creds["SessionToken"],
    )


def denied(fn, **params):
    try:
        fn(**params)
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] in (403, 404), error.response
        return
    raise AssertionError("unexpected privilege")


def run(root, previous):
    left, right = root / "left", root / "right"
    setup(left)
    with (
        patch("recovery.release", previous or release),
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (seed, _),
    ):
        seed.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        seed.put_object(Bucket="archive", Key="upgrade/a", Body=b"seed", ObjectLockLegalHoldStatus="ON")
    if previous:
        print("Previous release seeded held version and encrypted DB")
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    journal = root / "journal"
    journal.mkdir(mode=0o700)
    with (
        server(root / "src", security=left, error_log=subprocess.DEVNULL) as (source, _),
        server(root / "dst", security=right, error_log=subprocess.DEVNULL) as (target, _),
    ):
        for site in (source, target):
            if site is target:
                site.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
            site.create_bucket(Bucket="plain")
        first = login(source, left, "replica_reader", reader)
        second = login(target, right, "replica_writer", writer)
        env = dict(
            os.environ,
            **{"AWS_" + k: v for k, v in first.items()},
            **{"CUTIE_REPLICA_" + k: v for k, v in second.items()},
        )
        tool = Path("tools/replicate_versions.py").resolve()
        args = [
            tool,
            "--endpoint",
            source.meta.endpoint_url,
            "--ca",
            left / "cert",
            "--bucket",
            "archive",
            "--replica-endpoint",
            target.meta.endpoint_url,
            "--replica-ca",
            right / "cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "files/",
            "--state-dir",
            journal,
        ]

        def invoke(*extra, code=0, interrupt=False):
            command = [sys.executable]
            if interrupt:
                command += [
                    "-c",
                    """import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
import replicate_versions as replay
original=replay.append
def crash(*args):
    original(*args)
    os._exit(71)
replay.append=crash
sys.argv=sys.argv[1:]
sys.exit(replay.main())
""",
                ]
            result = subprocess.run(
                [*command, *args, *extra], env=env, capture_output=True, timeout=45, check=False
            )
            assert result.returncode == code, (result.stdout, result.stderr)
            for secret in [reader, writer, *first.values(), *second.values(), "고객", "secret-content"]:
                assert secret.encode() not in result.stdout + result.stderr
            if code in (0, 3):
                return json.loads(result.stdout)
            assert not result.stdout

        obj = dict(Bucket="archive", Key="files/고객 +%.txt")
        body = b"secret-content"
        held = source.put_object(
            **obj,
            Body=body,
            Metadata={"owner": "test"},
            ContentType="text/plain",
            ContentDisposition="attachment",
            CacheControl="private",
            ContentLanguage="ko-KR",
            Tagging="team=one&note=a%2Bb",
            ServerSideEncryption="AES256",
            ObjectLockLegalHoldStatus="ON",
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=7),
        )
        source.delete_object(**obj)
        source.delete_object(**obj)
        source.put_object(**obj, Body=b"")
        source.put_object(Bucket="archive", Key=obj["Key"] + "/tail", Body=b"fifth")
        source.put_object(Bucket="archive", Key="outside", Body=b"excluded")
        invoke("--verify-only", code=1)
        invoke("--check-backlog", code=1)
        plan = invoke("--plan")
        assert plan["pending"] == 5 and plan["held"] == 1 and plan["markers"] == 2
        assert plan["body_bytes"] == len(body) + 5 and plan["batch"] == 5
        assert plan == invoke("--plan")
        invoke("--plan-sha256", plan["plan_sha256"], "--limit", "1", code=1)
        assert not list(journal.iterdir())
        assert not target.list_object_versions(Bucket="archive").get("Versions")
        invoke("--plan-sha256", plan["plan_sha256"], code=71, interrupt=True)
        invoke("--plan-sha256", plan["plan_sha256"], code=1)
        assert len(target.list_object_versions(Bucket="archive")["Versions"]) == 1
        uncertain = invoke("--check-backlog", code=3)
        assert uncertain["verified"] == 0 and uncertain["remaining"] == 5
        assert uncertain["checkpoint_sha256"] is None
        resumed = invoke("--plan", "--limit", "1")
        assert resumed["plan_sha256"] != plan["plan_sha256"]
        first_report = invoke("--limit", "1", "--plan-sha256", resumed["plan_sha256"], code=3)
        print("Read-only plan and limit pin verified, stale plan refused after a lost reply")
        assert first_report["verified"] == 1 and first_report["remaining"] == 4
        untouched = (journal / "versions.json").read_bytes()
        lag = invoke("--check-backlog", code=3)
        assert lag["remaining"] == 4 and lag["pending_markers"] == 2 and lag["pending_bytes"] == 5
        assert lag["checkpoint_sha256"] is None and lag["oldest_pending_seconds"] >= 0
        assert (
            lag["confirmed_history_sha256"]
            == first_report["confirmed_history_sha256"]
            != lag["source_history_sha256"]
        )
        assert (journal / "versions.json").read_bytes() == untouched
        assert len(target.list_object_versions(Bucket="archive")["Versions"]) == 1
        invoke(code=71, interrupt=True)
        invoke("--verify-only", code=1)
        report = invoke()
        assert report["verified"] == 5 and report["markers"] == 2 and report["remaining"] == 0
        assert invoke("--verify-only")["checkpoint_sha256"] == report["checkpoint_sha256"]
        caught_up = invoke("--check-backlog")
        assert (
            caught_up["source_history_sha256"]
            == lag["source_history_sha256"]
            == caught_up["confirmed_history_sha256"]
        )
        assert (
            caught_up["oldest_pending_at"] is None
            and caught_up["checkpoint_sha256"] == report["checkpoint_sha256"]
        )
        assert not invoke()["advanced"]
        print(
            "Read-only backlog verified four pending rows, two markers, stable source digest and reconciliation"
        )
        data = json.loads((journal / "versions.json").read_bytes())["state"]
        assert [r["source"]["marker"] for r in data["rows"]] == [False, True, True, False, False]
        old = data["rows"][0]
        assert old["source"]["version"] == held["VersionId"]
        dest = dict(**obj, VersionId=old["target"]["version"])
        stored = target.get_object(**dest)
        assert stored["Body"].read() == body and stored["Metadata"] == {"owner": "test"}
        assert stored["ObjectLockMode"] == "COMPLIANCE" and stored["ObjectLockLegalHoldStatus"] == "ON"
        assert target.get_object(**obj)["Body"].read() == b""
        assert sorted(target.get_object_tagging(**dest)["TagSet"], key=lambda t: t["Key"]) == sorted(
            source.get_object_tagging(**obj, VersionId=held["VersionId"])["TagSet"], key=lambda t: t["Key"]
        )
        assert not target.list_object_versions(Bucket="archive", Prefix="outside").get("Versions")
        source.delete_object(**obj)
        invoke("--verify-only", code=1)
        assert invoke()["markers"] == 3
        source.put_object(**obj, Body=b"revived")
        assert invoke()["advanced"] == 1
        assert target.get_object(**obj)["Body"].read() == b"revived"
        print(
            "STS replay verified UTF-8, encrypted held COMPLIANCE body, tags, metadata, empty body, adjacent markers, two interrupted replies and new versions"
        )

        good = invoke()
        pin = good["checkpoint_sha256"]
        current = json.loads((journal / "versions.json").read_bytes())
        assert current["state"]["complete"] and current["sha256"] == pin
        assert stat.S_IMODE((journal / "versions.json").stat().st_mode) == 0o600
        vault = root / "vault"
        setup(vault)
        snapshot = call(
            root / "snapshot", vault / "key.json", "--snapshot", root / "dst/cutie.db", right / "key.json"
        )
        assert b"secret-content" not in (root / "snapshot/cutie.db").read_bytes()

        def separate(name):
            folder = root / name
            folder.mkdir(mode=0o700)
            return ["--prefix", name + "/", "--state-dir", folder]

        # Full preflight must reject unsupported records before copying even
        # the first, otherwise an incomplete migration could look healthy.
        source.put_object(Bucket="archive", Key="notes/a", Body=b"first")
        note = dict(Bucket="archive", Key="notes/b")
        source.put_object(**note, Body=b"second")
        source.put_object_annotation(**note, AnnotationName="comment", AnnotationPayload=b"note")
        invoke(*separate("notes"), code=1)
        assert not target.list_object_versions(Bucket="archive", Prefix="notes/").get("Versions")
        source.put_object(
            Bucket="archive",
            Key="long/a",
            Body=b"locked",
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=40),
        )
        invoke(*separate("long"), code=1)
        assert not target.list_object_versions(Bucket="archive", Prefix="long/").get("Versions")
        source.put_bucket_versioning(Bucket="plain", VersioningConfiguration={"Status": "Enabled"})
        source.put_object(Bucket="plain", Key="ordinary/a", Body=b"plain")
        ordinary = separate("ordinary") + ["--bucket", "plain"]
        assert invoke(*ordinary)["verified"] == 1
        assert target.get_object(Bucket="archive", Key="ordinary/a")["Body"].read() == b"plain"
        source.put_object(Bucket="archive", Key="conflict/a", Body=b"pin")
        conflict = separate("conflict")
        invoke(*conflict, code=71, interrupt=True)
        target.put_object(Bucket="archive", Key="conflict/a", Body=b"foreign")
        invoke(*conflict, code=1)
        assert len(target.list_object_versions(Bucket="archive", Prefix="conflict/")["Versions"]) == 2
        prior = separate("upgrade")
        assert invoke(*prior)["verified"] == 1
        assert target.get_object(Bucket="archive", Key="upgrade/a")["Body"].read() == b"seed"
        print(
            "Locked and ordinary sources verified, annotations, retention cap and ambiguous interrupted write refused"
        )

        with closing(
            boto3.client(
                "s3",
                endpoint_url=target.meta.endpoint_url,
                region_name="us-east-1",
                verify=str(right / "cert"),
                aws_access_key_id="replica_writer",
                aws_secret_access_key=writer,
            )
        ) as user:
            denied(user.delete_object, **dest)
            denied(user.put_object_legal_hold, **dest, LegalHold={"Status": "OFF"})
            denied(user.put_object, **obj, Body=b"overwrite")
            ref = dict(Bucket="plain", Key="live")
            target.put_object(**ref, Body=b"kept")
            denied(user.delete_object, **ref)
            assert target.get_object(**ref)["Body"].read() == b"kept"
        invoke("--prefix", "outside", code=1)
        target.put_object_legal_hold(**dest, LegalHold={"Status": "OFF"})
        invoke("--check-backlog", code=1)
        invoke(code=1)
        target.put_object_legal_hold(**dest, LegalHold={"Status": "ON"})
        invoke("--verify-only")
        target.put_object(**obj, Body=b"foreign")
        invoke(code=1)
        assert target.get_object(**obj)["Body"].read() == b"foreign"
        print(
            "Foreign writes, changed scope, released hold, physical deletes, unversioned markers and unsigned conditions refused"
        )

    # Both live servers are now offline. Restore under a separate key and TLS identity.
    restored = root / "restore"
    call(
        restored,
        vault / "key.json",
        "--restore-snapshot",
        root / "snapshot/cutie.db",
        snapshot["snapshot_sha256"],
    )
    restored_reader = profile(root / "reader", "replica_reader")
    call(
        root / "rotated", root / "reader/key.json", "--rotate-key", restored / "cutie.db", vault / "key.json"
    )
    with server(root / "rotated", security=root / "reader", error_log=subprocess.DEVNULL) as (cold, _):
        creds = login(cold, root / "reader", "replica_reader", restored_reader)
        for k in first:
            env.pop("AWS_" + k, None)
        env.update({"CUTIE_REPLICA_" + k: v for k, v in creds.items()})
        args = [
            tool,
            "--replica-endpoint",
            cold.meta.endpoint_url,
            "--replica-ca",
            root / "reader/cert",
            "--replica-bucket",
            "archive",
            "--prefix",
            "files/",
            "--state-dir",
            journal,
            "--replica-only",
        ]
        invoke(code=1)
        invoke("--checkpoint-sha256", first_report["checkpoint_sha256"], code=1)
        check = invoke("--checkpoint-sha256", pin)
        assert check["confirmed_history_sha256"] == good["confirmed_history_sha256"]
        assert check["scope"] == "replica" and check["verified"] == 7 and check["markers"] == 3
        assert cold.get_object(**dest)["Body"].read() == body
        assert cold.get_object_legal_hold(**dest)["LegalHold"]["Status"] == "ON"
        with (journal / "versions.json").open("ab") as file:
            file.write(b" ")
        invoke("--checkpoint-sha256", pin, code=1)
        print(
            "Cold replica verified seven versions and markers without source credentials after snapshot restore and DB key rotation; wrong pin and damaged checkpoint refused"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        run(Path(tmp), options.previous)
