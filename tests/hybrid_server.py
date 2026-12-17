"""Isolated hybrid TLS and SQLCipher server for external SDK tests."""

from contextlib import closing, contextmanager
import json
import os
from unittest.mock import patch
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile

from local_store import binary, start, test_certificate
from recovery import secret, server


LEGACY_ADAPTERS = (
    "PutBucketLifecycle", "GetBucketLifecycle", "PutBucketNotification", "GetBucketNotification",
)


def verify_legacy_adapters(events):
    # Count only these four dedicated calls. Native coverage uses other buckets.
    actions = [
        (e["request"]["operation"], e["status"]) for e in events
        if (e.get("request") or {}).get("bucket") == "legacy-sdk"
    ]
    expected = [(name + "Configuration", 200) for name in LEGACY_ADAPTERS]
    assert actions == [("CreateBucket", 200), *expected], actions
    print("Verified four legacy lifecycle and notification adapter calls")


def verify_directory_session(events):
    actions = [
        (e["request"]["operation"], e["request"]["actor"], e["status"]) for e in events
        if (e.get("request") or {}).get("bucket") == "directory-sdk"
    ]
    assert actions == [
        ("CreateBucket", "admin", 200),
        ("PutObject", "admin", 200),
        ("RenameObject", "admin", 200),
        ("CreateSession", "admin", 200),
        ("GetObject", "directory-reader", 200),
    ], actions


def prepare_archive(root):
    """Age one disposable test row offline, then convert the fixture to SQLCipher."""
    bucket = "restore-sdk"
    plain = root / "plain"
    with patch.dict(os.environ):
        for item in (
            "CUTIE_S3_DOMAIN", "CUTIE_INVENTORY_BUCKET", "CUTIE_PRIVATE_ACLS",
            "CUTIE_SEAL_BODIES", "CUTIE_SEAL_PARTS", "CUTIE_OBJECT_KMS_CONFIG",
        ):
            os.environ.pop(item, None)
        with (root / "setup").open("wb") as log, start(plain, error_log=log) as (s3, _, _):
            s3.create_bucket(Bucket=bucket)
            plan = dict(Id="report", Status="Enabled", Tierings=[dict(Days=90, AccessTier="ARCHIVE_ACCESS")])
            s3.put_bucket_intelligent_tiering_configuration(
                Bucket=bucket, Id="report", IntelligentTieringConfiguration=plan
            )
            s3.put_object(Bucket=bucket, Key="doc", Body=b"T" * 131072, StorageClass="INTELLIGENT_TIERING")
        source = plain / "cutie.db"
        with closing(sqlite3.connect(source)) as db, db:
            changed = db.execute(
                "UPDATE object_tiers SET accessed=accessed-91*86400, due=due-91*86400 "
                "WHERE bucket=? AND key='doc' AND due IS NOT NULL", (bucket,)
            )
            assert changed.rowcount == 1
        env = dict(os.environ, CUTIE_DATA=str(root / "db"), CUTIE_SECURITY_FILE=str(root / "profile.json"),
                   CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
        profile = json.loads((root / "profile.json").read_text())
        (root / "old.key").write_bytes(os.urandom(32))
        profile["db_key_file"] = str(root / "old.key")
        (root / "old.json").write_text(json.dumps(profile))
        stage = dict(env, CUTIE_DATA=str(root / "staged"), CUTIE_SECURITY_FILE=str(root / "old.json"))
        subprocess.run([binary, "--encrypt-copy", source], env=stage, check=True, timeout=30, stdout=subprocess.PIPE)
        subprocess.run([binary, "--rotate-body-keys", root / "staged/cutie.db", root / "old.json"],
                       env=env, check=True, timeout=30, stdout=subprocess.PIPE)


def sealed_environment(root):
    arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"
    key = root / "object.key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    config = root / "object-kms.json"
    config.write_text(json.dumps({arn: ["/bin/cat", str(key)]}))
    config.chmod(0o600)
    return dict(CUTIE_SEAL_BODIES="1", CUTIE_OBJECT_KMS_CONFIG=str(config), CUTIE_PRIVATE_ACLS="1")


@contextmanager
def hybrid_server(runtime, expected_errors, partial_reads=1, prepare=None, verify=None, domain=None, successes=None, streamed=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cert = root / "cert"
        test_certificate(cert, root / "private", domain=domain)
        (root / "key").write_bytes(secrets.token_bytes(32))
        (root / "profile.json").write_text(
            json.dumps(
                dict(
                    certificate=str(cert),
                    private_key=str(root / "private"),
                    db_key_file=str(root / "key"),
                    hybrid_only=True,
                    users=[],
                    protected_buckets=[],
                )
            )
        )
        if prepare is not None:
            prepare(root)
        log = root / "audit"
        env = sealed_environment(root) if domain else {}
        if domain:
            env.update(CUTIE_S3_DOMAIN=domain, CUTIE_INVENTORY_BUCKET="reports")
        env["CUTIE_SEAL_PARTS"] = "1"
        if streamed:
            env.update(CUTIE_PUT_MIB="33", CUTIE_PART_MIB="33")
            runtime += " 33 MiB"
        with (
            patch.dict(os.environ, env),
            log.open("wb") as out,
            server(root / "db", security=root, error_log=out) as (client, _),
        ):
            yield client.meta.endpoint_url.replace("127.0.0.1", domain or "127.0.0.1"), cert
        events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
        # Deleting a fast, local-only rule can race the background snapshot.
        analysis = [e for e in events if (e.get("request") or {}).get("operation") == "AnalyticsDelivery"]
        assert all(e["peer"] is None and e["request"]["actor"] == "analytics"
                   and e["status"] in (200, 409) for e in analysis)
        events = [e for e in events if e not in analysis]
        jobs = [e for e in events if e["request"]["operation"] == "InventoryDelivery"]
        if domain:
            verify_legacy_adapters(events)
            assert len(jobs) == 1 and jobs[0]["status"] == 200 and jobs[0]["peer"] is None
            events = [e for e in events if e not in jobs]
        assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
        failures = [(e["request"]["operation"], e["status"]) for e in events if e["status"] >= 400]
        assert [status for _, status in failures] == expected_errors, (runtime, failures)
        assert (
            sum(e["status"] == 206 and e["request"]["operation"] == "GetObject" for e in events)
            == partial_reads
        )
        if verify is not None:
            verify(root, events)
        if successes is not None:
            successes.update(e["request"]["operation"] for e in events
                             if e["request"].get("bucket") != "legacy-sdk"
                             and 200 <= e["status"] < 300 and not (e.get("result") or {}).get("delete_errors"))
        print(runtime, "hybrid SDK passed", len(events), "audit events")


@contextmanager
def virtual_server(runtime, successes=None):
    with hybrid_server(
        runtime + " virtual", expected_errors=[403] + [404] * 7, partial_reads=0,
        domain="s3.cutie.test", successes=successes, prepare=prepare_archive
    ) as (endpoint, cert):
        yield endpoint, cert
        rows = [
            json.loads(line)
            for line in (cert.parent / "audit").read_text().splitlines()
            if line.startswith("{")
        ]
        assert [r["status"] for r in rows if r["request"]["operation"] == "GetPart"] == [200, 403, 404, 206]
        for kind in ("MetricsConfiguration", "AnalyticsConfiguration", "IntelligentTieringConfiguration", "Website"):
            sequence = [
                (r["request"]["operation"], r["status"]) for r in rows
                if "Bucket" + kind in r["request"]["operation"]
            ]
            listing = [] if kind == "Website" else [(f"ListBucket{kind}s", 200)]
            assert sequence == [
                (f"PutBucket{kind}", 200),
                (f"GetBucket{kind}", 200),
                *listing,
                (f"DeleteBucket{kind}", 204),
                (f"GetBucket{kind}", 404),
            ], sequence
