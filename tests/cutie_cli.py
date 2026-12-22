"""Exercise migration, retry, conflict and an encrypted recovery rehearsal."""

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.request import urlopen

from local_store import binary, new_client, start, test_certificate

import recovery


@contextmanager
def origin(path, secret):
    if not os.getenv("MINIO_BIN"):
        with start(path, secret=secret) as (s3, _, _):
            yield s3
        return
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    url = "http://" + address
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(path.parent),
        "MINIO_ROOT_USER": "test",
        "MINIO_ROOT_PASSWORD": secret,
        "MINIO_BROWSER": "off",
        "MINIO_UPDATE": "off",
    }
    proc = subprocess.Popen(
        [os.environ["MINIO_BIN"], "server", "--address", address, str(path)], env=env
    )
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError("MinIO failed to start")
            try:
                with urlopen(url + "/minio/health/cluster", timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("MinIO not ready")
        yield new_client(url, secret)
    finally:
        proc.terminate()
        proc.wait(timeout=15)


cli = [sys.executable, "cutie"]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    a, b = secrets.token_hex(32), secrets.token_hex(32)
    with (
        origin(root / "source", a) as src,
        start(root / "target", secret=b) as (dst, _, _),
    ):
        env = dict(
            os.environ,
            MINIO_ACCESS_KEY="test",
            MINIO_SECRET_KEY=a,
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=b,
            CUTIE_BIN=str(binary),
        )
        args = [
            *cli,
            "migrate",
            "minio",
            "--from-url",
            src.meta.endpoint_url,
            "--to-url",
            dst.meta.endpoint_url,
            "--bucket",
            "photos",
        ]
        src.create_bucket(Bucket="photos")
        dst.create_bucket(Bucket="photos")
        obj = {"Bucket": "photos", "Key": "trip/서울 +#.txt"}
        src.put_object(
            **obj,
            Body=b"hi",
            ContentType="text/plain",
            Metadata={"owner": "a"},
            Tagging="category=trip",
        )
        src.put_object(Bucket="photos", Key="large", Body=b"x" * (9 * 1024 * 1024))
        src.put_object(Bucket="photos", Key="empty", Body=b"")

        def run(*extra, code=0):
            r = subprocess.run(
                [*args, *extra],
                env=env,
                check=False,
                capture_output=True,
                text=True,
                timeout=45,
            )
            assert r.returncode == code, (r.stdout, r.stderr)
            return json.loads(r.stdout)["results"]

        assert run() == {"planned": 3}
        assert dst.list_objects_v2(Bucket="photos")["KeyCount"] == 0
        assert run("--apply", "--report", root / "log") == {"copied": 3}
        assert len((root / "log").read_text().splitlines()) == 4
        assert run("--apply") == {"matched": 3}
        assert run("--verify-only") == {"matched": 3}
        src.create_bucket(Bucket="more")
        dst.create_bucket(Bucket="more")
        src.put_object(Bucket="more", Key="missing", Body=b"source")
        dst.put_object(Bucket="more", Key="extra", Body=b"target")
        all_args = [*args[:-2], "--all-buckets"]
        audit = subprocess.run(
            [*all_args, "--verify-only"], env=env, check=False, capture_output=True
        )
        assert audit.returncode == 2, audit.stderr
        summary = {
            entry["bucket"]: entry["results"]
            for entry in json.loads(audit.stdout)["buckets"]
        }
        assert summary == {
            "photos": {"matched": 3},
            "more": {"target_only": 1, "missing": 1},
        }
        assert dst.list_objects_v2(Bucket="more")["KeyCount"] == 1
        subprocess.run([*all_args, "--apply"], env=env, check=True, capture_output=True)
        assert dst.get_object(Bucket="more", Key="missing")["Body"].read() == b"source"
        print("Read-only bidirectional verification and multi-bucket copy passed")
        src.put_object(**obj, Body=b"different")
        assert run("--apply", code=2) == {"matched": 2, "conflict": 1}
        assert dst.get_object(**obj)["Body"].read() == b"hi"
        assert src.get_object(**obj)["Body"].read() == b"different"
        print(
            "Migration plan, tagged object, empty object, multipart, retry and conflict passed"
        )
        assert (
            json.loads(
                subprocess.check_output(
                    [*cli, "doctor", "--data", root / "target"], env=env
                )
            )["bodies"]["verified_bytes"]
            == 9 * 1024 * 1024 + 14
        )
        src.create_bucket(Bucket="access-source")
        dst.create_bucket(Bucket="access-target")
        args[-1] = "access-source"
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Principal": {"AWS": ["*"]},
                    "Resource": ["arn:aws:s3:::access-source/public/*"],
                }
            ],
        }
        src.put_bucket_policy(Bucket="access-source", Policy=json.dumps(doc))
        plan = [*args, "--target-bucket", "access-target", "--policy"]
        result = json.loads(subprocess.check_output(plan, env=env))
        assert result["public_read_grant"] and result["results"] == {"planned": 1}
        bad_pin = subprocess.run(
            [
                *plan,
                "--apply",
                "--exclusive-target",
                "--allow-public-read",
                "--policy-sha256",
                "0" * 64,
            ],
            env=env,
            check=False,
            capture_output=True,
        )
        assert bad_pin.returncode == 1 and b"Review the plan" in bad_pin.stderr

        approve = [
            *plan,
            "--exclusive-target",
            "--apply",
            "--policy-sha256",
            result["policy_sha256"],
        ]
        blocked = subprocess.run(approve, env=env, check=False, capture_output=True)
        assert blocked.returncode and b"--allow-public-read" in blocked.stderr, (
            blocked.stderr
        )
        assert json.loads(
            subprocess.check_output([*approve, "--allow-public-read"], env=env)
        )["results"] == {"copied": 1}
        assert json.loads(subprocess.check_output(plan, env=env))["results"] == {
            "matched": 1
        }
        assert dst.get_bucket_policy_status(Bucket="access-target")["PolicyStatus"][
            "IsPublic"
        ]
        assert dst.list_objects(Bucket="access-target")["Marker"] == ""
        dst.put_object(Bucket="access-target", Key="public/test", Body=b"public")
        assert (
            urlopen(dst.meta.endpoint_url + "/access-target/public/test").read()
            == b"public"
        )
        print(
            "Native policy validation, resource mapping and explicit public approval passed"
        )
        for server in (src, dst):
            server.create_bucket(Bucket="timeline")
            server.put_bucket_versioning(
                Bucket="timeline", VersioningConfiguration={"Status": "Enabled"}
            )
            assert "Delimiter" not in server.list_objects(
                Bucket="timeline", Delimiter=""
            )
            assert "Delimiter" not in server.list_objects_v2(
                Bucket="timeline", Delimiter=""
            )
        args[-1] = "timeline"
        entry = {"Bucket": "timeline", "Key": "한글/notes +%.txt"}
        src.put_object(**entry, Body=b"one", Tagging="phase=first")
        src.put_object(**entry, Body=b"two")
        src.delete_object(**entry)
        src.put_object(**entry, Body=b"three")
        src.delete_object(**entry)
        src.put_object(Bucket="timeline", Key="movie", Body=b"z" * (9 * 1024 * 1024))
        assert run("--versions")["planned"] == 6
        assert run("--versions", "--verify-only", code=2)["planned"] == 6
        assert not dst.list_object_versions(Bucket="timeline").get("Versions")
        replay = ["--versions", "--apply", "--exclusive-target"]
        result = run(*replay, "--report", root / "history.jsonl")
        assert result["copied"] == 6 and result["markers"] == 2
        assert run(*replay)["matched"] == 6
        versions = dst.list_object_versions(Bucket="timeline", Prefix=entry["Key"])
        assert versions["DeleteMarkers"][0]["IsLatest"]
        assert [
            dst.get_object(**entry, VersionId=v["VersionId"])["Body"].read()
            for v in versions["Versions"]
        ] == [b"three", b"two", b"one"]
        src.put_object(**entry, Body=b"after")
        assert run(*replay)["copied"] == 1
        assert dst.get_object(**entry)["Body"].read() == b"after"
        dst.put_object(**entry, Body=b"foreign")
        conflict = subprocess.run(
            [*args, *replay], env=env, check=False, capture_output=True
        )
        assert conflict.returncode and b"longer" in conflict.stderr, conflict.stderr
        assert dst.get_object(**entry)["Body"].read() == b"foreign"
        print(
            "Version history, tombstones, incremental replay and foreign writes passed"
        )
        for server in (src, dst):
            server.create_bucket(Bucket="locked", ObjectLockEnabledForBucket=True)
        args[-1] = "locked"
        protected = {"Bucket": "locked", "Key": "records"}
        deadline = (datetime.now(UTC) + timedelta(hours=3)).replace(microsecond=0)
        src.put_object(
            **protected,
            Body=b"held",
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=deadline,
            ObjectLockLegalHoldStatus="ON",
        )
        refused = subprocess.run(
            [*args, *replay], env=env, check=False, capture_output=True
        )
        assert refused.returncode == 1 and b"preserve-lock" in refused.stderr, (
            refused.stderr
        )
        assert run(*replay, "--preserve-lock")["copied"] == 1
        assert run("--versions", "--preserve-lock", "--verify-only")["matched"] == 1
        assert dst.get_object_retention(**protected)["Retention"] == {
            "Mode": "COMPLIANCE",
            "RetainUntilDate": deadline,
        }
        assert dst.get_object_legal_hold(**protected)["LegalHold"]["Status"] == "ON"
        print("Opt-in Object Lock migration preserved COMPLIANCE and legal hold")
    report = json.loads(
        subprocess.check_output([*cli, "doctor", "--data", root / "target"], env=env)
    )
    assert report["bodies"]["verified_bytes"] >= 9 * 1024 * 1024 + 2
    assert report["capacity"]["status"] == "need baseline"
    baseline = root / "baseline.json"
    baseline.write_text(
        json.dumps(
            dict(
                report,
                sampled_at=report["sampled_at"] - 86400,
                free_bytes=report["free_bytes"] + 1024**3,
            )
        )
    )
    prediction = subprocess.run(
        [
            *cli,
            "doctor",
            "--data",
            root / "target",
            "--baseline",
            baseline,
            "--warn-days",
            "999999",
        ],
        env=env,
        check=False,
        capture_output=True,
    )
    assert prediction.returncode == 2, prediction.stderr
    assert json.loads(prediction.stdout)["capacity"]["days_to_reserve"] is not None
    baseline.write_text(json.dumps(dict(report, volume=-1)))
    assert (
        subprocess.run(
            [*cli, "doctor", "--data", root / "target", "--baseline", baseline],
            env=env,
            check=False,
            capture_output=True,
        ).returncode
        == 1
    )
    print("Capacity estimate, low-space exit and wrong-volume rejection passed")
    sec = root / "security"
    sec.mkdir()
    test_certificate(sec / "cert", sec / "private")
    (sec / "key").write_bytes(os.urandom(32))
    profile = sec / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "certificate": str(sec / "cert"),
                "private_key": str(sec / "private"),
                "db_key_file": str(sec / "key"),
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
                "users": [],
                "protected_buckets": [],
            }
        )
    )
    with (
        (root / "audit").open("wb") as log,
        recovery.server(root / "live", security=sec, error_log=log) as (s3, _),
    ):
        s3.create_bucket(Bucket="photos")
        req = s3.put_object(**obj, Body=b"test")["ResponseMetadata"]["RequestId"]
    entry = json.loads(
        subprocess.check_output([*cli, "request", req, "--log", root / "audit"])
    )
    assert entry["status"] == 200 and entry["operation"] == "PutObject", entry
    env.update(CUTIE_DATA=str(root / "snapshot"), CUTIE_SECURITY_FILE=str(profile))
    out = subprocess.check_output(
        [binary, "--snapshot", root / "live/cutie.db", profile], env=env
    )
    digest = json.loads(out.splitlines()[-1])["snapshot_sha256"]
    drill = [
        *cli,
        "doctor",
        "--data",
        root / "live",
        "--restore",
        root / "snapshot/cutie.db",
    ]
    result = json.loads(subprocess.check_output([*drill, digest], env=env))
    assert result["restore"]["verified_bytes"] == 4
    assert (
        subprocess.run(
            [*drill, "0" * 64], env=env, check=False, capture_output=True
        ).returncode
        != 0
    )
    print(
        "Doctor verified live bodies, restored encrypted snapshot and rejected incorrect digest"
    )
