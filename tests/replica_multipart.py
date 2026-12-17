"""Exercise the real HTTPS relay, including crashes between S3 success and local fsync."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from replicate_versions import login, profile
from sealed_parts import setup
from sealed_version import call

from recovery import release, server

MIB = 1024**2
CRASH = """import sys, os, runpy
from pathlib import Path
from botocore.client import BaseClient
original=BaseClient._make_api_call
operation=sys.argv[1]
def lose(self,name,params):
    result=original(self,name,params)
    if name==operation:
        os._exit(71)
    return result
BaseClient._make_api_call=lose
sys.path.insert(0,str(Path(sys.argv[2]).resolve().parent))
sys.argv=sys.argv[2:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""


def digest(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def reject(fn, **args):
    try:
        fn(**args)
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] in (403, 404), error.response
    else:
        raise AssertionError("unexpected multipart access")


def staging_quota(root):
    keys = root / "quota-keys"
    password = profile(keys, "replica_writer")
    path = keys / "profile.json"
    config = json.loads(path.read_bytes())
    config.update(replica_multipart=True, replica_staging_limits=dict(max_uploads=2, max_bytes=16))
    path.write_text(json.dumps(config))

    def bounded(fn, **kwargs):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503, exc.response
            return None

    def client(admin):
        creds = login(admin, keys, "replica_writer", password)
        return boto3.client(
            "s3",
            endpoint_url=admin.meta.endpoint_url,
            region_name="us-east-1",
            verify=str(keys / "cert"),
            aws_access_key_id=creds["ACCESS_KEY_ID"],
            aws_secret_access_key=creds["SECRET_ACCESS_KEY"],
            aws_session_token=creds["SESSION_TOKEN"],
            config=Config(retries={"total_max_attempts": 1}),
        )

    ref = dict(Bucket="archive", Key="pending")
    opts = dict(**ref, ChecksumAlgorithm="SHA256", ServerSideEncryption="AES256")
    with (
        server(root / "quota", security=keys, error_log=subprocess.DEVNULL) as (admin, _),
        closing(client(admin)) as writer,
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        for bucket in ("archive", "plain"):
            admin.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        replies = list(pool.map(lambda _: bounded(writer.create_multipart_upload, **opts), range(6)))
        sessions = [dict(**ref, UploadId=r["UploadId"]) for r in replies if r]
        assert len(sessions) == 2

        def part(args):
            return bounded(
                writer.upload_part, **args, PartNumber=1, Body=b"a" * 10, ChecksumSHA256=digest(b"a" * 10)
            )

        results = list(pool.map(part, sessions))
        assert results.count(None) == 1
        empty, full = sessions[results.index(None)], sessions[1 - results.index(None)]
        writer.upload_part(**empty, PartNumber=1, Body=b"b" * 6, ChecksumSHA256=digest(b"b" * 6))
        writer.upload_part(**full, PartNumber=1, Body=b"c" * 10, ChecksumSHA256=digest(b"c" * 10))
        separate = writer.create_multipart_upload(**dict(opts, Bucket="plain"))
        writer.upload_part(
            Bucket="plain",
            Key="pending",
            UploadId=separate["UploadId"],
            PartNumber=1,
            Body=b"d" * 16,
            ChecksumSHA256=digest(b"d" * 16),
        )
    with (
        server(root / "quota", security=keys, error_log=subprocess.DEVNULL) as (admin, _),
        closing(client(admin)) as writer,
    ):
        assert bounded(writer.create_multipart_upload, **opts) is None
        assert (
            bounded(
                writer.upload_part, **full, PartNumber=1, Body=b"x" * 11, ChecksumSHA256=digest(b"x" * 11)
            )
            is None
        )
        assert writer.list_parts(**full)["Parts"][0]["ChecksumSHA256"] == digest(b"c" * 10)
        writer.abort_multipart_upload(**empty)
        writer.upload_part(**full, PartNumber=2, Body=b"e" * 6, ChecksumSHA256=digest(b"e" * 6))
        writer.create_multipart_upload(**opts)
        assert len(writer.list_multipart_uploads(Bucket="archive")["Uploads"]) == 2
    print(
        "Concurrent staging quota verified 2 of 6 sessions, 16 bytes, replacement, bucket isolation, STS restart and abort"
    )


def policy_restart(root):
    keys = root / "restart-keys"
    writer = profile(keys, "replica_writer")
    path = keys / "profile.json"
    config = json.loads(path.read_bytes())
    obj = dict(Bucket="archive", Key="policy")
    opts = dict(
        **obj,
        ServerSideEncryption="AES256",
        ChecksumAlgorithm="SHA256",
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=4),
    )
    for stage in ("default", "open", "full", "disabled", "shortened", "restored"):
        if stage != "default":
            config["replica_multipart"] = stage != "disabled"
        config["replica_max_retention_days"] = 2 if stage == "shortened" else 14
        path.write_text(json.dumps(config))
        with (
            patch.dict(os.environ, CUTIE_RESERVE_MIB=str(2**40) if stage == "full" else "1"),
            server(root / "policy", security=keys, error_log=subprocess.DEVNULL) as (admin, _),
            closing(
                boto3.client(
                    "s3",
                    endpoint_url=admin.meta.endpoint_url,
                    config=Config(retries={"total_max_attempts": 1}),
                    region_name="us-east-1",
                    verify=str(keys / "cert"),
                    aws_access_key_id="replica_writer",
                    aws_secret_access_key=writer,
                )
            ) as client,
        ):
            if stage == "default":
                admin.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
                admin.create_bucket(Bucket="plain")
                reject(client.create_multipart_upload, **opts)
            elif stage == "open":
                reject(
                    client.create_multipart_upload,
                    Bucket="plain",
                    Key="policy",
                    ServerSideEncryption="AES256",
                    ChecksumAlgorithm="SHA256",
                )
                session = dict(**obj, UploadId=client.create_multipart_upload(**opts)["UploadId"])
                data = b"policy-bound"
                result = client.upload_part(**session, PartNumber=1, Body=data, ChecksumSHA256=digest(data))
                receipt = dict(PartNumber=1, ETag=result["ETag"], ChecksumSHA256=digest(data))
                request = dict(
                    **session,
                    IfNoneMatch="*",
                    MultipartUpload=dict(Parts=[receipt]),
                    ChecksumSHA256=digest(hashlib.sha256(data).digest()) + "-1",
                )
            elif stage == "full":
                replacement = b"should not replace prior data"
                for n in (1, 2):
                    try:
                        client.upload_part(
                            **session, PartNumber=n, Body=replacement, ChecksumSHA256=digest(replacement)
                        )
                    except ClientError as exc:
                        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
                    else:
                        raise AssertionError("reserve did not block the relay part")
                (item,) = client.list_parts(**session)["Parts"]
                assert item["ETag"] == receipt["ETag"] and item["ChecksumSHA256"] == digest(data)
                print("Storage reserve blocked replacement and growth with 503, original receipt preserved")
            elif stage == "restored":
                ack = client.complete_multipart_upload(**request)
                body = admin.get_object(**obj, VersionId=ack["VersionId"])
                assert body["Body"].read() == data and body["ObjectLockMode"] == "COMPLIANCE"
            else:
                reject(client.complete_multipart_upload, **request)
                assert not admin.list_object_versions(Bucket="archive").get("Versions")
                assert len(admin.list_parts(**session)["Parts"]) == 1
    print(
        "Replica multipart restart verified default denial, plain bucket denial, disabled writer, shorter cap and retained completion"
    )


def cli_append(binary, root, ca, target, env):
    # One temporary writer across independent CLI processes. No inherited
    # account configuration, credentials in argv or calls to a public endpoint.
    private = dict(
        PATH=os.environ["PATH"],
        HOME=str(root),
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DEFAULT_REGION="us-east-1",
        AWS_MAX_ATTEMPTS="1",
        AWS_CA_BUNDLE=str(ca),
        AWS_PAGER="",
        NO_PROXY="localhost,127.0.0.1",
    )
    for k in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN"):
        private["AWS_" + k] = env["CUTIE_REPLICA_" + k]

    def run(op, *, body=None, error=None, **params):
        cmd = [
            binary,
            "--endpoint-url",
            target.meta.endpoint_url,
            "s3api",
            op,
            "--output",
            "json",
            "--cli-input-json",
            json.dumps(params),
        ]
        if body:
            cmd.extend(["--body", body])
        result = subprocess.run(cmd, env=private, capture_output=True, timeout=45, check=False)
        if error:
            assert result.returncode and error.encode() in result.stderr, op
            return
        assert result.returncode == 0, (op, result.returncode)
        return json.loads(result.stdout or b"{}")

    ref = dict(Bucket="archive", Key="cli/sample")
    opts = dict(**ref, ServerSideEncryption="AES256", ChecksumAlgorithm="SHA256")
    session = dict(**ref, UploadId=run("create-multipart-upload", **opts)["UploadId"])
    parts = []
    path = root / "cli-body"
    payloads = [os.urandom(5 * MIB), b"tail"]
    for n, data in enumerate(payloads, 1):
        path.write_bytes(data)
        ack = run("upload-part", **session, body=path, PartNumber=n, ChecksumSHA256=digest(data))
        assert ack["ChecksumSHA256"] == digest(data)
        parts.append(dict(PartNumber=n, ETag=ack["ETag"], ChecksumSHA256=digest(data)))
    assert [r["ETag"] for r in run("list-parts", **session)["Parts"]] == [p["ETag"] for p in parts]
    composite = digest(b"".join(hashlib.sha256(b).digest() for b in payloads)) + "-2"
    request = dict(**session, MultipartUpload=dict(Parts=parts), ChecksumSHA256=composite)
    run("complete-multipart-upload", **request, error="AccessDenied")
    ack = run("complete-multipart-upload", **request, IfNoneMatch="*")
    assert ack["ChecksumSHA256"] == composite
    assert target.get_object(**ref, VersionId=ack["VersionId"])["Body"].read() == b"".join(payloads)
    pending = run("create-multipart-upload", **opts)["UploadId"]
    assert run("list-multipart-uploads", Bucket="archive")["Uploads"][0]["UploadId"] == pending
    run("abort-multipart-upload", **ref, UploadId=pending)
    assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
    print(
        "AWS CLI STS replica multipart verified two SHA256 parts, conditional completion, 403 without condition and abort"
    )


def exercise(root, mib, previous, cli, cold_snapshot, source_offline, rule):
    left, right = root / "origin", root / "receiver"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    path = right / "profile.json"
    config = json.loads(path.read_bytes())
    other = right / "other"
    other.write_text(secrets.token_hex(32))
    other.chmod(0o600)
    config["users"].append(dict(config["users"][0], name="other", access_key="other", secret_file=str(other)))
    monitor = right / "monitor"
    monitor.write_text(secrets.token_hex(32))
    monitor.chmod(0o600)
    config["users"].append(
        dict(
            config["users"][0],
            name="monitor",
            role="replica_reader",
            access_key="monitor",
            secret_file=str(monitor),
        )
    )
    config["replica_multipart"] = True
    config["replica_staging_limits"] = dict(max_uploads=1, max_bytes=mib * MIB)
    path.write_text(json.dumps(config))
    state = root / "state"
    state.mkdir(mode=0o700)
    vault = root / "vault"
    setup(vault)

    def capture():
        return call(
            root / "snapshot", vault / "key.json", "--snapshot", root / "dst/cutie.db", right / "key.json"
        )

    with (
        server(root / "dst", security=right, error_log=subprocess.DEVNULL) as (target, _),
        ExitStack() as origin,
    ):
        disposable = origin.enter_context(tempfile.TemporaryDirectory(dir=root))
        source, _ = origin.enter_context(
            server(Path(disposable) / "src", security=left, error_log=subprocess.DEVNULL, read_timeout=90)
        )
        for site in (source, target):
            site.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        env = dict(os.environ)

        def capacity(plan, *, expected=True, invalid=False, **limits):
            payload = plan if isinstance(plan, bytes) else json.dumps(plan).encode()
            local = dict(
                os.environ, CUTIE_DATA=str(root / "dst"), CUTIE_SECURITY_FILE=str(right / "profile.json")
            )
            local.update(limits)
            output = subprocess.run(
                [release, "--check-replay", "archive"],
                env=local,
                check=False,
                input=payload,
                capture_output=True,
                timeout=20,
            )
            assert b"private.bin" not in output.stdout + output.stderr
            if invalid:
                assert output.returncode and not output.stdout
                return
            assert (output.returncode == 0) == expected, (output.stdout, output.stderr)
            report = json.loads(output.stdout)
            assert report["sufficient"] == expected and ("capacity_sha256" in report) == expected
            return report

        def refresh():
            for prefix, site, keys, role, secret in [
                ("AWS_", source, left, "replica_reader", reader),
                ("CUTIE_REPLICA_", target, right, "replica_writer", writer),
            ]:
                env.update({prefix + k: v for k, v in login(site, keys, role, secret).items()})

        refresh()

        def invoke(*opts, code=0, crash=None, tool="tools/replicate_versions.py", pinned=True):
            args = [sys.executable]
            if crash:
                args.extend(["-c", CRASH, crash])
            args.extend(
                [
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
                    "docs/",
                    "--state-dir",
                    state,
                    *opts,
                ]
            )
            if pinned and {"--plan", "--plan-sha256"}.intersection(opts):
                args.extend(anchor)
            if rule and not {"--abort-plan", "--abort-sha256", "--replica-only"}.intersection(opts):
                args.extend(["--replication-role", ROLE])
            result = subprocess.run(args, env=env, capture_output=True, check=False, timeout=360)
            assert result.returncode == (71 if crash else code), (result.stderr, result.stdout)
            for value in (reader, writer, env["CUTIE_REPLICA_SESSION_TOKEN"], "private.bin"):
                assert value.encode() not in result.stderr + result.stdout
            if not crash and code in (0, 3):
                return json.loads(result.stdout)
            assert not result.stdout

        obj = dict(Bucket="archive", Key="docs/private.bin")
        if rule:
            from replication import ROLE, configuration

            def configure(status):
                cfg = configuration("docs/", status)
                cfg["Rules"][0]["Destination"]["Bucket"] = "arn:aws:s3:::archive"
                source.put_bucket_replication(Bucket="archive", ReplicationConfiguration=cfg)

            configure("Enabled")
        source.put_object(**obj, Body=b"prior")
        prior = invoke(tool=previous)
        approved_points = root / "approved"
        approved_points.mkdir(mode=0o700)
        checkpoint = invoke("--follow-seconds", "1", "--points-dir", approved_points, "--passes", "1")
        assert checkpoint["checkpoint_sha256"] == prior["checkpoint_sha256"]
        anchor = ["--points-dir", approved_points, "--resume-from", checkpoint["checkpoint_sha256"]]
        part = os.urandom(8 * MIB)
        upload = source.create_multipart_upload(
            **obj,
            Metadata={"owner": "archive"},
            Tagging="tier=one",
            ObjectLockLegalHoldStatus="ON",
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=3),
        )
        session = dict(**obj, UploadId=upload["UploadId"])
        sha = hashlib.sha256()
        parts = []
        count = (mib + 7) // 8
        for index in range(count):
            data = part if index < count - 1 else part[: (mib - 8 * index) * MIB]
            sha.update(data)
            result = source.upload_part(**session, PartNumber=index + 1, Body=data)
            parts.append(dict(PartNumber=index + 1, ETag=result["ETag"]))
        source.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
        invoke(code=1)
        flags = ["--multipart-mib", str(max(mib, 512))]
        if mib == 33:
            invoke(*flags, crash="CreateMultipartUpload")
            invoke(*flags, code=1)
            invoke("--abort-plan", code=1)
            (orphan,) = target.list_multipart_uploads(Bucket="archive")["Uploads"]
            target.abort_multipart_upload(**obj, UploadId=orphan["UploadId"])
            invoke(*flags, "--part-limit", "1", code=3)
            pin = invoke("--abort-plan")["abort_sha256"]
            invoke("--abort-sha256", "0" * 64, code=1)
            corrupt = json.loads((state / "versions.json").read_bytes())["state"]["upload"]
            bad = os.urandom(len(part))
            target.upload_part(
                **obj, UploadId=corrupt["id"], PartNumber=1, Body=bad, ChecksumSHA256=digest(bad)
            )
            invoke(*flags, code=1)
            invoke("--abort-sha256", pin, code=1)
            pin = invoke("--abort-plan")["abort_sha256"]
            invoke("--abort-sha256", pin, crash="AbortMultipartUpload")
            invoke(*flags, code=1)
            assert invoke("--abort-plan")["missing"]
            assert invoke("--abort-sha256", pin)["confirmed_versions"] == 1
            assert target.get_object(**obj)["Body"].read() == b"prior"
        plan = invoke(*flags, "--plan", "--part-limit", "2")
        assert plan["multipart_parts"] == count and plan["saved_parts"] == 0
        assert plan["anchor_sha256"] == anchor[-1]
        before = capacity(plan)
        assert before["peak_uploads"] == 1 and before["peak_part_bytes"] == mib * MIB
        assert before["batch"]["new_part_bytes"] == mib * MIB and before["batch"]["new_parts"] == count
        assert before["staged"] == dict(uploads=0, parts=0, body_bytes=0)
        assert before["estimated_required_bytes"] == before["space"]["pending_growth_bytes"] + before[
            "reserve_bytes"
        ] + mib * MIB * 15 // 2 + 4 * MIB * (count + 1)
        refused = capacity(plan, expected=False, CUTIE_RESERVE_MIB=str(2**40))
        assert refused["shortfall_bytes"] > 0 and refused["within_limits"]
        assert not capacity(plan, expected=False, CUTIE_MULTIPART_MIB="32")["within_limits"]
        if mib == 33:
            capacity(dict(plan, capacity=dict(plan["capacity"], bucket="wrong")), invalid=True)
            capacity(dict(plan, saved_parts=count + 1), invalid=True)
            capacity(b" " * 65537, invalid=True)
            unpinned = invoke(*flags, "--plan", "--part-limit", "2", pinned=False)
            assert unpinned["plan_sha256"] != plan["plan_sha256"]
            assert capacity(unpinned)["capacity_sha256"] != before["capacity_sha256"]
            invoke(
                *flags,
                "--part-limit",
                "2",
                "--plan-sha256",
                plan["plan_sha256"],
                "--capacity-sha256",
                before["capacity_sha256"],
                pinned=False,
                code=1,
            )
            print("Trusted history bound both multipart approval and receiver capacity before staging")
            smaller = capacity(dict(plan, capacity=dict(plan["capacity"], sizes=[1])))
            invoke(
                *flags,
                "--part-limit",
                "2",
                "--plan-sha256",
                plan["plan_sha256"],
                "--capacity-sha256",
                smaller["capacity_sha256"],
                code=1,
            )
            invoke(*flags, "--capacity-sha256", before["capacity_sha256"], code=1)
            assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
            blocker = target.create_multipart_upload(Bucket="archive", Key="elsewhere")
            busy = capacity(plan, expected=False)
            assert busy["peak_uploads"] == 2 and not busy["staging_sufficient"]
            target.abort_multipart_upload(Bucket="archive", Key="elsewhere", UploadId=blocker["UploadId"])
        paused = invoke(
            *flags,
            "--part-limit",
            "2",
            "--plan-sha256",
            plan["plan_sha256"],
            "--capacity-sha256",
            before["capacity_sha256"],
            code=3,
        )
        assert paused["sent_parts"] == 2 and paused["advanced"] == 0 and paused["remaining"] == 1
        path = state / "versions.json"
        staged = json.loads(path.read_bytes())["state"]["upload"]
        assert len(staged["receipts"]) == 2
        active = dict(**obj, UploadId=staged["id"])
        if rule:
            saved = path.read_bytes()
            configure("Disabled")
            invoke(*flags, code=1)
            assert path.read_bytes() == saved and len(target.list_parts(**active)["Parts"]) == 2
            configure("Enabled")
            print("Disabled rule blocked multipart resume and preserved exactly two receipts")
        if mib == 33:
            monitor_keys = login(target, right, "monitor", monitor.read_text())
            before_check = path.read_bytes()
            with patch.dict(env, {"CUTIE_REPLICA_" + k: v for k, v in monitor_keys.items()}):
                invoke(*flags, "--plan", code=1)
                behind = invoke(*flags, "--check-backlog", code=3)
                assert behind["pending_bytes"] == mib * MIB and behind["remaining"] == 1
                assert behind["checkpoint_sha256"] is None
                openssl = shutil.which("openssl")
                assert openssl
                key = root / "monitor.pem"
                subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
                key.chmod(0o600)
                der = subprocess.check_output([openssl, "pkey", "-in", key, "-pubout", "-outform", "DER"])
                consumed = root / "consumed"
                consumed.mkdir(mode=0o700)
                sites = root / "sites.json"
                sites.write_text(
                    json.dumps(
                        dict(
                            endpoint=source.meta.endpoint_url,
                            bucket="archive",
                            replica_endpoint=target.meta.endpoint_url,
                            replica_bucket="archive",
                            prefix="docs/",
                            **({"replication_role": ROLE} if rule else {}),
                        )
                    )
                )
                request = ["--openssl", openssl, "--report-challenge", secrets.token_hex(32)]
                signed = invoke(*flags, "--check-backlog", *request, "--report-key", key, code=3)
                assert signed["payload"]["report"]["pending_bytes"] == mib * MIB

                def verify_alarm(*extra):
                    return subprocess.run(
                        [
                            sys.executable,
                            "tools/replica_health.py",
                            *request,
                            "--sites",
                            sites,
                            "--challenge-dir",
                            consumed,
                            "--backlog-public",
                            der[-32:].hex(),
                            "--max-age-seconds",
                            "600",
                            *extra,
                        ],
                        check=False,
                        input=json.dumps(signed).encode(),
                        capture_output=True,
                        timeout=15,
                    )

                if rule:
                    expected = sites.read_bytes()
                    sites.write_bytes(expected.replace(ROLE.encode(), (ROLE + "Other").encode()))
                    assert verify_alarm().returncode == 1
                    sites.write_bytes(expected)
                    print("Signed backlog rejected another role without consuming the challenge")
                result = verify_alarm()
                assert result.returncode == 3, result.stderr
                alert = json.loads(result.stdout)
                assert alert["signatures_verified"] and not alert["within_limits"] and alert["remaining"] == 1
                print("Signed read-only backlog alarm verified without any staging access")
                directory = root / "textfiles"
                directory.mkdir(mode=0o750)
                for bound, expected_code in ((mib * MIB - 1, 3), (mib * MIB, 0)):
                    request[-1] = secrets.token_hex(32)
                    signed = invoke(*flags, "--check-backlog", *request, "--report-key", key, code=3)
                    result = verify_alarm(
                        "--max-lag-seconds",
                        "600",
                        "--max-pending-bytes",
                        str(bound),
                        "--prometheus",
                        "cold",
                        "--textfile-dir",
                        directory,
                    )
                    assert result.returncode == expected_code and not result.stdout, result.stderr
                    gauges = (directory / "cutie_replication_cold.prom").read_text()
                    assert 'pending_bytes{route="cold"} ' + str(mib * MIB) in gauges
                    assert 'within_limits{route="cold"} ' + str(int(expected_code == 0)) in gauges
                    assert all(secret not in gauges for secret in ("private.bin", "docs/", reader, writer))
                print(
                    "Signed multipart backlog published a 33 MiB textfile alarm and exact threshold recovery"
                )
            assert path.read_bytes() == before_check
            print("Read-only STS backlog account saw pending bytes without access to staged parts")
        assert target.get_object(**obj)["Body"].read() == b"prior"
        invoke(*flags, "--verify-only", code=1)
        invoke(*flags, "--part-limit", "2", "--plan-sha256", plan["plan_sha256"], code=1)
        with closing(
            boto3.client(
                "s3",
                endpoint_url=target.meta.endpoint_url,
                region_name="us-east-1",
                verify=str(right / "cert"),
                aws_access_key_id="other",
                aws_secret_access_key=other.read_text(),
            )
        ) as foreign:
            reject(
                foreign.create_multipart_upload,
                **obj,
                ServerSideEncryption="AES256",
                ChecksumAlgorithm="SHA256",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=17),
            )
            reject(
                foreign.create_multipart_upload,
                **obj,
                ServerSideEncryption="AES256",
                ChecksumAlgorithm="CRC32",
            )
            reject(foreign.create_multipart_upload, **obj, ChecksumAlgorithm="SHA256")
            assert not foreign.list_multipart_uploads(Bucket="archive").get("Uploads")
            reject(foreign.list_parts, **active)
            reject(foreign.abort_multipart_upload, **active)
            reject(foreign.upload_part, **active, PartNumber=1, Body=part, ChecksumSHA256=digest(part))
            reject(
                foreign.complete_multipart_upload,
                **active,
                MultipartUpload={"Parts": staged["receipts"]},
                ChecksumSHA256=digest(
                    b"".join(base64.b64decode(v["ChecksumSHA256"]) for v in staged["receipts"])
                )
                + "-2",
                IfNoneMatch="*",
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
        ) as owner:
            attempt = dict(**active, MultipartUpload={"Parts": staged["receipts"]})
            composite = (
                digest(b"".join(base64.b64decode(v["ChecksumSHA256"]) for v in staged["receipts"])) + "-2"
            )
            reject(owner.complete_multipart_upload, **attempt, ChecksumSHA256=composite)
            reject(owner.complete_multipart_upload, **attempt, IfMatch="*", ChecksumSHA256=composite)
            reject(owner.complete_multipart_upload, **attempt, IfMatch=target.head_object(**obj)["ETag"])
            assert len(owner.list_parts(**active)["Parts"]) == 2
        refresh()
        invoke(*flags, crash="UploadPart")
        assert len(target.list_parts(**active)["Parts"]) == 3
        resume = invoke(*flags, "--plan", "--part-limit", "2")
        assert resume["saved_parts"] == 2
        after = capacity(resume)
        assert after["peak_uploads"] == 1 and after["peak_part_bytes"] == mib * MIB
        capacity(dict(resume, capacity=dict(resume["capacity"], active_sha256="0" * 64)), invalid=True)
        assert after["staged"] == dict(uploads=1, parts=3, body_bytes=24 * MIB)
        assert after["batch"]["new_part_bytes"] == (mib - 16) * MIB
        assert after["batch"]["new_parts"] == count - 2
        assert after["capacity_sha256"] != before["capacity_sha256"]
        invoke(
            *flags,
            "--part-limit",
            "2",
            "--plan-sha256",
            resume["plan_sha256"],
            "--capacity-sha256",
            before["capacity_sha256"],
            code=1,
        )
        print(
            "Receiver plan pinned, reserve and object limits enforced, three staged parts and two receipts reconciled"
        )
        paused = invoke(
            *flags,
            "--part-limit",
            "2",
            "--plan-sha256",
            resume["plan_sha256"],
            "--capacity-sha256",
            after["capacity_sha256"],
            code=3,
        )
        assert paused["reused_parts"] == 2 and paused["sent_parts"] == 2
        assert len(target.list_parts(**active)["Parts"]) == 4
        invoke(*flags, crash="CompleteMultipartUpload")
        assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
        invoke("--abort-plan", code=1)
        reconciled = capacity(invoke(*flags, "--plan"))
        assert reconciled["staged"]["uploads"] == 0 and reconciled["batch"]["versions"] == 0
        recovered = invoke(*flags)
        assert recovered["verified"] == 2 and recovered["sent_parts"] == 0
        assert len(target.list_object_versions(Bucket="archive")["Versions"]) == 2
        saved = target.get_object(**obj, ChecksumMode="ENABLED")
        assert saved["ChecksumSHA256"].endswith(f"-{count}") and saved["Metadata"] == {"owner": "archive"}
        assert saved["ObjectLockLegalHoldStatus"] == "ON" and saved["ObjectLockMode"] == "COMPLIANCE"
        actual = hashlib.sha256()
        for block in saved["Body"].iter_chunks(chunk_size=MIB):
            actual.update(block)
        assert actual.digest() == sha.digest()
        total = 2
        if mib == 33:
            # A pending upload must not block the next version of the same key.
            for index in range(2):
                new = source.create_multipart_upload(**obj, Metadata={"n": str(index)})
                session = dict(**obj, UploadId=new["UploadId"])
                parts = []
                for number in range(1, 6):
                    data = part if number < 5 else bytes([index])
                    response = source.upload_part(**session, PartNumber=number, Body=data)
                    parts.append(dict(PartNumber=number, ETag=response["ETag"]))
                source.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
            points = root / "points"
            points.mkdir(mode=0o700)
            watch = [*flags, "--follow-seconds", "1", "--passes", "1", "--points-dir", points]
            partial = invoke(*watch, "--part-limit", "2", code=3)
            assert partial["remaining"] == 2 and partial["checkpoint_sha256"] is None
            assert not list(points.iterdir())
            assert invoke(*flags, "--plan")["multipart_parts"] == 10
            assert invoke(*watch, "--part-limit", "3", code=3)["advanced"] == 1
            assert not list(points.iterdir())
            assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
            boundary = invoke(*watch)
            assert boundary["advanced"] == 1 and boundary["verified"] == 4
            assert (
                points / boundary["checkpoint_sha256"] / "versions.json"
            ).read_bytes() == path.read_bytes()
            print("Multipart follow held publication until all four versions passed verification")
            assert target.head_object(**obj)["Metadata"] == {"n": "1"}
            total += 2
        verified = invoke("--verify-only")
        assert verified["verified"] == total
        assert (
            invoke("--replica-only", "--checkpoint-sha256", verified["checkpoint_sha256"])["verified"]
            == total
        )
        if cli:
            cli_append(cli, root, right / "cert", target, env)
        if source_offline:
            origin.close()
            assert not Path(disposable).exists()
        if not cold_snapshot:
            snapshot = capture()
            if source_offline:
                assert target.head_object(**obj)["ContentLength"] == (
                    32 * MIB + 1 if mib == 33 else mib * MIB
                )
                print("Live receiver snapshot verified after disposable source removal")
    if cold_snapshot:
        # Simulate permanent loss of the isolated source. Keep all receiver
        # capacity checks enabled and take a snapshot only after shutdown.
        assert not Path(disposable).exists()
        snapshot = capture()
        print("Cold snapshot taken after both services stopped and temporary source was removed")
    call(
        root / "restore",
        vault / "key.json",
        "--restore-snapshot",
        root / "snapshot/cutie.db",
        snapshot["snapshot_sha256"],
    )
    reader_dir = root / "reader"
    password = profile(reader_dir, "replica_reader")
    call(
        root / "rotated",
        reader_dir / "key.json",
        "--rotate-key",
        root / "restore/cutie.db",
        vault / "key.json",
    )
    with server(root / "rotated", security=reader_dir, error_log=subprocess.DEVNULL) as (cold, _):
        creds = login(cold, reader_dir, "replica_reader", password)
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CUTIE_REPLICA_"))}
        clean.update({"CUTIE_REPLICA_" + k: v for k, v in creds.items()})
        report = subprocess.check_output(
            [
                sys.executable,
                "tools/replicate_versions.py",
                "--replica-endpoint",
                cold.meta.endpoint_url,
                "--replica-bucket",
                "archive",
                "--replica-ca",
                reader_dir / "cert",
                "--prefix",
                "docs/",
                "--state-dir",
                state,
                "--replica-only",
                "--checkpoint-sha256",
                verified["checkpoint_sha256"],
            ],
            env=clean,
            timeout=180,
        )
        assert json.loads(report)["verified"] == total
        print(
            f"Pinned {mib} MiB {count}-part replay, STS renewal, foreign owner denial, lost UploadPart and completion responses, COMPLIANCE, SHA256 and cold restore after key rotation verified"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--source-offline",
        action="store_true",
        help="snapshot the running receiver after removing the temporary source",
    )
    modes.add_argument(
        "--cold-snapshot",
        action="store_true",
        help="snapshot after shutdown and removal of the isolated test source",
    )
    parser.add_argument("--rule", action="store_true")
    parser.add_argument("--mib", type=int, default=33)
    parser.add_argument("--previous-tool", default="tools/replicate_versions.py")
    parser.add_argument("--aws-cli", type=Path)
    args = parser.parse_args()
    if args.rule and args.previous_tool != "tools/replicate_versions.py":
        parser.error("rule mode needs the current worker")
    size = args.mib
    if not 33 <= size <= 768:
        parser.error("expected 33 to 768 MiB")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1", CUTIE_RESERVE_MIB="1"),
    ):
        if size > 512:
            os.environ["CUTIE_MULTIPART_MIB"] = str(size)
        if size == 33:
            staging_quota(Path(tmp))
            policy_restart(Path(tmp))
        exercise(
            Path(tmp),
            size,
            args.previous_tool,
            args.aws_cli,
            args.cold_snapshot,
            args.source_offline,
            args.rule,
        )
