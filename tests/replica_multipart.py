"""Exercise the real HTTPS relay, including crashes between S3 success and local fsync."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import boto3
from botocore.exceptions import ClientError
from replicate_versions import login, profile
from sealed_parts import setup
from sealed_version import call

from recovery import server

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
    for stage in ("default", "open", "disabled", "shortened", "restored"):
        if stage != "default":
            config["replica_multipart"] = stage != "disabled"
        config["replica_max_retention_days"] = 2 if stage == "shortened" else 14
        path.write_text(json.dumps(config))
        with (
            server(root / "policy", security=keys, error_log=subprocess.DEVNULL) as (admin, _),
            closing(
                boto3.client(
                    "s3",
                    endpoint_url=admin.meta.endpoint_url,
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


def exercise(root, mib, previous, cli):
    left, right = root / "origin", root / "receiver"
    reader = profile(left, "replica_reader")
    writer = profile(right, "replica_writer")
    path = right / "profile.json"
    config = json.loads(path.read_bytes())
    other = right / "other"
    other.write_text(secrets.token_hex(32))
    other.chmod(0o600)
    config["users"].append(dict(config["users"][0], name="other", access_key="other", secret_file=str(other)))
    config["replica_multipart"] = True
    path.write_text(json.dumps(config))
    state = root / "state"
    state.mkdir(mode=0o700)
    with (
        server(root / "src", security=left, error_log=subprocess.DEVNULL, read_timeout=90) as (source, _),
        server(root / "dst", security=right, error_log=subprocess.DEVNULL) as (target, _),
    ):
        for site in (source, target):
            site.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        env = dict(os.environ)

        def refresh():
            for prefix, site, keys, role, secret in [
                ("AWS_", source, left, "replica_reader", reader),
                ("CUTIE_REPLICA_", target, right, "replica_writer", writer),
            ]:
                env.update({prefix + k: v for k, v in login(site, keys, role, secret).items()})

        refresh()

        def invoke(*opts, code=0, crash=None, tool="tools/replicate_versions.py"):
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
            result = subprocess.run(args, env=env, capture_output=True, check=False, timeout=360)
            assert result.returncode == (71 if crash else code), (result.stderr, result.stdout)
            for value in (reader, writer, env["CUTIE_REPLICA_SESSION_TOKEN"], "private.bin"):
                assert value.encode() not in result.stderr + result.stdout
            if not crash and code in (0, 3):
                return json.loads(result.stdout)
            assert not result.stdout

        obj = dict(Bucket="archive", Key="docs/private.bin")
        source.put_object(**obj, Body=b"prior")
        invoke(tool=previous)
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
        paused = invoke(*flags, "--part-limit", "2", "--plan-sha256", plan["plan_sha256"], code=3)
        assert paused["sent_parts"] == 2 and paused["advanced"] == 0 and paused["remaining"] == 1
        path = state / "versions.json"
        staged = json.loads(path.read_bytes())["state"]["upload"]
        assert len(staged["receipts"]) == 2
        active = dict(**obj, UploadId=staged["id"])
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
        assert invoke(*flags, "--plan")["saved_parts"] == 2
        paused = invoke(*flags, "--part-limit", "2", code=3)
        assert paused["reused_parts"] == 2 and paused["sent_parts"] == 2
        assert len(target.list_parts(**active)["Parts"]) == 4
        invoke(*flags, crash="CompleteMultipartUpload")
        assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
        invoke("--abort-plan", code=1)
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
            assert invoke(*flags, "--part-limit", "2", code=3)["remaining"] == 2
            assert invoke(*flags, "--plan")["multipart_parts"] == 10
            assert invoke(*flags, "--part-limit", "3", code=3)["advanced"] == 1
            assert not target.list_multipart_uploads(Bucket="archive").get("Uploads")
            assert invoke(*flags)["advanced"] == 1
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
        vault = root / "vault"
        setup(vault)
        snapshot = call(
            root / "snapshot", vault / "key.json", "--snapshot", root / "dst/cutie.db", right / "key.json"
        )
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
    parser.add_argument("--mib", type=int, default=33)
    parser.add_argument("--previous-tool", default="tools/replicate_versions.py")
    parser.add_argument("--aws-cli", type=Path)
    args = parser.parse_args()
    size = args.mib
    if not 33 <= size <= 768:
        parser.error("expected 33 to 768 MiB")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1"),
    ):
        if size > 512:
            os.environ["CUTIE_MULTIPART_MIB"] = str(size)
        if size == 33:
            policy_restart(Path(tmp))
        exercise(Path(tmp), size, args.previous_tool, args.aws_cli)
