"""Verify STS publishers across SDKs and measure PUT latency on a disposable vault."""

import base64
import hashlib
import json
import os
import secrets
import statistics
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from sealed_parts import setup

from recovery import release, server


def python_requests(endpoint, cert, payload):
    with closing(
        boto3.client(
            "s3",
            endpoint_url=endpoint,
            verify=str(cert),
            region_name="us-east-1",
            aws_access_key_id=payload["access"],
            aws_secret_access_key=payload["manager"],
            config=Config(retries={"total_max_attempts": 1}),
            aws_session_token=payload["token"],
        )
    ) as client:
        for case in payload["cases"]:
            try:
                saved = client.put_object(**case["params"])
            except ClientError as error:
                response = error.response
                detail = response["Error"]["Code"]
            else:
                response = saved
                detail = saved["VersionId"]
            yield f"PutObject {response['ResponseMetadata']['HTTPStatusCode']} {detail}"


def record(bucket="records"):
    body = secrets.token_hex(48)
    sha = hashlib.sha256(body.encode())
    return dict(
        Bucket=bucket,
        Key=f"cutie-evidence/v1/{sha.hexdigest()}.json",
        Body=body,
        ChecksumSHA256=base64.b64encode(sha.digest()).decode(),
        ObjectLockLegalHoldStatus="ON",
        ServerSideEncryption="AES256",
        IfNoneMatch="*",
    )


def verify_sessions(root, delegated):
    import ssl
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import ExitStack
    from urllib.request import Request, urlopen

    import workload_sessions

    from recovery import secret as admin_secret

    security = root / "keys"
    setup(security)
    profile = security / "profile.json"
    config = json.loads(profile.read_bytes())
    buckets = ["records", "independent"]
    users = []
    for name in ("miyu", "risa"):
        secret = security / name
        secret.write_text(secrets.token_hex(32))
        secret.chmod(0o600)
        users.append(
            dict(
                name=name,
                access_key=name,
                role="evidence_publisher",
                buckets=buckets,
                secret_file=str(secret),
                session_tokens=True,
            )
        )
    config.update(workload_sessions.bindings(users, assume=delegated))
    config["evidence_limits"] = dict(puts_per_minute=1, max_versions=20, max_bytes=20000)
    profile.write_text(json.dumps(config))
    data = root / "store"
    os.environ["CUTIE_SEAL_BODIES"] = "1"
    with server(data, security=security, error_log=subprocess.DEVNULL) as (admin, _), ExitStack() as stack:

        def client(service, name, session=None, attempts=1):
            return stack.enter_context(
                closing(
                    boto3.client(
                        service,
                        endpoint_url=admin.meta.endpoint_url,
                        verify=str(security / "cert"),
                        region_name="us-east-1",
                        config=Config(retries={"mode": "standard", "total_max_attempts": attempts}),
                        aws_access_key_id=session["AccessKeyId"] if session else name,
                        aws_secret_access_key=session["SecretAccessKey"]
                        if session
                        else (security / name).read_text(),
                        aws_session_token=session["SessionToken"] if session else None,
                    )
                )
            )

        def issue(name, label, attempts=1):
            sts = client("sts", name)
            if delegated:
                token = sts.assume_role(
                    RoleArn=f"arn:aws:iam::{workload_sessions.ACCOUNT}:role/work-{name}",
                    RoleSessionName=label,
                    DurationSeconds=900,
                )
            else:
                token = sts.get_session_token(DurationSeconds=900)
            return client("s3", name, token["Credentials"], attempts)

        for bucket in buckets:
            admin.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        clients = [issue("miyu", "first"), issue("miyu", "second")]
        if not delegated:
            clients.append(client("s3", "miyu"))

        def attempt(user, bucket, retries=0):
            params = record(bucket)
            try:
                saved = user.put_object(**params)
            except ClientError as error:
                assert error.response["Error"]["Code"] == "SlowDown"
                assert error.response["ResponseMetadata"]["HTTPStatusCode"] == 503
                assert error.response["ResponseMetadata"]["RetryAttempts"] == retries
                return None
            return dict(Bucket=bucket, Key=params["Key"], VersionId=saved["VersionId"])

        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            accepted = [r for r in pool.map(attempt, clients, ["records"] * len(clients)) if r]
        assert len(accepted) == 1
        assert not attempt(issue("miyu", "renewed", attempts=2), "independent", retries=1)
        assert not admin.list_object_versions(Bucket="independent").get("Versions")
        assert clients[0].get_object_legal_hold(**accepted[0])["LegalHold"]["Status"] == "ON"
        auth = base64.b64encode(f"test:{admin_secret}".encode()).decode()
        req = Request(
            admin.meta.endpoint_url + "/_cutie/metrics", headers={"Authorization": "Basic " + auth}
        )
        with urlopen(
            req, context=ssl.create_default_context(cafile=str(security / "cert")), timeout=5
        ) as response:
            metrics = response.read().decode().splitlines()
            assert f"cutie_evidence_rate_rejections_total {len(clients) + 1}" in metrics
            assert "cutie_evidence_limit_rejections_total 0" in metrics
        assert attempt(issue("risa", "other"), "records")
        assert len(admin.list_object_versions(Bucket="records")["Versions"]) == 2
        admin.put_object(Bucket="independent", Key="unrelated", Body=b"available")
        assert admin.get_object(Bucket="independent", Key="unrelated")["Body"].read() == b"available"
    print(
        "Shared publisher admission across",
        "AssumeRole labels" if delegated else "parent and session keys",
        "with renewal, bounded SDK retry, concurrent PUTs, independent actor and retained reads",
    )


def verify_publisher(language, command):
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        root = Path(folder)
        security = root / "keys"
        setup(security)
        profile = security / "profile.json"
        config = json.loads(profile.read_bytes())
        key = security / "publisher"
        key.write_text(secrets.token_hex(32))
        key.chmod(0o600)
        config["users"].append(
            dict(
                name="miyu",
                access_key="miyu",
                secret_file=str(key),
                buckets=["records"],
                role="evidence_publisher",
                session_tokens=True,
            )
        )
        config["evidence_limits"] = dict(max_versions=1, max_bytes=96, puts_per_minute=3)
        profile.write_text(json.dumps(config))
        audit = root / "audit"
        with (
            audit.open("wb") as log,
            server(root / "vault", security=security, error_log=log) as (admin, _),
        ):
            admin.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
            endpoint = admin.meta.endpoint_url
            cert = security / "cert"
            with closing(
                boto3.client(
                    "sts",
                    endpoint_url=endpoint,
                    verify=str(cert),
                    region_name="us-east-1",
                    aws_access_key_id="miyu",
                    aws_secret_access_key=key.read_text(),
                )
            ) as sts:
                credentials = sts.get_session_token(DurationSeconds=900)["Credentials"]

            first = record()
            cases = [
                dict(name="PutObject", params=params, status=status, publisher=True)
                for params, status in ((first, 200), (first, 412), (record(), 400), (record(), 503))
            ]
            access = credentials["AccessKeyId"]
            payload = dict(
                access=access,
                manager=credentials["SecretAccessKey"],
                token=credentials["SessionToken"],
                admin="unused",
                cases=cases,
            )
            if command is None:
                lines = list(python_requests(endpoint, cert, payload))
            else:
                args, env = command(endpoint, cert)
                lines = subprocess.check_output(
                    args, env=env, text=True, input=json.dumps(payload), timeout=60
                ).splitlines()
            versions = admin.list_object_versions(Bucket="records")["Versions"]
            assert len(versions) == 1 and versions[0]["Key"] == first["Key"]
            version = versions[0]["VersionId"]
            assert lines == [
                f"PutObject 200 {version}",
                "PutObject 412 PreconditionFailed",
                "PutObject 400 InvalidRequest",
                "PutObject 503 SlowDown",
            ], lines
            pinned = dict(Bucket="records", Key=first["Key"], VersionId=version)
            assert admin.get_object(**pinned)["Body"].read() == first["Body"].encode()
            assert admin.get_object_legal_hold(**pinned)["LegalHold"]["Status"] == "ON"

        events = [json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")]
        fingerprint = hashlib.sha256(access.encode()).hexdigest()
        issued = [
            e["result"]["issued_access_key_sha256"]
            for e in events
            if (e.get("request") or {}).get("operation") == "GetSessionToken"
        ]
        assert issued == [fingerprint]
        writes = [e for e in events if (e.get("request") or {}).get("operation") == "PutObject"]
        assert [e["status"] for e in writes] == [200, 412, 400, 503]
        assert all(e["request"]["access_key_sha256"] == fingerprint for e in writes)
        if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1":
            assert all(e["tls_group"] == "X25519MLKEM768" for e in writes)
        print(
            language, "STS publisher verified held version, 412 replay, 400 quota, 503 SlowDown and audit"
        )


def trial(root):
    security = root / "keys"
    setup(security)
    profile = security / "profile.json"
    config = json.loads(profile.read_bytes())
    buckets = ["records", "independent"]
    for name in ("miyu", "risa"):
        key = security / name
        key.write_text(secrets.token_hex(32))
        key.chmod(0o600)
        config["users"].append(
            dict(
                name=name, access_key=name, secret_file=str(key), buckets=buckets, role="evidence_publisher"
            )
        )
    samples = 40
    levels = (0, 1000, 10000)
    versions = samples * len(levels)
    config["evidence_limits"] = dict(max_versions=levels[-1] + versions, max_bytes=1048576)
    profile.write_text(json.dumps(config))
    data = root / "vault"
    os.environ["CUTIE_SEAL_BODIES"] = "1"
    with server(data, security=security, error_log=subprocess.DEVNULL) as (admin, _):

        def signer(name):
            return closing(
                boto3.client(
                    "s3",
                    endpoint_url=admin.meta.endpoint_url,
                    verify=str(security / "cert"),
                    region_name="us-east-1",
                    aws_access_key_id=name,
                    aws_secret_access_key=(security / name).read_text(),
                )
            )

        def publish(user, bucket):
            body = secrets.token_bytes(96)
            sha = hashlib.sha256(body)
            start = time.monotonic_ns()
            saved = user.put_object(
                Bucket=bucket,
                Key=f"cutie-evidence/v1/{sha.hexdigest()}.json",
                Body=body,
                ChecksumSHA256=base64.b64encode(sha.digest()).decode(),
                ObjectLockLegalHoldStatus="ON",
                ServerSideEncryption="AES256",
                IfNoneMatch="*",
            )
            assert saved["VersionId"]
            return (time.monotonic_ns() - start) / 1e6

        for bucket in buckets:
            admin.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        with signer("miyu") as primary, signer("risa") as secondary:
            publish(primary, "independent")
            count = 0
            for markers in levels:
                while count < markers:
                    batch = [{"Key": f"expired/{i:05}"} for i in range(count, count + 1000)]
                    result = admin.delete_objects(Bucket="records", Delete={"Objects": batch})
                    assert len(result["Deleted"]) == 1000 and all(
                        item["DeleteMarker"] for item in result["Deleted"]
                    )
                    count += 1000
                times = sorted(publish(primary, "records") for _ in range(samples))
                print(
                    f"{markers} markers, {samples} PUTs, median {statistics.median(times):.2f} ms, p95 {times[(95 * samples - 1) // 100]:.2f} ms"
                )
            try:
                publish(secondary, "records")
            except ClientError as error:
                assert error.response["Error"]["Code"] == "InvalidRequest"
            else:
                raise AssertionError("second publisher exceeded shared limit")
            publish(secondary, "independent")
    for bucket, markers, bodies in (("records", levels[-1], versions), ("independent", 0, 2)):
        report = subprocess.run(
            [release, "--check-evidence", bucket, "96"],
            env=dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(data)),
            capture_output=True,
            check=False,
            timeout=15,
        )
        assert report.returncode == (1 if bucket == "records" else 0), report.stderr
        usage = json.loads(report.stdout)["evidence"]
        assert usage["versions"] == markers + bodies and usage["delete_markers"] == markers
        assert usage["body_bytes"] == bodies * 96
    print("Publisher limits shared by two identities and isolated by bucket")


if __name__ == "__main__":
    verify_publisher("Python", None)
    for delegated in (False, True):
        with tempfile.TemporaryDirectory() as folder:
            verify_sessions(Path(folder), delegated)
    with tempfile.TemporaryDirectory() as tmp:
        trial(Path(tmp))
