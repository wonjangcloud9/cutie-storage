"""Opt-in session quota and simultaneous admission test using only temporary local keys."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
from threading import Barrier

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from local_store import test_certificate
from recovery import server


def attempt(client):
    try:
        return client.get_session_token(DurationSeconds=900)["Credentials"]
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
        return None


def race(executor, clients):
    gate = Barrier(len(clients))

    def start(client):
        gate.wait(timeout=15)
        return attempt(client)

    results = list(executor.map(start, clients))
    assert results.count(None) == len(clients) - 1
    return next(item for item in results if item is not None)


with tempfile.TemporaryDirectory() as folder, ExitStack() as resources:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for i in range(72):
        name = f"agent-{i}"
        (root / name).write_text(secrets.token_hex(32))
        users.append(dict(name=name, role="reader", buckets=["archive"], access_key=name,
                          secret_file=str(root / name), session_tokens=True))
    profile = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                   db_key_file=str(root / "key"), hybrid_only=True, users=users, protected_buckets=[])
    (root / "profile.json").write_text(json.dumps(profile))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
        obj = dict(Bucket="archive", Key="preserved")
        admin.create_bucket(Bucket="archive")
        admin.put_object(**obj, Body=b"preserved")

        def sdk(service, name, key, token=None):
            client = boto3.client(service, endpoint_url=admin.meta.endpoint_url, verify=str(root / "cert"),
                                  aws_access_key_id=name, aws_secret_access_key=key, aws_session_token=token,
                                  region_name="us-east-1", config=Config(retries={"max_attempts": 0}))
            resources.callback(client.close)
            return client

        issuers = [sdk("sts", user["name"], (root / user["name"]).read_text()) for user in users]
        with ThreadPoolExecutor(max_workers=8) as pool:
            first = attempt(issuers[0])
            for _ in range(62):
                assert attempt(issuers[0])
            race(pool, [issuers[0]] * 8)

            def fill(client):
                for _ in range(63 if client is issuers[63] else 64):
                    assert attempt(client)

            list(pool.map(fill, issuers[1:64]))
            last = race(pool, issuers[64:])
            assert attempt(issuers[63]) is None
        for bundle in (first, last):
            reader = sdk("s3", bundle["AccessKeyId"], bundle["SecretAccessKey"], bundle["SessionToken"])
            assert reader.get_object(**obj)["Body"].read() == b"preserved"

    rows = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert all(row["tls_group"] == "X25519MLKEM768" for row in rows)
    sessions = [row for row in rows if (row.get("request") or {}).get("operation") == "GetSessionToken"]
    successful = [row["result"]["issued_access_key_sha256"] for row in sessions if row["status"] == 200]
    assert len(set(successful)) == len(successful) == 4096
    assert len(sessions) == 4111 and sum(row["status"] == 503 for row in sessions) == 15
    for bundle in (first, last):
        assert hashlib.sha256(bundle["AccessKeyId"].encode()).hexdigest() in successful
    print("Both quota races passed with 4096 distinct live sessions, 15 denials and preserved reads")
