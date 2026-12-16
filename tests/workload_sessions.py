"""Optional STS acceptance for real backup and analytics clients."""
from contextlib import closing
import json
import os

import boto3


enabled = os.getenv("CUTIE_WORKLOAD_SESSIONS") == "1"


def credentials(root, url, name):
    key = (root / name).read_text()
    if not enabled:
        return name, key, None
    with closing(boto3.client("sts", region_name="us-east-1", endpoint_url=url, verify=str(root / "cert"),
                              aws_access_key_id=name, aws_secret_access_key=key)) as sts:
        issued = sts.get_session_token(DurationSeconds=900)["Credentials"]
    return issued["AccessKeyId"], issued["SecretAccessKey"], issued["SessionToken"]


def configure(root, client, env, prefix):
    access, key, token = credentials(root, client.meta.endpoint_url, "agent")
    env[prefix + "ACCESS_KEY_ID"] = access
    env[prefix + "SECRET_ACCESS_KEY"] = key
    if token:
        env[prefix + "SESSION_TOKEN"] = token


def verify(root, *actors):
    if not enabled:
        return
    rows = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    requests = [row for row in rows if (row.get("request") or {}).get("actor") in actors]
    issued = {row["result"]["issued_access_key_sha256"]: row["request"]["actor"] for row in requests
              if row["request"]["operation"] == "GetSessionToken" and row["status"] == 200}
    uses = [row for row in requests if row["request"]["operation"] != "GetSessionToken"]
    assert len(issued) >= 2 and set(issued.values()) == set(actors)
    assert all(issued[row["request"]["access_key_sha256"]] == row["request"]["actor"] for row in uses)
    assert {row["request"]["access_key_sha256"] for row in uses if 200 <= row["status"] < 300} == set(issued)
    assert all(row["tls_group"] == "X25519MLKEM768" for row in requests)
    print("Verified", len(issued), "temporary sessions across", len(uses), "workload calls")
