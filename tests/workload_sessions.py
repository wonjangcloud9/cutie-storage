"""Optional STS acceptance for real backup and analytics clients."""
from contextlib import closing
import json
import os

import boto3


delegated = os.getenv("CUTIE_WORKLOAD_SESSIONS") == "role"
enabled = delegated or os.getenv("CUTIE_WORKLOAD_SESSIONS") == "1"
ACCOUNT = "123456789012"


def actor(name):
    return f"assumed-role/{ACCOUNT}/work-{name}/{name}" if delegated else name


def bindings(users, assume=delegated):
    if not assume:
        return dict(users=users)
    grants = [dict(name="work-" + user["access_key"], role=user["role"], buckets=user["buckets"],
                   trusted_access_keys=[user["access_key"]]) for user in users]
    issuers = [dict(user, role="issuer", buckets=[], session_tokens=False) for user in users]
    return dict(users=issuers, bucket_owner_id=ACCOUNT, assume_roles=grants)


def assume_role(sts, key):
    return sts.assume_role(RoleArn=f"arn:aws:iam::{ACCOUNT}:role/work-{key}",
                           RoleSessionName="client", DurationSeconds=900)["Credentials"]


def credentials(root, url, name):
    key = (root / name).read_text()
    if not enabled:
        return name, key, None
    with closing(boto3.client("sts", region_name="us-east-1", endpoint_url=url, verify=str(root / "cert"),
                              aws_access_key_id=name, aws_secret_access_key=key)) as sts:
        issued = assume_role(sts, name) if delegated else sts.get_session_token(DurationSeconds=900)["Credentials"]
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
    operation = "AssumeRole" if delegated else "GetSessionToken"
    subjects = {actor(name) for name in actors}
    requests = [row for row in rows if (row.get("request") or {}).get("actor") in subjects.union(actors)]
    issued = {row["result"]["issued_access_key_sha256"]: actor(row["request"]["actor"]) for row in requests
              if row["request"]["operation"] == operation and row["status"] == 200}
    uses = [row for row in requests if row["request"]["operation"] != operation]
    assert len(issued) >= 2 and set(issued.values()) == subjects
    assert all(issued[row["request"]["access_key_sha256"]] == row["request"]["actor"] for row in uses)
    assert {row["request"]["access_key_sha256"] for row in uses if 200 <= row["status"] < 300} == set(issued)
    assert all(row["tls_group"] == "X25519MLKEM768" for row in requests)
    print("Verified", len(issued), operation, "sessions across", len(uses), "workload calls")
