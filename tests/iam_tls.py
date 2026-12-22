"""IAM Query must use the permanent administrator and a TLS SQLite writer."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ceph_extended import server, launch


def client(kind, cfg, credentials=None):
    return boto3.client(
        kind, endpoint_url="https://127.0.0.1:" + cfg["port"],
        region_name="us-east-1", verify=str(root / "cert"),
        aws_access_key_id=credentials["AccessKeyId"] if credentials else cfg["access_key"],
        aws_secret_access_key=credentials["SecretAccessKey"] if credentials else cfg["secret_key"],
    )


def refused(call, **params):
    try:
        call(**params)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] in (400, 403), exc
    else:
        raise AssertionError("unexpected authorization")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "tls"
    env = {}
    with server(root, sealed=True, restart_env=env) as cfg:
        s3 = client("s3", cfg)
        for bucket in ("reports", "restricted"):
            s3.create_bucket(Bucket=bucket)
            s3.put_object(Bucket=bucket, Key="today", Body=b"ok")
    del env["CUTIE_MINIO_COMPAT"]
    key = root / "vault"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    env.update(CUTIE_IAM_KEY_FILE=str(key), CUTIE_IAM_ACCOUNT_ID="123456789012",
               CUTIE_IAM_BINDINGS=json.dumps({"reader": {"role": "reader", "buckets": ["reports"]}}))
    with launch(env) as cfg:
        iam = client("iam", cfg)
        iam.create_user(UserName="reader")
        iam.create_user(UserName="unbound")
        refused(iam.create_access_key, UserName="unbound")
        a, b = [iam.create_access_key(UserName="reader")["AccessKey"] for _ in range(2)]
        refused(client("iam", cfg, a).list_users)
        reader = client("s3", cfg, a)
        assert reader.get_object(Bucket="reports", Key="today")["Body"].read() == b"ok"
        refused(reader.get_object, Bucket="restricted", Key="today")
        refused(reader.put_object, Bucket="reports", Key="today", Body=b"no")
        for p in (root / "data").rglob("*"):
            if p.is_file():
                assert a["SecretAccessKey"].encode() not in p.read_bytes()
    original = key.read_bytes()
    key.write_bytes(os.urandom(32))
    probe = subprocess.run([Path("target/release/cutie-storage").resolve()], env=env,
                           capture_output=True, timeout=10)
    assert probe.returncode and b"IAM keys unreadable" in probe.stderr, probe.stderr
    key.write_bytes(original)
    with launch(env) as cfg:
        iam = client("iam", cfg)
        reader = client("s3", cfg, a)
        reader.list_objects_v2(Bucket="reports")
        iam.delete_access_key(UserName="reader", AccessKeyId=a["AccessKeyId"])
        refused(reader.list_objects_v2, Bucket="reports")
        client("s3", cfg, b).list_objects_v2(Bucket="reports")
        iam.delete_access_key(UserName="reader", AccessKeyId=b["AccessKeyId"])
        iam.delete_user(UserName="reader")
print("TLS IAM scope, encrypted keys, wrong key rejection, restart and revocation passed")
