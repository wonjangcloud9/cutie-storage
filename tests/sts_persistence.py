"""STS sessions survive a restart, keep their scope, expire, and follow profile revocation."""
import json
import os
import secrets
import tempfile
import time
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from oidc import ISSUER, SUBJECT, signer, token
from recovery import server

ARN = "arn:aws:iam::123456789012:role/"


def deny(fn, **args):
    try:
        fn(**args)
    except ClientError as e:
        return e.response["Error"]["Code"]
    raise AssertionError(f"{fn.__name__} was allowed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        jwks = root / "jwks.json"
        jwks.write_text(json.dumps(dict(keys=[signer(root, "first")])))
        keys = {}
        users = []
        for name, role in (("worker", "writer"), ("launcher", "issuer")):
            keys[name] = secrets.token_hex(32)
            (root / name).write_text(keys[name])
            users.append(dict(name=name, access_key=name, secret_file=str(root / name), role=role,
                              buckets=["team"] if role == "writer" else [], session_tokens=role == "writer"))
        profile = dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=users, protected_buckets=[], bucket_owner_id="123456789012",
            assume_roles=[dict(name="App", role="reader", buckets=["team"], trusted_access_keys=["launcher"])],
            oidc_trusts=[dict(name="Reports", issuer=ISSUER, subject=SUBJECT, audience="cutie",
                              jwks_file=str(jwks), buckets=["team"], role="reader")])
        (root / "profile.json").write_text(json.dumps(profile))

        def client(endpoint, service, creds=None, key=None):
            kwargs = dict(endpoint_url=endpoint, region_name="us-east-1", verify=str(root / "cert"),
                          config=Config(signature_version="s3v4", retries={"max_attempts": 0}))
            if creds:
                kwargs.update(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                              aws_session_token=creds["SessionToken"])
            elif key:
                kwargs.update(aws_access_key_id=key, aws_secret_access_key=keys[key])
            else:
                from botocore import UNSIGNED
                kwargs["config"] = Config(signature_version=UNSIGNED, retries={"max_attempts": 0})
            return boto3.client(service, **kwargs)

        with server(root / "db", security=root) as (admin, _):
            e = admin.meta.endpoint_url
            admin.create_bucket(Bucket="team")
            admin.create_bucket(Bucket="other")
            admin.put_object(Bucket="team", Key="doc", Body=b"v1")
            session = client(e, "sts", key="worker").get_session_token(DurationSeconds=900)["Credentials"]
            assumed = client(e, "sts", key="launcher").assume_role(
                RoleArn=ARN + "App", RoleSessionName="run")["Credentials"]
            web = client(e, "sts").assume_role_with_web_identity(
                RoleArn=ARN + "Reports", RoleSessionName="ci", WebIdentityToken=token(root))["Credentials"]
            short = client(e, "sts").assume_role_with_web_identity(
                RoleArn=ARN + "Reports", RoleSessionName="ci",
                WebIdentityToken=token(root, exp=int(time.time()) + 4))["Credentials"]
            assert client(e, "s3", short).get_object(Bucket="team", Key="doc")["Body"].read() == b"v1"

        time.sleep(5)
        with server(root / "db", security=root) as (admin, _):
            e = admin.meta.endpoint_url
            writer = client(e, "s3", session)
            writer.put_object(Bucket="team", Key="doc", Body=b"v2")
            assert deny(writer.put_object, Bucket="other", Key="x", Body=b"x") == "AccessDenied"
            for creds in (assumed, web):
                reader = client(e, "s3", creds)
                assert reader.get_object(Bucket="team", Key="doc")["Body"].read() == b"v2"
                assert deny(reader.put_object, Bucket="team", Key="x", Body=b"x") == "AccessDenied"
                assert deny(reader.get_object, Bucket="other", Key="doc") in ("AccessDenied", "NoSuchKey")
            print("GetSessionToken, AssumeRole and web identity sessions kept working and scoped after a restart")

            forged = dict(session, SessionToken=web["SessionToken"])
            assert deny(client(e, "s3", forged).get_object, Bucket="team", Key="doc") == "AccessDenied"
            assert deny(client(e, "s3", short).get_object, Bucket="team", Key="doc") in ("AccessDenied", "InvalidAccessKeyId")
            print("A restored key with another session's token and an expired session were refused")
            identity = client(e, "sts", assumed).get_caller_identity()
            assert identity["Arn"].endswith(":assumed-role/App/run"), identity

        # Removing the user from the profile revokes its restored sessions.
        profile["users"] = [u for u in users if u["name"] != "worker"]
        (root / "profile.json").write_text(json.dumps(profile))
        with server(root / "db", security=root) as (admin, _):
            e = admin.meta.endpoint_url
            # Not restored at all, so the key is unknown.
            assert deny(client(e, "s3", session).get_object, Bucket="team", Key="doc") == "InvalidAccessKeyId"
            assert client(e, "s3", web).get_object(Bucket="team", Key="doc")["Body"].read() == b"v2"
            print("A session whose issuing user left the profile was refused after restart; others kept working")
