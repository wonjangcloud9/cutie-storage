"""Runtime users from the admin API: scoped access, refusals, persistence, deletion and audit."""
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import start, test_certificate
import recovery
from recovery import server


def call(endpoint, method, path, body=None, *, context=None, token=None, content_type="application/json"):
    headers = {"Authorization": "Basic " + token} if token else {}
    if body is not None:
        headers["Content-Type"] = content_type
    req = Request(endpoint + "/_cutie/admin/" + path, method=method, headers=headers,
                  data=None if body is None else json.dumps(body).encode())
    try:
        with urlopen(req, context=context) as r:
            text = r.read()
            return r.status, json.loads(text) if text else None
    except HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def code(fn, **args):
    try:
        fn(**args)
    except ClientError as e:
        return e.response["Error"]["Code"]
    return None


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with start(root / "dev") as (s3, _, console):
            token = console.get_header("Authorization").removeprefix("Basic ")
            status, body = call(console.full_url.rstrip("/").removesuffix("/_cutie"), "PUT", "users/alice",
                                {"role": "writer", "buckets": ["media"]}, token=token)
            assert status == 409 and "security profile" in body["error"], (status, body)
        print("Development mode refused runtime users")

        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "bob").write_text(secrets.token_hex(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, protected_buckets=["evidence"],
            users=[dict(name="bob", access_key="bob-key", secret_file=str(root / "bob"),
                        buckets=["media"], role="reader")])))
        context = ssl.create_default_context(cafile=str(root / "cert"))
        token = base64.b64encode(f"test:{recovery.secret}".encode()).decode()
        audit = root / "audit"

        def client(endpoint, access, secret):
            return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", verify=str(root / "cert"),
                                aws_access_key_id=access, aws_secret_access_key=secret,
                                config=Config(signature_version="s3v4", retries={"max_attempts": 0}))

        with audit.open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            api = lambda *a, **k: call(s3.meta.endpoint_url, *a, context=context, token=token, **k)
            for b in ("media", "other"):
                s3.create_bucket(Bucket=b)
            assert api("GET", "users")[0] == 200 and api("GET", "users")[1] == {"users": []}
            assert call(s3.meta.endpoint_url, "GET", "users", context=context)[0] == 401
            refusals = [
                ("PUT", "users/bob", {"role": "writer", "buckets": ["media"]}, 409),
                ("PUT", "users/admin", {"role": "writer", "buckets": ["media"]}, 400),
                ("PUT", "users/bad%20name", {"role": "writer", "buckets": ["media"]}, 400),
                ("PUT", "users/carol", {"role": "issuer", "buckets": ["media"]}, 400),
                ("PUT", "users/carol", {"role": "writer", "buckets": []}, 400),
                ("PUT", "users/carol", {"role": "writer", "buckets": ["evidence"]}, 400),
                ("PUT", "users/carol", {"role": "writer", "buckets": ["media"], "admin": True}, 400),
                ("POST", "users/carol", {"role": "writer", "buckets": ["media"]}, 405),
            ]
            for method, path, body, expected in refusals:
                status, reply = api(method, path, body)
                assert status == expected, (path, body, status, reply)
            assert api("PUT", "users/carol", {"role": "writer", "buckets": ["media"]},
                       content_type="text/plain")[0] == 415
            print("Admin API refused profile names, admin, bad names, roles, buckets, fields and media types")

            status, alice = api("PUT", "users/alice", {"role": "writer", "buckets": ["media"]})
            assert status == 201 and alice["access_key"].startswith("CUTI") and len(alice["secret_key"]) == 40, alice
            status, reader = api("PUT", "users/rita", {"role": "reader", "buckets": ["media", "other"]})
            assert status == 201
            assert api("PUT", "users/alice", {"role": "reader", "buckets": ["media"]})[0] == 409
            listed = api("GET", "users")[1]["users"]
            assert [u["name"] for u in listed] == ["alice", "rita"]
            assert all("secret" not in json.dumps(u) for u in listed), listed

            a = client(s3.meta.endpoint_url, alice["access_key"], alice["secret_key"])
            a.put_object(Bucket="media", Key="from-alice", Body=b"hello")
            assert a.get_object(Bucket="media", Key="from-alice")["Body"].read() == b"hello"
            assert code(a.put_object, Bucket="other", Key="x", Body=b"x") == "AccessDenied"
            assert code(a.create_bucket, Bucket="newbucket") == "AccessDenied"
            assert code(a.put_bucket_policy, Bucket="media", Policy="{}") == "AccessDenied"
            r = client(s3.meta.endpoint_url, reader["access_key"], reader["secret_key"])
            assert r.get_object(Bucket="media", Key="from-alice")["Body"].read() == b"hello"
            assert code(r.put_object, Bucket="media", Key="y", Body=b"y") == "AccessDenied"
            wrong = client(s3.meta.endpoint_url, alice["access_key"], "x" * 40)
            assert code(wrong.list_objects_v2, Bucket="media") == "SignatureDoesNotMatch"
            print("A runtime writer and reader got exactly their role on their buckets")

        with audit.open("ab") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            api = lambda *a, **k: call(s3.meta.endpoint_url, *a, context=context, token=token, **k)
            a = client(s3.meta.endpoint_url, alice["access_key"], alice["secret_key"])
            assert a.get_object(Bucket="media", Key="from-alice")["Body"].read() == b"hello"
            print("Runtime users persisted across a restart")
            assert api("DELETE", "users/alice")[0] == 204
            assert code(a.get_object, Bucket="media", Key="from-alice") == "InvalidAccessKeyId"
            assert api("DELETE", "users/alice")[0] == 404
            assert [u["name"] for u in api("GET", "users")[1]["users"]] == ["rita"]
            print("Deleting a user revoked its key at once")

        text = audit.read_text()
        assert '"operation":"CreateUser"' in text and '"operation":"DeleteUser"' in text, text[-2000:]
        assert alice["secret_key"] not in text and alice["access_key"] not in text
        assert reader["secret_key"] not in text
        print("Audit recorded creation and deletion without keys or secrets")
