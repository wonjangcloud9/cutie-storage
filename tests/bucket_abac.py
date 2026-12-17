"""Exercise the real account-prefixed S3 Control endpoint on loopback."""

import json
import os
import secrets
import socket
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import binary, test_certificate

import recovery
from recovery import secret, server

domain = "s3.cutie.test"
dns = socket.getaddrinfo
hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
owner = "123456789012"
bucket = {"Bucket": "archive"}
account = {"AccountId": owner, "ResourceArn": "arn:aws:s3:::archive"}


def resolve(name, *args, **kwargs):
    assert name in ("127.0.0.1", domain) or name.endswith("." + domain), name
    return dns("127.0.0.1", *args, **kwargs)


def api(service, user="test"):
    return boto3.client(
        service,
        endpoint_url=f"https://{domain}:{port}",
        region_name="us-east-1",
        aws_access_key_id=user,
        aws_secret_access_key=secret if user == "test" else limited,
        verify=str(root / "cert"),
        config=Config(
            retries={"max_attempts": 0}, proxies={}, s3={"addressing_style": "virtual"}
        ),
    )


def reject(code, operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
        return
    raise AssertionError(operation)


def tag(key, value):
    return {"Key": key, "Value": value}


with (
    tempfile.TemporaryDirectory() as folder,
    patch.dict(os.environ, CUTIE_S3_DOMAIN=domain),
    patch("socket.getaddrinfo", resolve),
):
    root = Path(folder)
    test_certificate(root / "cert", root / "private", domain=domain)
    limited = secrets.token_hex(32)
    (root / "writer").write_text(limited)
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "users": [
                    {
                        "name": "writer",
                        "access_key": "writer",
                        "secret_file": str(root / "writer"),
                        "buckets": ["archive"],
                        "role": "writer",
                    }
                ],
                "protected_buckets": [],
                "hybrid_only": hybrid,
                "bucket_owner_id": owner,
            }
        )
    )
    obj = dict(**bucket, Key="private/record")
    pending = dict(**bucket, Key="private/pending")
    condition = {"StringEquals": {"s3:BucketTag/TEAM": "sealed"}}
    rule = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": ["s3:GetObject", "s3:DeleteObject", "s3:PutObject"],
        "Resource": "arn:aws:s3:::archive/private/*",
        "Condition": condition,
    }

    def apply(*rules):
        s.put_bucket_policy(
            **bucket,
            Policy=json.dumps({"Version": "2012-10-17", "Statement": list(rules)}),
        )

    previous = Path(os.getenv("CUTIE_PRE_ABAC", binary)).resolve()
    with (
        patch.object(recovery, "release", previous),
        (root / "old").open("wb") as log,
        server(root / "db", security=root, error_log=log) as (local, _),
    ):
        port = urlsplit(local.meta.endpoint_url).port
        s = api("s3")
        s.create_bucket(**bucket)
        s.put_object(**obj, Body=b"record", Tagging="team=red")
        s.put_bucket_tagging(**bucket, Tagging={"TagSet": [tag("team", "open")]})
        upload = dict(
            **pending, UploadId=s.create_multipart_upload(**pending)["UploadId"]
        )
        etag = s.upload_part(**upload, PartNumber=1, Body=b"pending")["ETag"]
        completion = dict(
            **upload, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]}
        )
    with (
        (root / "audit").open("wb") as log,
        server(root / "db", security=root, error_log=log) as (local, _),
    ):
        port = urlsplit(local.meta.endpoint_url).port
        s, c = api("s3"), api("s3control")
        writer = api("s3control", "writer")
        reject("InvalidRequest", lambda: apply(rule))
        assert c.list_tags_for_resource(**account)["Tags"] == [tag("team", "open")]
        reject(
            "AccessDenied",
            api("s3", "writer").put_bucket_abac,
            **bucket,
            AbacStatus={"Status": "Enabled"},
        )
        s.put_bucket_abac(**bucket, AbacStatus={"Status": "Enabled"})
        assert (
            c.tag_resource(**account, Tags=[tag("team", "cold")])["ResponseMetadata"][
                "HTTPStatusCode"
            ]
            == 204
        )
        assert c.list_tags_for_resource(**account)["Tags"] == [tag("team", "cold")]
        assert (
            c.untag_resource(**account, TagKeys=["team", "other"])["ResponseMetadata"][
                "HTTPStatusCode"
            ]
            == 204
        )
        assert c.list_tags_for_resource(**account)["Tags"] == []
        if os.getenv("CUTIE_SESSION_CLI") == "1":
            from control_cli import control_cli

            control_cli(root, domain, port, owner, secret)
        reject("NoSuchTagSet", s.get_bucket_tagging, **bucket)
        for method, args in [
            ("tag_resource", {"Tags": [tag("team", "cold")]}),
            ("untag_resource", {"TagKeys": ["team"]}),
            ("list_tags_for_resource", {}),
        ]:
            reject("AccessDenied", getattr(writer, method), **account, **args)
            reject(
                "AccessDenied",
                getattr(c, method),
                **dict(account, AccountId="999999999999"),
                **args,
            )
            reject(
                "NoSuchBucket",
                getattr(c, method),
                **dict(account, ResourceArn="arn:aws:s3:::missing"),
                **args,
            )
        c.tag_resource(
            **account,
            Tags=[tag("team", "open"), tag("audit marker", "internal-secret")],
        )
        apply(rule)
        assert s.get_object(**obj)["Body"].read() == b"record"
        # Remove the account selector from the signed headers and add it only
        # after signing. This must never select the control route as admin.
        unsigned = api("s3control")

        def pop_account(request, **_):
            del request.headers["x-amz-account-id"]

        def add_account(request, **_):
            request.headers["x-amz-account-id"] = owner.encode()

        unsigned.meta.events.register("before-sign.s3-control.TagResource", pop_account)
        unsigned.meta.events.register("before-send.s3-control.TagResource", add_account)
        reject(
            "AccessDenied",
            unsigned.tag_resource,
            **account,
            Tags=[tag("team", "broken")],
        )
        assert s.get_object(**obj)["Body"].read() == b"record"
        c.tag_resource(**account, Tags=[tag("team", "sealed")])
        expected = [tag("audit marker", "internal-secret"), tag("team", "sealed")]
        assert (
            c.list_tags_for_resource(**account)["Tags"]
            == s.get_bucket_tagging(**bucket)["TagSet"]
            == expected
        )
        reject("InvalidTag", c.tag_resource, **account, Tags=[tag("TEAM", "other")])
        reject(
            "InvalidTag",
            c.tag_resource,
            **account,
            Tags=[tag(str(i), "x") for i in range(49)],
        )
        reject("InvalidRequest", s.delete_bucket_tagging, **bucket)
        reject(
            "InvalidRequest",
            s.put_bucket_abac,
            **bucket,
            AbacStatus={"Status": "Disabled"},
        )
        assert c.list_tags_for_resource(**account)["Tags"] == expected
        reject("AccessDenied", s.get_object, **obj)
        reject("AccessDenied", s.put_object, **obj, Body=b"changed")
        reject(
            "AccessDenied",
            s.copy_object,
            **bucket,
            Key="public",
            CopySource="archive/private/record",
        )
        reject("AccessDenied", s.complete_multipart_upload, **completion)
        result = s.delete_objects(**bucket, Delete={"Objects": [{"Key": obj["Key"]}]})
        assert result["Errors"][0]["Code"] == "AccessDenied"
        mixed = dict(
            rule,
            Action="s3:GetObject",
            Condition={
                "StringEquals": {
                    "s3:ExistingObjectTag/team": "red",
                    "s3:BucketTag/team": "sealed",
                }
            },
        )
        absent = dict(
            rule,
            Action="s3:GetObject",
            Condition={"Null": {"s3:BucketTag/missing": "true"}},
        )
        apply(absent)
        reject("AccessDenied", s.get_object, **obj)
        apply(
            dict(
                rule,
                Action="s3:GetObject",
                Condition={"StringNotEquals": {"s3:BucketTag/team": "sealed"}},
            )
        )
        assert s.get_object(**obj)["Body"].read() == b"record"
        incoming = dict(
            rule,
            Action="s3:PutObject",
            Condition={
                "StringEquals": {
                    "s3:BucketTag/team": "sealed",
                    "s3:RequestObjectTag/team": "restricted",
                }
            },
        )
        apply(incoming)
        reject(
            "AccessDenied",
            s.put_object,
            **obj,
            Body=b"blocked",
            Tagging="team=restricted",
        )
        apply(mixed)
        reject("AccessDenied", s.get_object, **obj)
        s.put_object_tagging(**obj, Tagging={"TagSet": [tag("team", "blue")]})
        assert s.get_object(**obj)["Body"].read() == b"record"
        apply(rule)
    raw = (root / "audit").read_bytes()
    assert (
        b"internal-secret" not in raw
        and b"tag_keys_sha256" in raw
        and b"TagResource" in raw
    )
    events = [json.loads(line) for line in raw.splitlines() if line.startswith(b"{")]
    for operation, ok in [
        ("TagResource", 204),
        ("UntagResource", 204),
        ("ListTagsForResource", 200),
    ]:
        records = [
            e for e in events if (e.get("request") or {}).get("operation") == operation
        ]
        assert {(e["request"]["actor"], e["status"]) for e in records} >= {
            ("admin", ok),
            ("writer", 403),
            ("admin", 403),
            ("admin", 404),
        }
        assert not hybrid or all(e["tls_group"] == "X25519MLKEM768" for e in records)
        for e in records:
            field = (
                "tag_keys_sha256"
                if operation == "UntagResource"
                else "configuration_body_sha256"
            )
            assert len(bytes.fromhex(e["request"][field])) == 32
    dest = root / "standby"
    dest.mkdir()
    (dest / "key").write_bytes(os.urandom(32))
    backup = dict(
        json.loads((root / "profile.json").read_text()), db_key_file=str(dest / "key")
    )
    (dest / "profile.json").write_text(json.dumps(backup))
    (dest / "cert").write_bytes((root / "cert").read_bytes())
    env = dict(
        os.environ,
        CUTIE_DATA=str(dest / "db"),
        CUTIE_SECURITY_FILE=str(dest / "profile.json"),
    )
    for name in ["CUTIE_ACCESS_KEY", "CUTIE_SECRET_KEY"]:
        env.pop(name, None)
    summary = subprocess.check_output(
        [binary, "--snapshot", root / "db" / "cutie.db", root / "profile.json"],
        env=env,
        timeout=30,
    )
    sha = json.loads(summary.splitlines()[-1])["snapshot_sha256"]
    with (
        (root / "readonly").open("wb") as log,
        server(dest / "db", security=dest, snapshot=sha, error_log=log) as (local, _),
    ):
        port = urlsplit(local.meta.endpoint_url).port
        s, c = api("s3"), api("s3control")
        assert c.list_tags_for_resource(**account)["Tags"] == expected
        reject(
            "AccessDenied",
            s.put_bucket_abac,
            **bucket,
            AbacStatus={"Status": "Disabled"},
        )
        reject("AccessDenied", c.untag_resource, **account, TagKeys=["team"])
        reject("AccessDenied", c.tag_resource, **account, Tags=[tag("team", "open")])
        reject("AccessDenied", s.get_object, **obj)
    with (
        (root / "resume").open("wb") as log,
        server(root / "db", security=root, error_log=log) as (local, _),
    ):
        port = urlsplit(local.meta.endpoint_url).port
        s, c = api("s3"), api("s3control")
        reject("AccessDenied", s.get_object, **obj)
        c.untag_resource(**account, TagKeys=["team", "audit marker"])
        assert s.get_object(**obj)["Body"].read() == b"record"
        s.complete_multipart_upload(**completion)
        assert s.get_object(**pending)["Body"].read() == b"pending"
        s.delete_bucket_policy(**bucket)
        s.put_bucket_abac(**bucket, AbacStatus={"Status": "Disabled"})
        s.put_bucket_tagging(**bucket, Tagging={"TagSet": [tag("team", "back")]})
        assert c.list_tags_for_resource(**account)["Tags"] == [tag("team", "back")]
    print(
        "Bucket ABAC, account-scoped S3 Control tagging, multipart, encrypted snapshot and restart passed"
    )
