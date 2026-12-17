"""Probe negative-only S3 operations separately from the successful SDK inventory."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import secret, server

data = b"first,second\n"
suite = json.loads(Path("tests/sdk_gaps.json").read_text())


def expected(name):
    return suite["errors"].get(name, (501, "NotImplemented"))


def python_cases(client, cases):
    for case in cases:
        name = case["name"]
        try:
            getattr(client, botocore.xform_name(name))(**case["params"])
        except ClientError as exc:
            yield (
                name,
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"],
            )
        else:
            raise AssertionError("Unexpected success for " + name)


def sdk_cases(command, url, cert, cases):
    args, env = command(url, cert)
    payload = {
        "access": "unused",
        "manager": "unused",
        "token": "",
        "admin": secret,
        "cases": cases,
    }
    result = subprocess.run(
        args,
        env=env,
        input=json.dumps(payload),
        stdout=subprocess.PIPE,
        text=True,
        check=True,
        timeout=90,
    )
    for line in result.stdout.splitlines():
        name, status, code = line.split()
        yield name, int(status), code


def verify_gaps(language, command=None):
    fixtures = suite["requests"]
    names = sorted(set(fixtures) - set(suite["unverified"][language]))
    if not names:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        profile = {
            "certificate": str(root / "cert"),
            "private_key": str(root / "private"),
            "db_key_file": str(root / "key"),
            "users": [],
            "protected_buckets": [],
            "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
        }
        (root / "profile.json").write_text(json.dumps(profile))
        path = root / "audit"
        with (
            path.open("wb") as log,
            server(root / "store", security=root, error_log=log) as (admin, _),
        ):
            url = admin.meta.endpoint_url
            assert urlsplit(url).hostname == "127.0.0.1"
            cases = []
            originals = []
            for i, name in enumerate(names):
                b = f"reports-{i}"
                admin.create_bucket(Bucket=b)
                obj = {"Bucket": b, "Key": "receipt"}
                admin.put_object(**obj, Body=data)
                originals.append(obj)
                spec = admin.meta.service_model.operation_model(name)
                kw = {
                    k: v
                    for k, v in {**obj, "Id": "report"}.items()
                    if k in spec.input_shape.members
                }
                kw.update(fixtures[name])
                if name == "RenameObject":
                    kw["RenameSource"] = b + "/receipt"
                cases.append({"name": name, "params": kw, "status": expected(name)[0]})
            if command:
                actual = list(sdk_cases(command, url, root / "cert", cases))
            else:
                config = Config(
                    s3={"addressing_style": "path"},
                    signature_version="s3v4",
                    inject_host_prefix=False,
                    proxies={},
                    connect_timeout=3,
                    read_timeout=5,
                    retries={"max_attempts": 0},
                )
                client = boto3.client(
                    "s3",
                    region_name="us-east-1",
                    endpoint_url=url,
                    verify=str(root / "cert"),
                    aws_access_key_id="test",
                    aws_secret_access_key=secret,
                    config=config,
                )

                def local(request, **_):
                    if urlsplit(request.url).netloc != urlsplit(url).netloc:
                        raise RuntimeError("Expected local endpoint")

                client.meta.events.register("before-send.s3", local)
                actual = list(python_cases(client, cases))
            for name, result in zip(names, actual, strict=True):
                assert result == (name, *expected(name)), (language, result)
            for obj in originals:
                assert admin.get_object(**obj)["Body"].read() == data
                assert admin.list_objects_v2(Bucket=obj["Bucket"])["KeyCount"] == 1
        events = [
            json.loads(s) for s in path.read_text().splitlines() if s.startswith("{")
        ]
        # The directory and Object Lambda routes fail before the operation is known.
        # Do not infer that the service handled either cloud-specific operation.
        errors = [e for e in events if e["status"] >= 400]
        for name, event in zip(names, errors, strict=True):
            op = (event["request"] or {}).get("operation")
            assert op == (
                None
                if name in ("WriteGetObjectResponse", "ListDirectoryBuckets")
                else name
            ), (language, name, op)
            assert event["status"] == expected(name)[0]
        print(
            language,
            len(names),
            "negative-only S3 calls verified against HTTP, audit and original objects",
        )


if __name__ == "__main__":
    verify_gaps("Python")
