"""Reuse Python's signed denial cases with the other SDKs and check their actual audit records."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import subprocess
from threading import Event
import sys
import tempfile

import boto3
from botocore.config import Config

from evidence_capacity import verify_publisher
from hybrid_server import LEGACY_ADAPTERS, hybrid_server
from recovery import secret
from scope_denials import check
from sdk_gaps import verify_gaps


def verify_callback(language, successes, command):
    # The SDK under test is the processor. An independent signed Python GET
    # verifies the bytes delivered to a waiting reader and the original body.
    action = "WriteGetObjectResponse"
    observed = set()
    with hybrid_server(language + " callback", [], partial_reads=0, successes=observed) as (endpoint, cert):
        args, env = command(endpoint, cert)
        key = dict(Bucket="transform", Key="row")
        nonce = secrets.token_hex(32)
        params = dict(RequestRoute=key["Bucket"], RequestToken=nonce, StatusCode=200, Body="transformed")
        suite = dict(access="test", manager=secret, token="", admin=secret,
                     cases=[dict(name=action, params=params, status=200)])
        sending = Event()

        def signed_get(request, **kw):
            request.headers["x-amz-cutie-transform-token"] = nonce

        def before_send(**kw):
            sending.set()

        with closing(boto3.client(
            "s3", endpoint_url=endpoint, verify=str(cert), region_name="us-east-1",
            aws_access_key_id="test", aws_secret_access_key=secret,
            config=Config(signature_version="s3v4", read_timeout=16, retries={"max_attempts": 0},
                          response_checksum_validation="when_required"),
        )) as client, ThreadPoolExecutor(max_workers=1) as pool:
            client.create_bucket(Bucket=key["Bucket"])
            client.put_object(**key, Body=b"original")
            client.meta.events.register("before-sign.s3.GetObject", signed_get)
            client.meta.events.register("before-send.s3.GetObject", before_send)
            pending = pool.submit(client.get_object, **key)
            assert sending.wait(5)
            # An ordinary GET would return immediately, before the callback.
            if wait([pending], timeout=0.2).done:
                raise AssertionError(("unexpected early response", pending.result()))
            sent = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE, check=True,
                                  timeout=15, input=json.dumps(suite))
            assert sent.stdout.split() == [action, "200", "-"], (language, sent.stdout)
            result = pending.result(timeout=5)
            assert result["CacheControl"] == "no-store"
            with result["Body"] as stream:
                assert stream.read() == b"transformed"
            client.meta.events.unregister("before-sign.s3.GetObject", signed_get)
            with client.get_object(**key)["Body"] as stream:
                assert stream.read() == b"original"
    assert action in observed
    successes.add(action)


def verify_scope(language, successes, command):
    verify_callback(language, successes, command)
    # Negative calls must never add coverage, even if the SDK returns a spurious 2xx.
    names = json.loads(subprocess.check_output(
        [sys.executable, "tools/s3_inventory.py", "--operations", language]))
    assert names and len(set(names)) == len(names)
    assert set(names) <= successes, (language, "missing successes", sorted(set(names) - successes))

    def run(endpoint, cert, access, password, token, cases):
        requests = []
        for name, limited, missing, expected in cases:
            for params, status, code in ((limited, 403, "AccessDenied"), (missing, *expected)):
                params = params.copy()
                if "CopySource" in params:
                    params["CopySource"] = "allowed/source"
                requests.append(dict(name=name, params=params, status=status, code=code))
        args, env = command(endpoint, cert)
        payload = dict(access=access, manager=password, token=token, admin=secret, cases=requests)
        result = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE, check=True, timeout=100,
                                input=json.dumps(payload, default=lambda data: data.decode("ascii")))
        lines = result.stdout.splitlines()
        assert len(lines) == len(requests)
        observed = {}
        for case, line in zip(requests, lines):
            name, status, code = line.split()
            assert name == case["name"] and int(status) == case["status"], (language, case["name"], line)
            if not name.startswith("Head"):
                assert code == case["code"], (language, name, code, case["code"])
            if status != "403":
                observed[name] = status
        return observed

    print(language, len(names), "operations observed in successful requests", flush=True)
    check(names, run)
    assert set(LEGACY_ADAPTERS).isdisjoint(names)
    check(LEGACY_ADAPTERS, run)
    print(language, "four legacy adapter authorization and error checks passed")
    verify_gaps(language, command)
    verify_publisher(language, command)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "javascript"
        env = dict(os.environ, CUTIE_JS_REPORT=str(report))
        subprocess.run([sys.executable, "tests/virtual_host.py"], check=True, env=env, timeout=90)
        subprocess.run(["npm", "--prefix", "tests/js", "test"], check=True, env=env, timeout=120)
        successes = set(report.read_text().splitlines())
    verify_scope("JavaScript", successes, lambda endpoint, cert: (
        ["node", "tests/js/scope.mjs", endpoint], dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))))
