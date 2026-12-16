"""Check a local HTTPS restore and deterministic replacement between HEAD and GET."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import boto3
from botocore.exceptions import ClientError, IncompleteReadError
from local_store import test_certificate
from recovery import secret, server

tool = "tools/verified_download.py"
download = runpy.run_path(tool)["download"]
obj = dict(Bucket="verified", Key="report + 1")
data = os.urandom(2**20 + 37)
digest = hashlib.sha256(data).hexdigest()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    (root / "key").write_bytes(os.urandom(32))
    reader = secrets.token_hex(32)
    (root / "reader").write_text(reader)
    users = [dict(name="restore-service", access_key="restore-reader", role="reader", session_tokens=True,
                  secret_file=str(root / "reader"), buckets=[obj["Bucket"]])]
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        bucket_owner_id="123456789012", hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", users=users, protected_buckets=[])))
    output = root / "verified.bin"
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (client, _):
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_bucket_versioning(Bucket=obj["Bucket"], VersioningConfiguration={"Status": "Enabled"})
        version = client.put_object(**obj, Body=data)["VersionId"]

        # Interrupt an actual response after some bytes have reached disk.
        # The previously verified request span must not be fetched again.
        first, last = "bytes 0-1048575/1048613", "bytes 1048576-1048612/1048613"
        for mode, expected in (("once", [first, last, last]), ("always", [first] + [last]*3),
                               ("span", [first, last]), ("replace", [first, last])):
            spans = []

            def inject(parsed, **kwargs):
                spans.append(parsed["ContentRange"])
                if len(spans) == 1:
                    if mode == "replace":
                        # Same ETag and bytes, different version.
                        client.put_object(**obj, Body=data)
                    return
                if mode == "span":
                    parsed["ContentRange"] = first
                if mode == "always" or (mode == "once" and len(spans) == 2):
                    body = parsed["Body"]

                    def interrupt(_):
                        yield body.read(3)
                        raise IncompleteReadError(actual_bytes=3, expected_bytes=37)

                    body.iter_chunks = interrupt

            client.meta.events.register("after-call.s3.GetObject", inject)
            try:
                download(client, obj, output, digest, 1)
            except IncompleteReadError:
                assert mode == "always"
            except ValueError:
                assert mode in ("span", "replace")
            else:
                assert mode == "once" and output.read_bytes() == data
                output.unlink()
            finally:
                client.meta.events.unregister("after-call.s3.GetObject", inject)
            assert spans == expected and not output.exists() and not list(root.glob(".cutie-*"))

        def replace(**kwargs):
            client.put_object(**obj, Body=b"x" * len(data))

        client.meta.events.register("before-call.s3.GetObject", replace)
        try:
            download(client, obj, output, digest)
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
        else:
            raise AssertionError("stale restore accepted")
        client.meta.events.unregister("before-call.s3.GetObject", replace)
        assert not output.exists() and not list(root.glob(".cutie-*"))

        with closing(boto3.client("sts", endpoint_url=client.meta.endpoint_url, verify=str(cert),
                          region_name="us-east-1", aws_access_key_id="restore-reader",
                          aws_secret_access_key=reader)) as sts:
            temporary = sts.get_session_token(DurationSeconds=900)["Credentials"]

        # The managed transfer requests ranges by default above 8 MiB.
        # Returning the whole-file CRC32 on each slice breaks SDK validation.
        payload = os.urandom(9 * 1024**2 + 17)
        large = dict(Bucket=obj["Bucket"], Key="managed")
        receipt = client.put_object(**large, Body=payload, ChecksumAlgorithm="CRC32")
        assert receipt["ChecksumCRC32"]
        with closing(boto3.client(
            "s3", endpoint_url=client.meta.endpoint_url, verify=str(cert), region_name="us-east-1",
            aws_access_key_id=temporary["AccessKeyId"], aws_secret_access_key=temporary["SecretAccessKey"],
            aws_session_token=temporary["SessionToken"],
        )) as scoped:
            received = []

            def observe(parsed, **kwargs):
                assert "ChecksumCRC32" not in parsed and parsed["ETag"] == receipt["ETag"]
                received.append(parsed["ContentRange"])

            scoped.meta.events.register("after-call.s3.GetObject", observe)
            scoped.download_file(large["Bucket"], large["Key"], str(output))
            assert sorted(received) == ["bytes 0-8388607/9437201", "bytes 8388608-9437200/9437201"]
            assert output.read_bytes() == payload
            output.unlink()
            scoped.meta.events.unregister("after-call.s3.GetObject", observe)
            try:
                scoped.get_object(**obj, VersionId=version, Range="bytes=99999999-")
            except ClientError as exc:
                meta = exc.response["ResponseMetadata"]
                assert meta["HTTPStatusCode"] == 403 and "content-range" not in meta["HTTPHeaders"]
            else:
                raise AssertionError("historical length exposed")

        def run(expected, success, *args, limited=False, session=False):
            access, credential = ("restore-reader", reader) if limited else ("test", secret)
            env = dict(os.environ, CUTIE_ACCESS_KEY=access, CUTIE_SECRET_KEY=credential)
            env.pop("CUTIE_SESSION_TOKEN", None)
            if session:
                env.update(CUTIE_ACCESS_KEY=temporary["AccessKeyId"], CUTIE_SECRET_KEY=temporary["SecretAccessKey"],
                           CUTIE_SESSION_TOKEN=temporary["SessionToken"])
            result = subprocess.run([sys.executable, tool, obj["Bucket"], obj["Key"], output,
                                     "--ca", cert, "--port", str(urlsplit(client.meta.endpoint_url).port),
                                     "--sha256", expected, *args], capture_output=True, timeout=15,
                                    env=env)
            assert (result.returncode == 0) == success, result.stderr
            assert not list(root.glob(".cutie-*"))

        current = hashlib.sha256(b"x" * len(data)).hexdigest()
        run(current, True, "--range-mib", "1", session=True)
        assert output.read_bytes() == b"x" * len(data)
        output.unlink()
        run(digest, False, "--range-mib", "1")
        assert not output.exists()
        run(digest, False, "--version-id", version, "--range-mib", "1", session=True)
        assert not output.exists()
        run(digest.upper(), True, "--version-id", version, "--range-mib", "1")
        assert output.read_bytes() == data and output.stat().st_mode & 0o077 == 0
        client.put_object(**obj, Body=b"")
        empty = hashlib.sha256(b"").hexdigest()
        run(empty, False)
        assert output.read_bytes() == data
        output.unlink()
        run(empty, True, "--range-mib", "1", limited=True)
        assert output.read_bytes() == b""
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert [e["status"] for e in events if e["status"] >= 400] == [412, 403, 403]
    if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1":
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("Verified HTTPS restore, range retry, session scope, version change, stale ETag, mismatch, no-clobber and empty object passed")
