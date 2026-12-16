"""Measure sampled allocated blocks and recover an interrupted history copy."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError, ConnectionClosedError
from local_store import test_certificate
from recovery import release, secret, server

MIB = 1024 * 1024
bucket = dict(Bucket="history-copy")
obj = dict(**bucket, Key="archive")
enable = dict(**bucket, VersioningConfiguration={"Status": "Enabled"})


def verify(client, data, previous, enabled):
    status = client.get_bucket_versioning(**bucket).get("Status")
    assert status == ("Enabled" if enabled else None)
    args = {}
    if enabled:
        versions = client.list_object_versions(**bucket)
        assert [v["VersionId"] for v in versions["Versions"]] == ["null"]
        assert not versions.get("DeleteMarkers")
        args["VersionId"] = "null"
    result = client.get_object(**obj, **args, ChecksumMode="ENABLED")
    assert result["Body"].read() == data
    assert result["Metadata"] == {"generation": "original"}
    for field in ("ETag", "ChecksumSHA256"):
        assert result[field] == previous[field]


def allocated(folder):
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += (folder / ("cutie.db" + suffix)).stat().st_blocks * 512
        except FileNotFoundError:
            if not suffix:
                raise
    return total


def reject_oversize(operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "EntityTooLarge", exc
    else:
        raise AssertionError("accepted more than 32 MiB of decoded data")


def measure(folder, security):
    data = secrets.token_bytes(32 * MIB)
    with server(folder, security=security) as (client, _):
        client.create_bucket(**bucket)
        previous = client.put_object(**obj, Body=data, ChecksumAlgorithm="SHA256",
                                     Metadata={"generation": "original"})
        reject_oversize(client.put_object, **obj, Body=data + b"!", ChecksumAlgorithm="SHA256")
    with server(folder, "version-before-commit", security=security) as (client, proc):
        try:
            client.put_bucket_versioning(**enable)
        except ConnectionClosedError:
            assert proc.wait(timeout=5) == 86
        else:
            raise AssertionError("expected interruption before commit")

    with server(folder, security=security) as (client, _):
        verify(client, data, previous, False)
    env = dict(os.environ, CUTIE_DATA=str(folder), CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    env.pop("CUTIE_SECURITY_FILE", None)
    if security:
        env["CUTIE_SECURITY_FILE"] = str(security / "profile.json")
    plan = json.loads(subprocess.check_output(
        [release, "--check-versioning", bucket["Bucket"]], env=env, timeout=15))
    assert plan["sufficient"] and plan["inventory"]["body_bytes"] == len(data)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with server(folder, security=security) as (client, _):
            start = peak = allocated(folder)
            samples = 0
            task = pool.submit(client.put_bucket_versioning, **enable)
            while not task.done():
                peak = max(peak, allocated(folder))
                samples += 1
                time.sleep(0.001)
            task.result()
            peak = max(peak, allocated(folder))
        peak = max(peak, allocated(folder))
    growth = peak - start
    estimate = plan["estimated_required_bytes"]
    print("Version copy", "SQLCipher" if security else "SQLite", "samples", samples,
          "baseline", start, "peak", peak, "growth", growth, "estimate", estimate)
    assert 0 < growth <= estimate
    with server(folder, security=security) as (client, _):
        verify(client, data, previous, True)
        if security:
            upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
            session = dict(**obj, UploadId=upload["UploadId"])
            part = dict(**session, PartNumber=1, ChecksumAlgorithm="SHA256")
            saved = client.upload_part(**part, Body=data)
            assert saved["ChecksumSHA256"] == previous["ChecksumSHA256"]
            reject_oversize(client.upload_part, **part, Body=data + b"!")
            assert client.list_parts(**session)["Parts"][0]["ETag"] == saved["ETag"]
            client.abort_multipart_upload(**session)
        current = client.put_object(**obj, Body=b"replacement")
        assert current["VersionId"] != "null"
        assert client.get_object(**obj, VersionId="null")["Body"].read() == data


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as store:
        measure(Path(store), None)
    with tempfile.TemporaryDirectory() as store, tempfile.TemporaryDirectory() as keys:
        security = Path(keys)
        test_certificate(security / "cert", security / "private")
        (security / "key").write_bytes(secrets.token_bytes(32))
        (security / "profile.json").write_text(json.dumps(dict(
            certificate=str(security / "cert"), private_key=str(security / "private"),
            db_key_file=str(security / "key"), hybrid_only=False, users=[], protected_buckets=[])))
        measure(Path(store), security)
