"""Validate upgrade and rollback with real multipart sessions in a private encrypted DB."""

import argparse
import json
import os
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from replica_multipart import digest
from replicate_versions import profile

from recovery import release, server

MIB = 1024**2


def upgrade(root, previous):
    keys = root / "keys"
    password = profile(keys, "replica_writer")
    folder = root / "db"
    settings = keys / "profile.json"
    config = json.loads(settings.read_bytes())
    config["replica_multipart"] = True
    settings.write_text(json.dumps(config))
    ref = dict(Bucket="archive", Key="copy")
    opts = dict(**ref, ChecksumAlgorithm="SHA256", ServerSideEncryption="AES256")

    def writer(admin):
        return boto3.client(
            "s3",
            endpoint_url=admin.meta.endpoint_url,
            region_name="us-east-1",
            verify=str(keys / "cert"),
            aws_access_key_id="replica_writer",
            aws_secret_access_key=password,
            config=Config(retries={"total_max_attempts": 1}),
        )

    with (
        patch("recovery.release", previous),
        server(folder, security=keys, error_log=subprocess.DEVNULL) as (admin, _),
        closing(writer(admin)) as client,
    ):
        admin.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        kept = admin.put_object(**ref, Body=b"held", ObjectLockLegalHoldStatus="ON")["VersionId"]
        pending = dict(**ref, UploadId=client.create_multipart_upload(**opts)["UploadId"])
        data = b"old-staged"
        receipt = client.upload_part(**pending, PartNumber=1, Body=data, ChecksumSHA256=digest(data))
    env = dict(os.environ, CUTIE_DATA=str(folder), CUTIE_SECURITY_FILE=str(settings))

    # Invalid settings must stop the process, not turn off staging limits.
    def refused(binary, cap):
        settings.write_text(json.dumps(dict(config, replica_staging_limits=cap)))
        attempt = subprocess.run(
            [binary],
            env=dict(
                env,
                CUTIE_BIND="127.0.0.1:0",
                CUTIE_ACCESS_KEY="test",
                CUTIE_SECRET_KEY="temporary-credential-for-local-test-only",
            ),
            timeout=10,
            check=False,
            capture_output=True,
        )
        assert attempt.returncode and b"HTTPS " not in attempt.stdout
        return attempt.stderr

    cap = dict(max_uploads=1, max_bytes=len(data))
    assert b"replica_staging_limits" in refused(previous, cap)
    for invalid in [
        None,
        dict(cap, max_bytes=0),
        dict(cap, max_uploads=-1),
        dict(cap, extra=1),
        {"max_bytes": 1},
    ]:
        refused(release, invalid)
    settings.write_text(json.dumps(dict(config, replica_staging_limits=cap)))
    plan = dict(
        scope="plan",
        plan_sha256="d" * 64,
        batch=4,
        saved_parts=0,
        capacity=dict(
            bucket="archive", put_mib=64, sizes=[None, 0, 64 * MIB, 1], active_sha256=None, reconciled=False
        ),
    )

    def check(payload, expect, **options):
        result = subprocess.run(
            [release, "--check-replay", "archive"],
            env=dict(env, **options),
            input=json.dumps(payload).encode(),
            check=False,
            capture_output=True,
            timeout=15,
        )
        assert (result.returncode == 0) == expect, result.stderr
        return json.loads(result.stdout)

    limited = check(plan, False, CUTIE_PUT_MIB="32")
    assert not limited["within_limits"] and "capacity_sha256" not in limited
    large = check(dict(plan, capacity=dict(plan["capacity"], sizes=[None, 0, 65 * MIB, 1])), False)
    assert not large["staging_sufficient"]
    report = check(plan, True, CUTIE_PUT_MIB="64")
    assert report["staged"] == dict(uploads=1, parts=1, body_bytes=len(data))
    assert (
        report["batch"]["scratch_bytes"] >= 64 * MIB
        and report["batch"]["markers"] == 1
        and report["batch"]["versions"] == 3
    )
    with (
        server(folder, security=keys, error_log=subprocess.DEVNULL) as (admin, _),
        closing(writer(admin)) as client,
    ):
        try:
            client.create_multipart_upload(**opts)
        except ClientError as e:
            assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 503
        else:
            raise AssertionError("a pre-upgrade upload did not count toward the quota")
        assert client.list_parts(**pending)["Parts"][0]["ETag"] == receipt["ETag"]
        replacement = b"new"
        client.upload_part(**pending, PartNumber=1, Body=replacement, ChecksumSHA256=digest(replacement))
    settings.write_text(json.dumps(config))
    with (
        patch("recovery.release", previous),
        server(folder, security=keys, error_log=subprocess.DEVNULL) as (admin, _),
        closing(writer(admin)) as client,
    ):
        assert client.list_parts(**pending)["Parts"][0]["ChecksumSHA256"] == digest(replacement)
        assert admin.get_object(**ref, VersionId=kept)["Body"].read() == b"held"
        assert admin.get_object_legal_hold(**ref, VersionId=kept)["LegalHold"]["Status"] == "ON"
    print(
        "Encrypted upgrade and rollback preserved staged checksum and hold, enforced prior usage, rejected invalid policy and checked mixed 64 MiB plan"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, required=True)
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_RESERVE_MIB="1"),
    ):
        upgrade(Path(tmp), args.previous.resolve(strict=True))
