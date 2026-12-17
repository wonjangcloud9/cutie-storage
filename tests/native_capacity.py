"""Optional AWS CLI large-write test on one encrypted, temporary local data directory."""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from cli_capacity import large_put, preflight
from local_store import test_certificate

from recovery import secret, server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--parallel", action="store_true", help="also send four 64 MiB AWS CLI parts"
)
args = parser.parse_args()
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    preflight(root, shutil.disk_usage(root).free)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(secrets.token_bytes(32))
    (root / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(root / "cert"),
                "private_key": str(root / "private"),
                "db_key_file": str(root / "key"),
                "hybrid_only": True,
                "users": [],
                "protected_buckets": [],
            }
        )
    )
    (root / "config").write_text(
        "[default]\ns3 =\n    preferred_transfer_client = classic\n"
    )
    if args.parallel:
        with (root / "config").open("a") as cfg:
            cfg.write(
                "    max_concurrent_requests = 4\n    multipart_threshold = 64MB\n    multipart_chunksize = 64MB\n"
            )
    env = {
        "HOME": temp,
        "PATH": os.environ["PATH"],
        "AWS_CONFIG_FILE": str(root / "config"),
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_REGION": "us-east-1",
        "AWS_PAGER": "",
        "AWS_MAX_ATTEMPTS": "1",
        "AWS_ACCESS_KEY_ID": "test",
        "AWS_SECRET_ACCESS_KEY": secret,
        "AWS_EC2_METADATA_DISABLED": "true",
    }
    with (
        patch.dict(
            os.environ,
            CUTIE_PUT_MIB="256",
            CUTIE_RESERVE_MIB="512",
            CUTIE_LARGE_WRITES="4" if args.parallel else "1",
            CUTIE_PART_MIB="64" if args.parallel else "32",
        ),
        (root / "audit").open("wb") as log,
    ):
        with server(root / "data", security=root, error_log=log, read_timeout=120) as (
            admin,
            _,
        ):

            def aws(*args):
                return subprocess.check_output(
                    [
                        "aws",
                        "--endpoint-url",
                        admin.meta.endpoint_url,
                        "--ca-bundle",
                        root / "cert",
                        *args,
                    ],
                    env=env,
                    timeout=150,
                )

            digest = large_put(aws, root, temp)
            if args.parallel:
                aws(
                    "s3",
                    "cp",
                    root / "single",
                    "s3://retained/parallel",
                    "--no-progress",
                )
                admin.put_object_legal_hold(
                    Bucket="retained", Key="parallel", LegalHold={"Status": "ON"}
                )
        if args.parallel:
            os.environ.update(CUTIE_LARGE_WRITES="1", CUTIE_PART_MIB="32")
        keys = ["direct", "copied"]
        if args.parallel:
            keys.append("parallel")
        with server(root / "data", security=root, error_log=log, read_timeout=120) as (
            client,
            _,
        ):
            for key in keys:
                obj = {"Bucket": "retained", "Key": key}
                assert (
                    client.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
                )
                with client.get_object(**obj)["Body"] as stream:
                    actual = hashlib.sha256()
                    while block := stream.read(1024**2):
                        actual.update(block)
                    assert actual.digest() == digest
    events = [
        json.loads(s)
        for s in (root / "audit").read_text().splitlines()
        if s.startswith("{")
    ]
    assert events and all(
        e["status"] == 200 and e["tls_group"] == "X25519MLKEM768" for e in events
    )
    print(
        "Native CLI 256 MiB PUT, conditional copy, SHA256 and both legal holds after restart passed"
    )
    if args.parallel:
        assert sum(e["request"]["operation"] == "UploadPart" for e in events) == 4
        print(
            "AWS CLI classic 4 x 64 MiB, no retry, hold and SHA256 after restart passed"
        )
