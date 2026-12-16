"""Optional AWS CLI large-write test on one encrypted, temporary local data directory."""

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
        patch.dict(os.environ, CUTIE_PUT_MIB="256", CUTIE_RESERVE_MIB="512"),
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
        with server(root / "data", security=root, error_log=log, read_timeout=120) as (
            client,
            _,
        ):
            for key in ("direct", "copied"):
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
