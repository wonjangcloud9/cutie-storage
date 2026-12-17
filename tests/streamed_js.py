"""Exercise the JS SDK's 8 KiB aws-chunked frames above the memory threshold."""

import json
import os
import subprocess
from unittest.mock import patch

from hybrid_server import hybrid_server

from recovery import secret, server


def prepare(root):
    with server(root / "db", security=root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)


with (
    patch.dict(os.environ, CUTIE_PUT_MIB="96", CUTIE_PART_MIB="96"),
    hybrid_server(
        "JavaScript 96 MiB",
        expected_errors=[400, 400],
        partial_reads=0,
        prepare=prepare,
    ) as (endpoint, cert),
):
    subprocess.run(
        ["node", "tests/js/hybrid.mjs"],
        check=True,
        timeout=150,
        text=True,
        env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert)),
        input=json.dumps(
            {
                "endpoint": endpoint,
                "accessKeyId": "test",
                "secretAccessKey": secret,
                "hybridOnly": True,
                "sizeMiB": 96,
            }
        ),
    )
