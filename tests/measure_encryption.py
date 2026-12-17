"""Paired timings for SQLCipher body encryption with and without bucket readback."""

import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
from unittest.mock import patch

from recovery import server
from sealed_parts import MIB, OBJ, setup
from sealed_version import call


def measure(root, data, explicit, samples):
    key = setup(root / "config")
    folder = root / "store"
    bucket = {"Bucket": OBJ["Bucket"]}
    with (
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        server(folder, security=key.parent, error_log=subprocess.DEVNULL) as (s3, _),
    ):
        s3.create_bucket(**bucket)
        if explicit:
            rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            s3.put_bucket_encryption(
                **bucket, ServerSideEncryptionConfiguration={"Rules": [rule]}
            )
        for i in range(4):
            start = time.monotonic()
            result = s3.put_object(**OBJ, Body=data)
            uploaded = time.monotonic()
            copied = s3.copy_object(**bucket, Key="destination", CopySource=OBJ)
            end = time.monotonic()
            assert (
                result["ServerSideEncryption"]
                == copied["ServerSideEncryption"]
                == "AES256"
            )
            assert s3.get_object(**bucket, Key="destination")["Body"].read() == data
            if i:
                samples["put"].append(uploaded - start)
                samples["copy"].append(end - uploaded)
    report = call(folder, key, "--check-encryption", OBJ["Bucket"])
    assert report["verified_bytes"] == len(data) * 2
    assert report["authenticated_readback"] == explicit


if __name__ == "__main__":
    payload = os.urandom(16 * MIB)
    results = {mode: {"put": [], "copy": []} for mode in (False, True)}
    for mode in (False, True, True, False):
        with tempfile.TemporaryDirectory() as tmp:
            measure(Path(tmp), payload, mode, results[mode])
    for mode, samples in results.items():
        print(
            "16 MiB readback",
            mode,
            "median ms, n=6",
            {
                op: round(statistics.median(times) * 1000, 1)
                for op, times in samples.items()
            },
        )
