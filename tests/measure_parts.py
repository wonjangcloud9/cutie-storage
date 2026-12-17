"""Pair local upload retries with and without per-part encryption, using only temporary DBs."""

import base64
import hashlib
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
from unittest.mock import patch

from sealed_parts import setup
from recovery import server
from sealed_version import call


def exercise(root, active, data):
    root.mkdir()
    cfg = setup(root / "config")
    folder = root / "service"
    with patch.dict(os.environ):
        if active:
            os.environ["CUTIE_SEAL_PARTS"] = "1"
        else:
            os.environ.pop("CUTIE_SEAL_PARTS", None)
        with server(
            folder, security=cfg.parent, error_log=subprocess.DEVNULL, read_timeout=60
        ) as (s3, _):
            obj = dict(Bucket="measure", Key="pending")
            s3.create_bucket(Bucket=obj["Bucket"])
            upload = s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
            part = dict(**obj, UploadId=upload["UploadId"], PartNumber=1)
            digest = base64.b64encode(hashlib.sha256(data).digest()).decode()
            writes, reads = [], []
            for _ in range(6):
                t = time.monotonic()
                result = s3.upload_part(**part, Body=data, ChecksumSHA256=digest)
                writes.append(time.monotonic() - t)
                assert result["ChecksumSHA256"] == digest
                t = time.monotonic()
                plain = s3.get_part(**part)["Body"].read()
                reads.append(time.monotonic() - t)
                assert plain == data
            medians = [statistics.median(samples[1:]) for samples in (writes, reads)]
    summary = call(folder, cfg, "--check-all")
    assert summary["verified"] and summary.get("sealed_parts_v1", 0) == int(active)
    print(
        "16 MiB SQLCipher sealed=%d local median of five retries UploadPart %.3fs GetPart %.3fs DB bytes %d"
        % (active, *medians, (folder / "cutie.db").stat().st_size)
    )


with tempfile.TemporaryDirectory() as directory:
    os.environ["CUTIE_REQUIRE_HYBRID_PYTHON"] = "1"
    data = os.urandom(16 * 1024**2)
    for enabled in (False, True):
        exercise(Path(directory) / str(enabled), enabled, data)
