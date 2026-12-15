"""Measure server RSS with four outstanding 64 MiB reads on Linux/macOS."""
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time
from contextlib import contextmanager

import boto3
from botocore.config import Config

obj = dict(Bucket="downloads", Key="sample.bin")
mib = 1024 * 1024
binary = Path(os.environ.get("CUTIE_BIN", "target/release/cutie-storage")).resolve()


@contextmanager
def start(folder):
    secret = secrets.token_hex(32)
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=folder,
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE)
    try:
        address = proc.stdout.readline().decode().split("HTTP ")[1].split()[0]
        client = boto3.client("s3", region_name="us-east-1", endpoint_url="http://" + address,
                              aws_access_key_id="test", aws_secret_access_key=secret,
                              config=Config(signature_version="s3v4", retries={"max_attempts": 0}))
        yield client, proc.pid
    finally:
        proc.terminate()
        proc.wait(timeout=12)


def rss(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])) / 1024


def prepare(client):
    client.create_bucket(Bucket=obj["Bucket"])
    session = dict(**obj, UploadId=client.create_multipart_upload(**obj, ChecksumAlgorithm="CRC32")["UploadId"])
    parts = []
    expected = hashlib.sha256()
    for number in range(1, 9):
        block = bytes([number]) * (8*mib)
        expected.update(block)
        reply = client.upload_part(**session, PartNumber=number, Body=block)
        parts.append(dict(PartNumber=number, ETag=reply["ETag"], ChecksumCRC32=reply["ChecksumCRC32"]))
    client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
    return expected.digest()


with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (client, _):
        expected = prepare(client)
    # Restart so upload allocations are excluded from the download baseline.
    with start(folder) as (client, pid):
        initial = client.head_object(**obj)
        before = rss(pid)
        held = [client.get_object(**obj) for _ in range(4)]
        time.sleep(0.25)
        during = rss(pid)
        print(f"4 x 64 MiB GET, server RSS: {before:.1f} -> {during:.1f} MiB, delta {during-before:.1f} MiB")
        # A generous regression threshold catches one full buffer per connection.
        assert during - before < 128, "four suspended GETs allocated >= 128 MiB"
        assert all(r["ETag"] == initial["ETag"] and r["ContentLength"] == 64*mib for r in held)
        # Disconnect one reader and replace the object while three are still pending.
        partial = held.pop()["Body"]
        assert partial.read(1) == b"\x01"
        partial.close()
        # Exercise multiple chunks starting at an unaligned position.
        part = client.get_object(**obj, Range="bytes=8111111-9111111")
        assert part["ContentRange"] == f"bytes 8111111-9111111/{64*mib}"
        assert part["Body"].read() == b"\x01"*(8*mib-8111111) + b"\x02"*(9111112-8*mib)
        client.put_object(**obj, Body=b"replacement")
        assert client.get_object(**obj)["Body"].read() == b"replacement"
        for response in held:
            digest = hashlib.sha256()
            for chunk in response["Body"].iter_chunks(mib):
                digest.update(chunk)
            assert digest.digest() == expected
        with sqlite3.connect(Path(folder) / "cutie.db", timeout=4) as db:
            assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        print("Overwrite, snapshot reads, disconnect and checkpoint passed")
