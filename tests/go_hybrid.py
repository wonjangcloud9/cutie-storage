"""Build the pinned Go module and run it against a private test server."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import tempfile

from hybrid_server import hybrid_server
from local_store import binary, start
from recovery import secret


def legacy_copy(root, original):
    plain = root / "plain"
    bucket = dict(Bucket="legacy")
    obj = dict(**bucket, Key="private-stream")
    with start(plain, Path(os.getenv("CUTIE_PRE_LAYOUT_BIN", binary))) as (client, _, _):
        client.create_bucket(**bucket)
        upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
        session = dict(**obj, UploadId=upload["UploadId"])
        parts = []
        for number, size in enumerate((5 * 2**20 + 17, 9 * 2**20, 3 * 2**20), 1):
            block = os.urandom(size)
            original.update(block)
            part = client.upload_part(**session, Body=block, PartNumber=number, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=number, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
        client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
        client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        client.put_object(**obj, Body=b"different latest version")
    source = plain / "cutie.db"
    if not os.getenv("CUTIE_PRE_LAYOUT_BIN"):
        with sqlite3.connect(source) as db:
            db.execute("DROP TABLE object_parts")
            db.execute("DROP TABLE history_parts")
    env = dict(os.environ, CUTIE_DATA=str(root / "db"), CUTIE_SECURITY_FILE=str(root / "profile.json"),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    subprocess.run([binary, "--encrypt-copy", source], env=env, check=True, timeout=30)
    report = subprocess.run([binary, "--check-parts", "legacy"], env=env, capture_output=True, timeout=15)
    assert report.returncode and b"private-stream" not in report.stdout
    summary = json.loads(report.stdout)
    assert not summary["ready"] and summary["noncurrent"]["missing"] == 1
    assert summary["current"]["multipart"] == 0


with tempfile.TemporaryDirectory() as directory:
    executable = Path(directory) / "go-sdk"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    subprocess.run(["go", "build", "-mod=readonly", "-o", executable, "."],
                   cwd="tests/go", env=env, check=True, timeout=240)
    with hybrid_server("Go", expected_errors=[400, 412], partial_reads=6) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert], env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)

    original = hashlib.sha256()
    with hybrid_server("Go legacy", expected_errors=[501], partial_reads=3,
                       prepare=lambda root: legacy_copy(root, original)) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert, original.hexdigest()],
                       env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)
