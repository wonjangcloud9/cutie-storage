"""Build the pinned Go module and run it against a private test server."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import tempfile

from session_sdk import session_server
from profile_sdk import profiles
from sdk_scope import verify_scope
from batch_hybrid import prepare_batch, verify_batch
from hybrid_server import hybrid_server, verify_directory_session, virtual_server
from local_store import binary, start
from recovery import secret


def encrypted_copy(root, original, mode):
    plain = root / "plain"
    bucket = dict(Bucket="legacy")
    obj = dict(**bucket, Key="private-stream")
    legacy = mode == "legacy"
    previous = os.getenv("CUTIE_PRE_LAYOUT_BIN") if legacy else None
    with start(plain, Path(previous) if previous else binary) as (client, _, _):
        client.create_bucket(**bucket)
        upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")
        session = dict(**obj, UploadId=upload["UploadId"])
        parts = []
        sizes = [5 * 2**20 + 17, 9 * 2**20]
        if mode == "shrinking":
            sizes.reverse()
        for number, size in enumerate([*sizes, 3 * 2**20], 1):
            block = os.urandom(size)
            original.update(block)
            part = client.upload_part(**session, Body=block, PartNumber=number, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=number, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"]))
        client.complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
        client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        client.put_object(**obj, Body=b"different latest version")
    source = plain / "cutie.db"
    if legacy and not previous:
        with sqlite3.connect(source) as db:
            db.execute("DROP TABLE completed_parts")
            db.execute("DROP TABLE object_parts")
            db.execute("DROP TABLE history_parts")
    env = dict(os.environ, CUTIE_DATA=str(root / "db"), CUTIE_SECURITY_FILE=str(root / "profile.json"),
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    if legacy:
        refused = root / "refused"
        attempt = subprocess.run([binary, "--encrypt-copy", source], env=dict(env, CUTIE_DATA=str(refused)),
                                 check=False, capture_output=True, timeout=30)
        assert attempt.returncode and not (refused / "cutie.db").exists()
    mode_arg = "--encrypt-legacy-copy" if legacy else "--encrypt-copy"
    result = subprocess.run([binary, mode_arg, source], env=env, check=True, timeout=30, capture_output=True)
    if legacy:
        assert b"unverified multipart" in result.stdout and b"cannot be verified" in result.stderr
    report = subprocess.run([binary, "--check-parts", "legacy"], env=env, capture_output=True, timeout=15)
    assert (report.returncode != 0) == legacy and b"private-stream" not in report.stdout
    summary = json.loads(report.stdout)
    assert summary["ready"] == (not legacy)
    assert summary["noncurrent"]["missing"] == int(legacy)
    assert summary["noncurrent"]["variable_nonfinal"] == int(not legacy)
    assert summary["current"]["multipart"] == 0
    strict = subprocess.run([binary, "--check-parts", "legacy", "--require-fixed-stride"],
                            env=env, capture_output=True, timeout=15)
    assert strict.returncode and not json.loads(strict.stdout)["ready"]


successes = set()
with tempfile.TemporaryDirectory() as directory:
    executable = Path(directory) / "go-sdk"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    subprocess.run(["go", "build", "-mod=readonly", "-o", executable, "."],
                   cwd="tests/go", env=env, check=True, timeout=240)
    profiles("Go", executable=executable)
    for action in ("GetSessionToken", "AssumeRole"):
        with session_server("Go", action) as (endpoint, cert, password):
            subprocess.run([executable, endpoint, cert, action], env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                           input=password, text=True, check=True, timeout=60)
    streamed = os.getenv("CUTIE_STREAMED_SDK") == "1"

    def verify_main(root, events):
        verify_directory_session(events)
        verify_batch(root, events, "CRC64NVME", "CRC32C")

    with hybrid_server("Go", streamed=streamed, expected_errors=[404, 404, 403, 403, 403, 404, 404, 403, 400, 412, 416, 403, 403, 403], partial_reads=7,
                       prepare=prepare_batch, successes=successes,
                       verify=verify_main) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert, *(["streamed"] if streamed else [])], env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)

    with virtual_server("Go", successes) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert, "virtual"],
                       env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)

    with hybrid_server("Go overwrite", expected_errors=[412, 412], partial_reads=6) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert, "overwrite"],
                       env={"HOME": directory, "TMPDIR": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)

    for mode in ("legacy", "growing", "shrinking"):
        original = hashlib.sha256()
        errors = [501, 501] if mode == "legacy" else []
        with hybrid_server("Go " + mode, expected_errors=errors, partial_reads=6,
                           prepare=lambda root: encrypted_copy(root, original, mode)) as (endpoint, cert):
            subprocess.run([executable, endpoint, cert, original.hexdigest(), mode],
                           env={"HOME": directory, "TMPDIR": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                           input=secret, text=True, check=True, timeout=90)

    verify_scope("Go", successes, lambda endpoint, cert: (
        [executable, endpoint, cert, "scope"], {"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"}))
