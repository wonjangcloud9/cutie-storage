"""Shared native and Linux container acceptance for the maximum single PUT."""

import base64
import hashlib
import json
import secrets
import shutil


def preflight(shared, data_bytes):
    # The test writes two versioned objects, a WAL and two client files.
    # Require slack on both filesystems even if they share physical storage.
    if min(shutil.disk_usage(shared).free, data_bytes) < 5 * 1024**3:
        raise RuntimeError(
            "256 MiB test requires at least 5 GiB free on the client and data volumes"
        )


def large_put(aws, shared, prefix="/client"):
    aws(
        "s3api",
        "create-bucket",
        "--bucket",
        "retained",
        "--object-lock-enabled-for-bucket",
    )
    digest = hashlib.sha256()
    with (shared / "single").open("wb") as stream:
        for _ in range(256):
            block = secrets.token_bytes(1024**2)
            stream.write(block)
            digest.update(block)
    args = ["--bucket", "retained", "--object-lock-legal-hold-status", "ON"]
    original = json.loads(
        aws(
            "s3api",
            "put-object",
            *args,
            "--key",
            "direct",
            "--body",
            f"{prefix}/single",
            "--checksum-algorithm",
            "SHA256",
        )
    )
    assert original["ChecksumSHA256"] == base64.b64encode(digest.digest()).decode()
    copied = json.loads(
        aws(
            "s3api",
            "copy-object",
            *args,
            "--key",
            "copied",
            "--copy-source",
            "retained/direct",
            "--copy-source-if-match",
            original["ETag"],
        )
    )
    for key, result in (("direct", original), ("copied", copied)):
        lock = json.loads(
            aws(
                "s3api",
                "get-object-legal-hold",
                "--bucket",
                "retained",
                "--key",
                key,
                "--version-id",
                result["VersionId"],
            )
        )
        assert lock["LegalHold"]["Status"] == "ON"
    aws(
        "s3api",
        "get-object",
        "--bucket",
        "retained",
        "--key",
        "copied",
        "--checksum-mode",
        "ENABLED",
        f"{prefix}/result",
    )
    with (shared / "result").open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").digest() == digest.digest()
    return digest.digest()
