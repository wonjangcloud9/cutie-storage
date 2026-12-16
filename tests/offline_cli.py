"""Run a preloaded Linux CLI on an isolated server's loopback, no host ports."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from local_store import test_certificate
from offline import docker

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("server")
parser.add_argument("cli")
parser.add_argument("--classic", action="store_true")
options = parser.parse_args()


def image_id(name):
    return docker("image", "inspect", "--format", "{{.Id}}", name).decode().strip()


server = image_id(options.server)
cli = image_id(options.cli)
flags = ["--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"]
secret = secrets.token_hex(32)
env = dict(
    os.environ,
    CUTIE_ACCESS_KEY="offline",
    CUTIE_SECRET_KEY=secret,
    AWS_ACCESS_KEY_ID="offline",
    AWS_SECRET_ACCESS_KEY=secret,
)
with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
    volume = docker("volume", "create").decode().strip()
    stack.callback(docker, "volume", "rm", volume)
    mounts = ["--network=none", "-v", f"{volume}:/data"]
    root = Path(directory)
    shared = root / "client"
    shared.mkdir()
    test_certificate(shared / "ca", root / "private")
    profile = dict(
        certificate="/data/ca",
        private_key="/data/private",
        db_key_file="/data/key",
        users=[],
        protected_buckets=[],
        hybrid_only=True,
    )
    for name, payload in [
        ("ca", (shared / "ca").read_bytes()),
        ("private", (root / "private").read_bytes()),
        ("key", secrets.token_bytes(32)),
        ("profile", json.dumps(profile).encode()),
    ]:
        docker(
            "run",
            "--rm",
            "-i",
            *flags,
            *mounts,
            "--entrypoint",
            "/bin/bash",
            server,
            "-ec",
            'umask 077; set -C; cat > "/data/$1"',
            "install",
            name,
            data=payload,
        )
    cid = (
        docker(
            "run",
            "-d",
            *flags,
            *mounts,
            "-e",
            "CUTIE_SECURITY_FILE=/data/profile",
            "-e",
            "CUTIE_DATA=/data/store",
            "-e",
            "CUTIE_ACCESS_KEY",
            "-e",
            "CUTIE_SECRET_KEY",
            "-e",
            "CUTIE_TLS_DIAGNOSTICS=1",
            server,
            env=env,
        )
        .decode()
        .strip()
    )
    stack.callback(docker, "rm", "-f", cid)
    source = shared / "input"
    source.mkdir()
    (source / "small").write_bytes(b"123456789")
    (source / "large").write_bytes(secrets.token_bytes(17 * 1024**2))
    (shared / "config").write_text(
        "[default]\ns3 =\n    preferred_transfer_client = classic\n" if options.classic else ""
    )

    def aws(*args):
        return docker(
            "run",
            "--rm",
            *flags,
            "--network=container:" + cid,
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{shared}:/client",
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            "-e",
            "AWS_CA_BUNDLE=/client/ca",
            "-e",
            "AWS_CONFIG_FILE=/client/config",
            "-e",
            "AWS_DEFAULT_REGION=us-east-1",
            "-e",
            "AWS_EC2_METADATA_DISABLED=true",
            "-e",
            "HOME=/tmp",
            cli,
            "--endpoint-url",
            "https://127.0.0.1:9000",
            *args,
            env=env,
        )

    try:
        print(aws("--version").decode().strip(), flush=True)
        aws("s3", "mb", "s3://archive")
        aws("s3", "sync", "/client/input", "s3://archive/")
        aws("s3", "cp", "s3://archive/large", "s3://archive/copy")
        aws("s3", "sync", "s3://archive/", "/client/output")
        for key in ("small", "large", "copy"):
            assert (shared / "output" / key).read_bytes() == (
                source / ("large" if key == "copy" else key)
            ).read_bytes()
            head = json.loads(
                aws("s3api", "head-object", "--bucket", "archive", "--key", key, "--checksum-mode", "ENABLED")
            )
            assert head.get("ChecksumType") == "FULL_OBJECT" and head.get("ChecksumCRC64NVME"), key
            if key == "small":
                assert head["ChecksumCRC64NVME"] == "rosUhgp5mIg="
            elif key == "large":
                original = head["ChecksumCRC64NVME"]
            else:
                assert head["ChecksumCRC64NVME"] == original
        # Read an actual staged part, then the same upload ID after completion.
        key_args = ["--bucket", "archive", "--key", "resume"]
        upload = json.loads(aws("s3api", "create-multipart-upload", *key_args, "--checksum-algorithm", "SHA256"))
        session = [*key_args, "--upload-id", upload["UploadId"]]
        number = [*session, "--part-number", "1"]
        part = json.loads(aws("s3api", "upload-part", *number, "--checksum-algorithm", "SHA256",
                              "--body", "/client/input/small"))
        staged = json.loads(aws("s3api", "get-part", *number, "--checksum-mode", "ENABLED", "/client/staged"))
        assert staged["MultipartUploadStatus"] == "IN_PROGRESS" and staged["ETag"] == part["ETag"]
        assert staged["ChecksumSHA256"] == part["ChecksumSHA256"]
        assert (shared / "staged").read_bytes() == b"123456789"
        selection = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])
        aws("s3api", "complete-multipart-upload", *session, "--multipart-upload", json.dumps({"Parts": [selection]}))
        done = json.loads(aws("s3api", "get-part", *number, "--range", "bytes=1-3", "/client/complete"))
        assert done["MultipartUploadStatus"] == "COMPLETED" and done["ContentRange"] == "bytes 1-3/9"
        assert (shared / "complete").read_bytes() == b"234"
    finally:
        docker("stop", cid)
        lines = (
            subprocess.check_output(["docker", "logs", cid], stderr=subprocess.STDOUT, timeout=30)
            .decode()
            .splitlines()
        )
        for line in lines:
            if line.startswith("TLS handshake failures "):
                print(line)
    totals = [
        json.loads(line.removeprefix("TLS handshake failures "))
        for line in lines
        if line.startswith("TLS handshake failures ")
    ]
    assert len(totals) == 1 and not any(totals[0].values())
    events = [json.loads(line) for line in lines if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    assert any(e["request"]["operation"] == "CompleteMultipartUpload" and e["status"] == 200 for e in events)
    assert [e["status"] for e in events if e["request"]["operation"] == "GetPart"] == [200, 206]
    print("Offline hybrid CLI round trip and GetPart passed", len(events))
