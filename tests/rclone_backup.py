"""Optional offline rclone test with default S3 transfer thresholds and fresh credentials."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import workload_sessions
from local_store import test_certificate
from recovery import secret, server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("--mib", type=int, choices=(40, 199, 200, 201), default=40)
parser.add_argument("--parallel", action="store_true", help="four direct uploads or concurrent 40 MiB parts")
args = parser.parse_args()
exe = args.binary.resolve(strict=True)
remote = "cutie:archive"


def run(*command):
    start = time.monotonic()
    result = subprocess.run(
        [exe, "--config", root / "config", "--ca-cert", root / "cert",
         "--low-level-retries", "1", "--retries", "1", *command],
        env=env, capture_output=True, timeout=90,
    )
    print(command[0], round(time.monotonic() - start, 2), "s", flush=True)
    if result.returncode:
        raise RuntimeError(f"rclone {command[0]} exited with {result.returncode}")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    if workload_sessions.enabled:
        (root / "agent").write_text(os.urandom(32).hex())
        users.append(dict(name="agent", access_key="agent", secret_file=str(root / "agent"),
                          role="backup", buckets=["archive"], session_tokens=True))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=True, **workload_sessions.bindings(users), protected_buckets=[])))
    src = root / "source"
    src.mkdir()
    (src / "note 한글+.txt").touch()
    (src / "small.txt").write_bytes(b"small")
    with (src / "parts.bin").open("wb") as output:
        for _ in range(args.mib):
            output.write(os.urandom(1024**2))
    if args.parallel and args.mib < 200:
        for i in range(3):
            with (src / f"more-{i}.bin").open("wb") as out:
                for _ in range(40):
                    out.write(os.urandom(1024**2))
    expected = {p.name: digest(p) for p in src.iterdir()}
    env = dict(HOME=folder, PATH=os.environ["PATH"], RCLONE_CONFIG_CUTIE_TYPE="s3",
               RCLONE_CONFIG_CUTIE_PROVIDER="Other", RCLONE_CONFIG_CUTIE_REGION="us-east-1",
               RCLONE_CONFIG_CUTIE_ACCESS_KEY_ID="test", RCLONE_CONFIG_CUTIE_SECRET_ACCESS_KEY=secret)
    with (root / "audit").open("wb") as log:
        os.environ["CUTIE_PUT_MIB"] = "200"
        if args.parallel:
            os.environ.update(CUTIE_LARGE_WRITES="4", CUTIE_RESERVE_MIB="128", CUTIE_PART_MIB="40")
            env.update(RCLONE_CONFIG_CUTIE_CHUNK_SIZE="40Mi", RCLONE_CONFIG_CUTIE_UPLOAD_CONCURRENCY="4")
        with server(root / "db", security=root, error_log=log) as (client, _):
            if workload_sessions.enabled:
                workload_sessions.configure(root, client, env, "RCLONE_CONFIG_CUTIE_")
            env["RCLONE_CONFIG_CUTIE_ENDPOINT"] = client.meta.endpoint_url
            if workload_sessions.enabled:
                client.create_bucket(Bucket="archive")
            else:
                run("mkdir", remote)
            run("copy", src, remote)
            run("check", src, remote, "--download")
            run("copyto", remote + "/parts.bin", remote + "/copy.bin")
            with closing(client.get_object(Bucket="archive", Key="copy.bin")["Body"]) as body:
                sha = hashlib.sha256()
                for chunk in body.iter_chunks(1024**2):
                    sha.update(chunk)
                assert sha.digest() == expected["parts.bin"]
            run("deletefile", remote + "/copy.bin")
            run("sync", src, remote)
        del os.environ["CUTIE_PUT_MIB"]
        if args.parallel:
            for name in ("CUTIE_LARGE_WRITES", "CUTIE_RESERVE_MIB", "CUTIE_PART_MIB"):
                del os.environ[name]
        with server(root / "db", security=root, error_log=log) as (client, _):
            if workload_sessions.enabled:
                workload_sessions.configure(root, client, env, "RCLONE_CONFIG_CUTIE_")
            env["RCLONE_CONFIG_CUTIE_ENDPOINT"] = client.meta.endpoint_url
            run("copy", remote, root / "restore")
            assert {p.name: digest(p) for p in (root / "restore").iterdir()} == expected
            # A scoped backup identity may delete objects but cannot remove its bucket.
            run("delete" if workload_sessions.enabled else "purge", remote)
    workload_sessions.verify(root, "agent")
    rows = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert rows and all(row["tls_group"] == "X25519MLKEM768" for row in rows)
    ok = [row["request"]["operation"] for row in rows if row["status"] == 200]
    assert ok.count("CopyObject") == 1
    assert ("CompleteMultipartUpload" in ok) == (args.mib >= 200)
    assert ok.count("PutObject") == (2 if args.mib >= 200 else len(expected))
    if args.parallel:
        assert not any(row["status"] == 503 for row in rows)
        assert ok.count("UploadPart") == ((args.mib + 39) // 40 if args.mib >= 200 else 0)
        print("Parallel rclone, no throttling,", ok.count("UploadPart"), "parts,", ok.count("PutObject"), "PUTs")
    print(f"Verified {args.mib} MiB, server copy, cold restore and {len(rows)} hybrid requests")
