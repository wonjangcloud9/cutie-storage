"""Optional real restic backup and restore, isolated from all configured repositories."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from queue_replay import replay, subscribe
import workload_sessions
from local_store import test_certificate
from recovery import server


def digest(directory):
    return {str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in directory.rglob("*") if path.is_file()}


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder).resolve()
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    secret = secrets.token_hex(32)
    (root / "agent").write_text(secret)
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(certificate=str(root / "cert"),
        private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=hybrid or workload_sessions.enabled, protected_buckets=[], **workload_sessions.bindings([
            dict(name="agent", access_key="agent", role="backup", session_tokens=workload_sessions.enabled, buckets=["archive"],
                 secret_file=str(root / "agent"))]))))
    env = dict(PATH=os.environ["PATH"], HOME=str(root), AWS_DEFAULT_REGION="us-east-1",
               AWS_EC2_METADATA_DISABLED="true", RESTIC_PASSWORD=secrets.token_hex(32))
    source = root / "source"
    source.mkdir()
    (source / "data.bin").write_bytes(os.urandom(20 * 1024**2))
    (source / "문서.txt").write_text("first")
    (source / "empty").touch()
    first = digest(source)
    subprocess.run(["restic", "version"], env=env, check=True)

    def restic(*args):
        url = f"s3:{s3.meta.endpoint_url}/archive/backup"
        return subprocess.check_output(["restic", "--repo", url, "--cacert", root / "cert",
                                        "--no-cache", "--retry-lock", "0s", *args],
                                       cwd=source, env=env, timeout=100, text=True)

    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        workload_sessions.configure(root, s3, env, "AWS_")
        s3.create_bucket(Bucket="archive")
        subscribe(s3, "archive")
        restic("init")
        restic("backup", ".", "--tag", "initial")
        (source / "문서.txt").write_text("second version")
        (source / "empty").unlink()
        (source / "new").write_bytes(os.urandom(8192))
        second = digest(source)
        restic("backup", ".", "--tag", "changed")
        history = json.loads(restic("snapshots", "--json"))
        assert len(history) == 2
        initial = next(item for item in history if item["tags"] == ["initial"])
        changed = next(item for item in history if item["tags"] == ["changed"])
        assert changed["parent"] == initial["id"]
        assert changed["summary"]["data_added"] < 1024**2
    shutil.copytree(root / "db", root / "restored")
    shutil.rmtree(source)
    source.mkdir()
    with (root / "audit").open("ab") as log, server(root / "restored", security=root, error_log=log) as (s3, _):
        workload_sessions.configure(root, s3, env, "AWS_")
        restic("check", "--read-data")
        for tag, expected in [("initial", first), ("changed", second)]:
            restic("restore", "latest", "--tag", tag, "--target", root / tag)
            assert digest(root / tag) == expected
        snapshots = json.loads(restic("snapshots", "--json"))
        obsolete = next(item["id"] for item in snapshots if item["tags"] == ["initial"])
        restic("forget", obsolete, "--prune")
        remaining = json.loads(restic("snapshots", "--json"))
        assert len(remaining) == 1 and remaining[0]["tags"] == ["changed"]
        restic("check", "--read-data")
        restic("restore", "latest", "--target", root / "pruned")
        assert digest(root / "pruned") == second
        notices = replay(s3, "archive")
        assert notices["ObjectRemoved:Delete"] > 0
    workload_sessions.verify(root, "agent")
    print("restic full and incremental snapshots, encrypted restart, complete check and both restores and prune passed")
