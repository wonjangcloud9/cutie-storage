"""Private TLS fixture shared by optional analytics acceptance tests."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import tempfile

import workload_sessions
from local_store import test_certificate
from recovery import server


@contextmanager
def fixture(role):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        users = []
        for name in ("reader", role):
            (root / name).write_text(secrets.token_hex(32))
            users.append(dict(name=name, role=name, access_key=name, session_tokens=workload_sessions.enabled,
                              secret_file=str(root / name), buckets=["reports"]))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"),
            db_key_file=str(root / "key"), hybrid_only=True, protected_buckets=[], **workload_sessions.bindings(users))))
        yield root


@contextmanager
def running(root, folder):
    with (root / "audit").open("ab") as log, server(root / folder, security=root, error_log=log) as (s3, _):
        yield s3


def audit(root):
    return [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
