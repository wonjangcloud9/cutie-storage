"""Isolated hybrid TLS and SQLCipher server for external SDK tests."""
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import tempfile

from local_store import test_certificate
from recovery import server


@contextmanager
def hybrid_server(runtime, expected_errors, partial_reads=1, prepare=None, verify=None):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cert = root / "cert"
        test_certificate(cert, root / "private")
        (root / "key").write_bytes(secrets.token_bytes(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=True, users=[], protected_buckets=[])))
        if prepare is not None:
            prepare(root)
        log = root / "audit"
        with log.open("wb") as out, server(root / "db", security=root, error_log=out) as (client, _):
            yield client.meta.endpoint_url, cert
        events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
        assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
        assert [e["status"] for e in events if e["status"] >= 400] == expected_errors
        assert sum(e["status"] == 206 and e["request"]["operation"] == "GetObject" for e in events) == partial_reads
        if verify is not None:
            verify(root, events)
        print(runtime, "hybrid SDK passed", len(events), "audit events")
