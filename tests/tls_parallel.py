"""Verify concurrent hybrid-only SDK reads without relying on SDK retries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import ssl
import tempfile
import threading

from local_store import test_certificate
from recovery import server, tls_workers


def exercise(count):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        key = root / "key"
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"),
            db_key_file=str(key), hybrid_only=True, users=[], protected_buckets=[])))
        audit = root / "audit"
        with audit.open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
            obj = dict(Bucket="reports", Key="document")
            admin.create_bucket(Bucket=obj["Bucket"])
            admin.put_object(**obj, Body=b"parallel")
            clients = tls_workers(stack, admin, root, 8)
            ready = threading.Barrier(len(clients), timeout=10)

            def read(client):
                ready.wait()
                for _ in range(count):
                    result = client.get_object(**obj)
                    assert result["ResponseMetadata"]["RetryAttempts"] == 0
                    assert result["Body"].read() == b"parallel"

            with ThreadPoolExecutor(len(clients)) as pool:
                list(pool.map(read, clients))
        events = [json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")]
        reads = [e for e in events if e.get("event") == "s3" and e["request"]["operation"] == "GetObject"]
        assert len(reads) == count * len(clients), len(reads)
        assert all(e["status"] == 200 and e["tls_group"] == "X25519MLKEM768" for e in reads)
        print(f"Verified {len(reads)} parallel hybrid GETs with independent SDK sessions")


if __name__ == "__main__":
    if os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1" or ssl.OPENSSL_VERSION_INFO >= (3, 5):
        exercise(100)
    else:
        print("Parallel hybrid GETs skipped on older OpenSSL")
