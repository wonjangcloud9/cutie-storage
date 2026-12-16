"""Check opt-in local TLS counters without printing peer-supplied data."""

import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
from unittest.mock import patch
from urllib.parse import urlsplit

from local_store import test_certificate
from recovery import server


def rejected(address, context):
    with socket.create_connection(address, timeout=4) as raw:
        try:
            with context.wrap_socket(raw, server_hostname="untrusted.example"):
                raise AssertionError("unexpected TLS success")
        except ssl.SSLError:
            pass


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "key").chmod(0o600)
    for enabled, hybrid in ((False, False), (True, False), (True, True)):
        (root / "profile.json").write_text(
            json.dumps(
                dict(
                    certificate=str(root / "cert"),
                    private_key=str(root / "private"),
                    db_key_file=str(root / "key"),
                    hybrid_only=hybrid,
                    users=[],
                    protected_buckets=[],
                )
            )
        )
        with patch.dict(os.environ, CUTIE_TLS_DIAGNOSTICS="1" if enabled else "0"):
            with (
                (root / "audit").open("wb") as log,
                server(root / "db", security=root, error_log=log) as (s3, _),
            ):
                endpoint = urlsplit(s3.meta.endpoint_url)
                address = endpoint.hostname, endpoint.port
                legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                legacy.maximum_version = ssl.TLSVersion.TLSv1_2
                for _ in range(3):
                    rejected(address, legacy)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                if hybrid:
                    context.set_ecdh_curve("prime256v1")
                rejected(address, context)
                if not hybrid:
                    assert s3.list_buckets()["Buckets"] == []
        text = (root / "audit").read_text()
        assert "untrusted.example" not in text
        prefix = "TLS handshake failures "
        summaries = [json.loads(line[len(prefix) :]) for line in text.splitlines() if line.startswith(prefix)]
        expected = dict(
            version=3,
            groups=int(hybrid),
            cipher=0,
            peer_certificate_alert=int(not hybrid),
            other=0,
            timeout=0,
        )
        assert summaries == ([expected] if enabled else []), summaries
print("Opt-in TLS counters identified protocol and certificate failures without logging peer text")
