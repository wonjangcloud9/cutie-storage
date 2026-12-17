"""Isolated hybrid TLS and SQLCipher server for external SDK tests."""

from contextlib import contextmanager
import json
import os
from unittest.mock import patch
from pathlib import Path
import secrets
import tempfile

from local_store import test_certificate
from recovery import server


@contextmanager
def hybrid_server(runtime, expected_errors, partial_reads=1, prepare=None, verify=None, domain=None, successes=None, streamed=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cert = root / "cert"
        test_certificate(cert, root / "private", domain=domain)
        (root / "key").write_bytes(secrets.token_bytes(32))
        (root / "profile.json").write_text(
            json.dumps(
                dict(
                    certificate=str(cert),
                    private_key=str(root / "private"),
                    db_key_file=str(root / "key"),
                    hybrid_only=True,
                    users=[],
                    protected_buckets=[],
                )
            )
        )
        if prepare is not None:
            prepare(root)
        log = root / "audit"
        env = {"CUTIE_S3_DOMAIN": domain, "CUTIE_INVENTORY_BUCKET": "reports"} if domain else {}
        env["CUTIE_SEAL_PARTS"] = "1"
        if streamed:
            env.update(CUTIE_PUT_MIB="33", CUTIE_PART_MIB="33")
            runtime += " 33 MiB"
        with (
            patch.dict(os.environ, env),
            log.open("wb") as out,
            server(root / "db", security=root, error_log=out) as (client, _),
        ):
            yield client.meta.endpoint_url.replace("127.0.0.1", domain or "127.0.0.1"), cert
        events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
        # Deleting a fast, local-only rule can race the background snapshot.
        analysis = [e for e in events if (e.get("request") or {}).get("operation") == "AnalyticsDelivery"]
        assert all(e["peer"] is None and e["request"]["actor"] == "analytics"
                   and e["status"] in (200, 409) for e in analysis)
        events = [e for e in events if e not in analysis]
        jobs = [e for e in events if e["request"]["operation"] == "InventoryDelivery"]
        if domain:
            assert len(jobs) == 1 and jobs[0]["status"] == 200 and jobs[0]["peer"] is None
            events = [e for e in events if e not in jobs]
        assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
        failures = [(e["request"]["operation"], e["status"]) for e in events if e["status"] >= 400]
        assert [status for _, status in failures] == expected_errors, (runtime, failures)
        assert (
            sum(e["status"] == 206 and e["request"]["operation"] == "GetObject" for e in events)
            == partial_reads
        )
        if verify is not None:
            verify(root, events)
        if successes is not None:
            successes.update(e["request"]["operation"] for e in events
                             if 200 <= e["status"] < 300 and not (e.get("result") or {}).get("delete_errors"))
        print(runtime, "hybrid SDK passed", len(events), "audit events")


@contextmanager
def virtual_server(runtime, successes=None):
    with hybrid_server(
        runtime + " virtual", expected_errors=[403] + [404] * 6, partial_reads=0,
        domain="s3.cutie.test", successes=successes
    ) as (endpoint, cert):
        yield endpoint, cert
        rows = [
            json.loads(line)
            for line in (cert.parent / "audit").read_text().splitlines()
            if line.startswith("{")
        ]
        assert [r["status"] for r in rows if r["request"]["operation"] == "GetPart"] == [200, 403, 404, 206]
        for kind in ("MetricsConfiguration", "AnalyticsConfiguration", "Website"):
            sequence = [
                (r["request"]["operation"], r["status"]) for r in rows
                if "Bucket" + kind in r["request"]["operation"]
            ]
            listing = [] if kind == "Website" else [(f"ListBucket{kind}s", 200)]
            assert sequence == [
                (f"PutBucket{kind}", 200),
                (f"GetBucket{kind}", 200),
                *listing,
                (f"DeleteBucket{kind}", 204),
                (f"GetBucket{kind}", 404),
            ], sequence
