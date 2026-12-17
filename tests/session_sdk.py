"""Run a stock STS and S3 client under a single disposable issuer."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from local_store import test_certificate
from recovery import server


@contextmanager
def session_server(runtime, action):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        password = secrets.token_hex(32)
        (root / "issuer").write_text(password)
        profile = dict(certificate=str(root / "cert"), private_key=str(root / "private"),
                       db_key_file=str(root / "key"), hybrid_only=True, bucket_owner_id="123456789012",
                       users=[dict(name="worker", access_key="issuer", secret_file=str(root / "issuer"),
                                   role="writer", buckets=["archive"], session_tokens=True)], protected_buckets=[])
        actor = "worker"
        if action == "AssumeRole":
            actor = "assumed-role/123456789012/Archive/worker"
            profile["users"][0].update(role="issuer", buckets=[], session_tokens=False)
            profile["assume_roles"] = [dict(name="Archive", role="writer", buckets=["archive"],
                                             trusted_access_keys=["issuer"], external_id="team+one:local/1")]
        (root / "profile.json").write_text(json.dumps(profile))
        with (root / "audit").open("wb") as log, server(root / "data", security=root, error_log=log) as (admin, _):
            admin.create_bucket(Bucket="archive")
            admin.create_bucket(Bucket="outside")
            yield admin.meta.endpoint_url, root / "cert", password
            stored = admin.get_object(Bucket="archive", Key="issued")
            assert stored["Body"].read() == b"temporary"
            assert stored["Metadata"] == {"session": "worker"}
            assert admin.get_object_tagging(Bucket="archive", Key="issued")["TagSet"] == [
                {"Key": "unit", "Value": "issued"}
            ]
        raw = (root / "audit").read_text()
        assert password not in raw and "team+one" not in raw and "client+job" not in raw
        events = [json.loads(line) for line in raw.splitlines() if line.startswith("{")]
        assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
        scoped = [e for e in events if (e["request"] or {}).get("actor") in ("worker", actor)]
        observed = [(e["request"]["operation"], e["status"]) for e in scoped]
        if action == "AssumeRole":
            assert observed.pop(0) == ("AssumeRole", 403)
            scoped.pop(0)
        assert observed == [(action, 200), ("GetCallerIdentity", 200),
                            ("PutObject", 200), ("PutObject", 200), ("PutObject", 400),
                            ("GetObject", 200), ("GetObject", 200), ("GetObject", 403)], observed
        assert all(e["request"]["actor"] == actor for e in scoped[1:])
        actors = [e["request"]["access_key_sha256"] for e in scoped]
        assert len(set(actors[1:])) == 1 and actors[0] != actors[1]
        assert scoped[0]["result"]["issued_access_key_sha256"] == actors[1]
        assert 898 <= scoped[0]["result"]["expires_at_unix"] - scoped[0]["time"] <= 900
        print(runtime, action, "issuance, temporary identity, S3 read/write, presigned PUT/GET, digest refusal, bucket denial and hybrid audit passed")


if __name__ == "__main__":
    for action in ("GetSessionToken", "AssumeRole"):
        with session_server("JavaScript", action) as (endpoint, cert, password):
            subprocess.run(["node", "tests/js/session.mjs", endpoint, action], check=True, timeout=40,
                           input=password, text=True, env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert)))
