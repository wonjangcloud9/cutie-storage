"""Run the synchronous Java SDK against an isolated hybrid-only server."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from local_store import test_certificate
from recovery import secret, server

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    cp = root / "classpath"
    subprocess.run(["mvn", "-B", "-q", "-f", "tests/java/pom.xml",
                    "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath",
                    f"-Dmdep.outputFile={cp}"], check=True, timeout=240)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    trust = root / "trust.p12"
    subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                    "-storepass", "changeit"], check=True, timeout=15)
    (root / "key").write_bytes(secrets.token_bytes(32))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=True, users=[], protected_buckets=[])))
    log = root / "audit"
    env = dict(os.environ, AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
               AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    for name in ("AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION", "AWS_PROFILE"):
        env.pop(name, None)
    with log.open("wb") as out, server(root / "db", security=root, error_log=out) as (client, _):
        subprocess.run(["java", "-Djavax.net.ssl.trustStore=" + str(trust),
                        "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp.read_text().strip(),
                        "tests/java/Hybrid.java", client.meta.endpoint_url],
                       input=secret + "\n", env=env, text=True, check=True, timeout=90)
    events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    assert [e["status"] for e in events if e["status"] >= 400] == [400]
    assert sum(e["status"] == 206 for e in events) == 1
    print("Java hybrid SDK passed", len(events), "audit events")
