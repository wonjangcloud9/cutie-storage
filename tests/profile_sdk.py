"""Run local AWS profiles twice, with a fresh role after a low-space restart."""

import json
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from local_store import test_certificate

from recovery import server

ARN = "arn:aws:iam::123456789012:role/Archive"
EXTERNAL = "team+one:local/1"


def profiles(runtime, *, executable=None, classpath=None):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        cert = root / "cert"
        test_certificate(cert, root / "private")
        (root / "key").write_bytes(os.urandom(32))
        password = secrets.token_hex(32)
        issuer = root / "issuer"
        tenant = root / "external"
        shared = root / "credentials"
        config = root / "config"
        for path, content in [
            (issuer, password),
            (tenant, EXTERNAL),
            (
                shared,
                f"[source]\naws_access_key_id = issuer\naws_secret_access_key = {password}\n",
            ),
            (config, ""),
        ]:
            path.touch(mode=0o600)
            path.write_text(content)
        (root / "profile.json").write_text(
            json.dumps(
                {
                    "certificate": str(cert),
                    "private_key": str(root / "private"),
                    "db_key_file": str(root / "key"),
                    "hybrid_only": True,
                    "bucket_owner_id": "123456789012",
                    "protected_buckets": [],
                    "users": [
                        {
                            "name": "worker",
                            "access_key": "issuer",
                            "secret_file": str(issuer),
                            "role": "issuer",
                            "buckets": [],
                        }
                    ],
                    "assume_roles": [
                        {
                            "name": "Archive",
                            "role": "writer",
                            "buckets": ["archive"],
                            "trusted_access_keys": ["issuer"],
                            "external_id": EXTERNAL,
                        }
                    ],
                }
            )
        )
        env = {
            "HOME": folder,
            "PATH": os.environ["PATH"],
            "AWS_CONFIG_FILE": str(config),
            "AWS_SHARED_CREDENTIALS_FILE": str(shared),
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_REGION": "us-east-1",
            "AWS_MAX_ATTEMPTS": "1",
            "AWS_RETRY_MODE": "standard",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "127.0.0.1,localhost",
        }
        if runtime == "Java":
            trust = root / "local.p12"
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n")
            subprocess.run(
                [
                    "keytool",
                    "-importcert",
                    "-noprompt",
                    "-file",
                    cert,
                    "-keystore",
                    trust,
                    "-storepass",
                    "changeit",
                ],
                check=True,
                timeout=20,
            )
            subprocess.run(
                ["javac", "-d", root, "-cp", classpath, "tests/java/Profile.java"],
                check=True,
                timeout=45,
            )
        fingerprints = set()
        for mode in ("original", "blocked"):
            logfile = root / mode
            reserve = "1" if mode == "original" else str((2**64 - 1) // (1024 * 1024))
            with (
                patch.dict(os.environ, CUTIE_RESERVE_MIB=reserve),
                logfile.open("wb") as log,
                server(root / "data", security=root, error_log=log) as (admin, _),
            ):
                if mode == "original":
                    admin.create_bucket(
                        Bucket="archive", ObjectLockEnabledForBucket=True
                    )
                    admin.create_bucket(Bucket="outside")
                url = admin.meta.endpoint_url
                env.update(AWS_ENDPOINT_URL_STS=url, AWS_ENDPOINT_URL_S3=url)
                process = [
                    sys.executable,
                    str(Path("tools/session_credentials.py").resolve()),
                    "--endpoint",
                    url,
                    "--ca-file",
                    str(cert),
                    "--access-key",
                    "issuer",
                    "--secret-file",
                    str(issuer),
                    "--role-arn",
                    ARN,
                    "--external-id-file",
                    str(tenant),
                    "--role-session-name",
                    "provider-test",
                ]
                config.write_text(f"""[profile native]
region = us-east-1
role_arn = {ARN}
role_session_name = provider-test
external_id = {EXTERNAL}
source_profile = source
[profile process]
region = us-east-1
credential_process = {shlex.join(process)}
""")
                for profile in ("native", "process"):
                    env["AWS_PROFILE"] = profile
                    if runtime == "JavaScript":
                        env["NODE_EXTRA_CA_CERTS"] = str(cert)
                        call = ["node", "tests/js/profile.mjs", profile, mode]
                    elif runtime == "Go":
                        call = [executable, url, cert, "profile", profile, mode]
                    elif runtime == "Java":
                        call = [
                            "java",
                            "-Djdk.net.hosts.file=" + str(hosts),
                            "-Djavax.net.ssl.trustStore=" + str(trust),
                            "-Djavax.net.ssl.trustStorePassword=changeit",
                            "-cp",
                            str(root) + os.pathsep + classpath,
                            "Profile",
                            profile,
                            mode,
                        ]
                    else:
                        raise ValueError(runtime)
                    subprocess.run(
                        call, env=env, stdin=subprocess.DEVNULL, timeout=60, check=True
                    )
                    versions = admin.list_object_versions(
                        Bucket="archive", Prefix=profile
                    )["Versions"]
                    assert len(versions) == 1 and versions[0]["Key"] == profile
            raw = logfile.read_text()
            assert (
                password not in raw
                and EXTERNAL not in raw
                and "provider-test" not in raw
            )
            events = [
                json.loads(line) for line in raw.splitlines() if line.startswith("{")
            ]
            assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
            scoped = [e for e in events if e["request"]["actor"] != "admin"]
            assert [(e["request"]["operation"], e["status"]) for e in scoped] == [
                ("AssumeRole", 200),
                ("PutObject", 200 if mode == "original" else 503),
                ("GetObject", 200),
                ("GetObject", 403),
            ] * 2
            for offset in (0, 4):
                fp = scoped[offset]["result"]["issued_access_key_sha256"]
                assert fp not in fingerprints
                fingerprints.add(fp)
                for e in scoped[offset + 1 : offset + 4]:
                    assert (
                        e["request"]["actor"]
                        == "assumed-role/123456789012/Archive/worker"
                    )
                    assert e["request"]["access_key_sha256"] == fp
        print(
            runtime,
            "source_profile and credential_process passed hybrid role reissue, 503 preservation and 403 scope",
        )


if __name__ == "__main__":
    profiles("JavaScript")
