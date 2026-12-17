"""Run the synchronous and asynchronous Java SDK against isolated hybrid-only servers."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

from session_sdk import session_server
from profile_sdk import profiles
from sdk_scope import verify_scope
from batch_hybrid import prepare_batch, verify_batch
from hybrid_server import hybrid_server, verify_directory_session, virtual_server
from recovery import secret, server


def classpath(cp):
    command = ["mvn", "-B", "-q", "-f", "tests/java/pom.xml",
               "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath",
               f"-Dmdep.outputFile={cp}"]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
    if result.returncode and b"status code: 429" in result.stdout:
        # Retry dependency resolution once. Never retry a failed SDK assertion.
        print("Maven rate limit, retrying dependency resolution in 30 seconds", flush=True)
        time.sleep(30)
        subprocess.run([*command, "-U"], check=True, timeout=240)
    elif result.returncode:
        print(result.stdout.decode(errors="replace"))
        result.check_returncode()
    return cp.read_text().strip()


def prepare_writer(root):
    profile = root / "profile.json"
    config = json.loads(profile.read_text())
    path = root / "writer"
    path.write_text(writer_secret)
    config["users"] = [dict(name="writer", access_key="writer", role="writer",
                            secret_file=str(path), buckets=["java-async"])]
    profile.write_text(json.dumps(config))
    with (root / "setup").open("wb") as log, server(root / "db", security=root, error_log=log) as (client, _):
        client.create_bucket(Bucket="java-async")
        client.put_bucket_versioning(Bucket="java-async", VersioningConfiguration={"Status": "Enabled"})


def check_writer(root, events):
    assert all(event["request"]["actor"] == "writer" for event in events)
    counts = Counter((event["request"]["operation"], event["status"]) for event in events)
    assert counts["UploadPart", 200] == 15, counts
    assert counts["CompleteMultipartUpload", 200] == 2, counts
    assert counts["CompleteMultipartUpload", 412] == 1, counts
    assert counts["AbortMultipartUpload", 204] == 2, counts
    assert counts["DeleteObject", 403] == 1, counts
    assert counts["DeleteObjects", 403] == 1, counts

    # Check the stopped SQLCipher copy with a second SDK and admin credentials.
    expected = [line.split() for line in (root / "digests").read_text().splitlines()]
    assert len(expected) == 2
    restored = shutil.copytree(root / "db", root / "restored")
    bucket = dict(Bucket="java-async")
    with (root / "restore").open("wb") as log, server(restored, security=root, error_log=log) as (client, _):
        history = client.list_object_versions(**bucket)
        assert not history["IsTruncated"] and not history.get("DeleteMarkers")
        assert [v["VersionId"] for v in history["Versions"]] == [expected[1][0], expected[0][0]]
        assert history["Versions"][0]["IsLatest"]
        assert not client.list_multipart_uploads(**bucket).get("Uploads")
        for version, wanted in expected:
            obj = client.get_object(**bucket, Key="unknown + length.bin", VersionId=version)
            digest = hashlib.sha256()
            for block in obj["Body"].iter_chunks(1024 * 1024):
                digest.update(block)
            assert digest.hexdigest() == wanted


successes = set()
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    cp = classpath(root / "classpath")
    env = dict(os.environ, AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
               AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    for name in ("AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION", "AWS_PROFILE"):
        env.pop(name, None)
    profiles("Java", classpath=cp)
    for action in ("GetSessionToken", "AssumeRole"):
        with session_server("Java", action) as (endpoint, cert, password):
            trust = root / (action + ".p12")
            subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                            "-storepass", "changeit"], check=True, timeout=15)
            subprocess.run(["java", "-Djavax.net.ssl.trustStore=" + str(trust),
                            "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp,
                            "tests/java/Session.java", endpoint, action], input=password, env=env, text=True, check=True, timeout=90)
    writer_secret = secrets.token_hex(32)

    def verify_main(root, events):
        verify_directory_session(events)
        verify_batch(root, events, "SHA256", "SHA256")

    for name, credential, options in [
        ("Hybrid", secret, dict(expected_errors=[404, 404, 403, 403, 403, 404, 404, 403, 400, 416, 403, 403, 403], partial_reads=2, prepare=prepare_batch,
                                verify=verify_main)),
        ("AsyncHybrid", writer_secret, dict(expected_errors=[412, 403, 403], partial_reads=10,
                                            prepare=prepare_writer, verify=check_writer)),
    ]:
        streamed = name == "Hybrid" and os.getenv("CUTIE_STREAMED_SDK") == "1"
        with hybrid_server("Java " + name, successes=successes, streamed=streamed, **options) as (endpoint, cert):
            trust = root / (name + ".p12")
            subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                            "-storepass", "changeit"], check=True, timeout=15)
            subprocess.run(["java", "-Djavax.net.ssl.trustStore=" + str(trust),
                            "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp,
                            f"tests/java/{name}.java", endpoint, cert.parent / "digests", *(["streamed"] if streamed else [])],
                           input=credential + "\n", env=env, text=True, check=True, timeout=90)

    with virtual_server("Java", successes) as (endpoint, cert):
        trust = root / "virtual.p12"
        hosts = root / "hosts"
        # No entry for the path-style host. Java must resolve the bucket subdomain.
        hosts.write_text("127.0.0.1 java-hybrid.s3.cutie.test reports.s3.cutie.test restore-sdk.s3.cutie.test legacy-sdk.s3.cutie.test\n")
        subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                        "-storepass", "changeit"], check=True, timeout=15)
        subprocess.run(["java", "-Djdk.net.hosts.file=" + str(hosts),
                        "-Djavax.net.ssl.trustStore=" + str(trust),
                        "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp,
                        "tests/java/Hybrid.java", endpoint, cert.parent / "digests", "virtual"],
                       input=secret + "\n", env=env, text=True, check=True, timeout=90)

    def scope_command(endpoint, cert):
        trust = cert.parent / "scope.p12"
        subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                        "-storepass", "changeit"], check=True, timeout=15)
        return ["java", "-Djavax.net.ssl.trustStore=" + str(trust),
                "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp,
                "tests/java/Scope.java", endpoint], dict(env, AWS_MAX_ATTEMPTS="1")

    verify_scope("Java", successes, scope_command)
