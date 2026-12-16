"""Run the synchronous Java SDK against an isolated hybrid-only server."""
import os
from pathlib import Path
import subprocess
import tempfile

from hybrid_server import hybrid_server
from recovery import secret

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    cp = root / "classpath"
    subprocess.run(["mvn", "-B", "-q", "-f", "tests/java/pom.xml",
                    "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath",
                    f"-Dmdep.outputFile={cp}"], check=True, timeout=240)
    env = dict(os.environ, AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
               AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    for name in ("AWS_REQUEST_CHECKSUM_CALCULATION", "AWS_RESPONSE_CHECKSUM_VALIDATION", "AWS_PROFILE"):
        env.pop(name, None)
    with hybrid_server("Java", expected_errors=[400]) as (endpoint, cert):
        trust = root / "trust.p12"
        subprocess.run(["keytool", "-importcert", "-noprompt", "-file", cert, "-keystore", trust,
                        "-storepass", "changeit"], check=True, timeout=15)
        subprocess.run(["java", "-Djavax.net.ssl.trustStore=" + str(trust),
                        "-Djavax.net.ssl.trustStorePassword=changeit", "-cp", cp.read_text().strip(),
                        "tests/java/Hybrid.java", endpoint],
                       input=secret + "\n", env=env, text=True, check=True, timeout=90)
