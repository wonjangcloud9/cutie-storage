"""Build the pinned Go module and run it against a private test server."""
import os
from pathlib import Path
import subprocess
import tempfile

from hybrid_server import hybrid_server
from recovery import secret

with tempfile.TemporaryDirectory() as directory:
    executable = Path(directory) / "go-sdk"
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    subprocess.run(["go", "build", "-mod=readonly", "-o", executable, "."],
                   cwd="tests/go", env=env, check=True, timeout=240)
    with hybrid_server("Go", expected_errors=[400, 412], partial_reads=6) as (endpoint, cert):
        subprocess.run([executable, endpoint, cert], env={"HOME": directory, "AWS_EC2_METADATA_DISABLED": "true"},
                       input=secret, text=True, check=True, timeout=90)
