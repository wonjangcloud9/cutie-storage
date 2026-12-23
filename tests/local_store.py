"""Start an isolated release server for HTTP integration tests."""
import base64
from contextlib import contextmanager
import gc
import os
from pathlib import Path
import secrets
import subprocess
from urllib.request import Request

binary = Path(os.environ.get("CUTIE_BIN", "target/release/cutie-storage")).resolve()


def new_client(endpoint, secret):
    import boto3
    from botocore.config import Config

    return boto3.client("s3", region_name="us-east-1", endpoint_url=endpoint,
                        aws_access_key_id="test", aws_secret_access_key=secret,
                        config=Config(signature_version="s3v4", retries={"max_attempts": 0}))


def hang_up(url):
    """Close all SDK clients of a server that is about to stop. It would wait a
    second for each connection that was just in use."""
    from botocore.client import BaseClient

    for item in gc.get_objects():
        if isinstance(item, BaseClient) and item.meta.endpoint_url == url:
            item.close()


@contextmanager
def start(folder, executable=binary, *, secret=None, error_log=None):
    secret = secret or secrets.token_hex(32)
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=folder,
               CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret)
    env.pop("CUTIE_SECURITY_FILE", None)
    # Tests disable SDK retries, so a pause near the keep-alive limit can race the
    # server closing a pooled connection (an HTTP/1.1 property, not a server fault).
    env.setdefault("CUTIE_KEEPALIVE_SECONDS", "600")
    proc = subprocess.Popen([executable], env=env, stdout=subprocess.PIPE, stderr=error_log)
    try:
        address = proc.stdout.readline().decode().split("HTTP ")[1].split()[0]
        client = new_client("http://" + address, secret)
        token = base64.b64encode(f"test:{secret}".encode()).decode()
        console = Request(f"http://{address}/_cutie/", headers={"Authorization": "Basic " + token})
        yield client, proc, console
        hang_up("http://" + address)
    finally:
        proc.terminate()
        proc.wait(timeout=12)


def test_certificate(cert, private, *, domain=None):
    san = f"DNS:{domain},DNS:*.{domain}" if domain else "IP:127.0.0.1"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=" + san,
                    "-keyout", private, "-out", cert], check=True, stderr=subprocess.PIPE)
