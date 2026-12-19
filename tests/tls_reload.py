"""TLS certificate rotation without a restart, and refusal of broken or mismatched pairs."""
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

from local_store import test_certificate
from recovery import release, server, secret

os.environ["CUTIE_TLS_RELOAD_SECONDS"] = "1"


def der(path):
    return ssl.PEM_cert_to_DER_cert(Path(path).read_text())


def insecure():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def served(address):
    host, port = address.split(":")
    with socket.create_connection((host, int(port)), timeout=5) as raw:
        with insecure().wrap_socket(raw, server_hostname="localhost") as tls:
            return tls.getpeercert(binary_form=True)


def wait_for(address, expected, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if served(address) == expected:
            return
        time.sleep(0.2)
    raise AssertionError("the served certificate did not change")


def rotate(root, name):
    """Writes a fresh pair beside the live files, then swaps both in."""
    test_certificate(root / f"{name}.cert", root / f"{name}.key")
    os.replace(root / f"{name}.cert", root / "cert")
    os.replace(root / f"{name}.key", root / "private")
    return der(root / "cert")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[])))
        first = der(root / "cert")

        with (root / "errors").open("w") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            address = s3.meta.endpoint_url.removeprefix("https://")
            assert served(address) == first
            s3.create_bucket(Bucket="rotation")
            s3.put_object(Bucket="rotation", Key="k", Body=b"before")

            host, port = address.split(":")
            kept = http.client.HTTPSConnection(host, int(port), context=insecure(), timeout=5)
            kept.request("GET", "/")
            kept.getresponse().read()

            second = rotate(root, "second")
            assert second != first
            wait_for(address, second)
            kept.request("GET", "/")
            assert kept.getresponse().status == 403, "the open connection kept serving"
            assert kept.sock.getpeercert(binary_form=True) == first
            kept.close()
            print("A rotated certificate was served to new connections; an open one kept its own")

            # A key that does not match the certificate keeps the current pair.
            subprocess.run(["openssl", "genrsa", "-out", root / "other.key", "2048"], check=True,
                           stderr=subprocess.PIPE)
            os.replace(root / "other.key", root / "private")
            time.sleep(3)
            assert served(address) == second
            (root / "cert").write_text("not a certificate\n")
            time.sleep(3)
            assert served(address) == second
            print("A mismatched key and an unreadable certificate kept the current pair")

            third = rotate(root, "third")
            wait_for(address, third)
            s3_verify = __import__("boto3").client(
                "s3", endpoint_url=s3.meta.endpoint_url, verify=str(root / "cert"), region_name="us-east-1",
                aws_access_key_id="test", aws_secret_access_key=secret)
            assert s3_verify.get_object(Bucket="rotation", Key="k")["Body"].read() == b"before"
            print("A valid pair after the failures was picked up, and clients trusting it can read")

        errors = (root / "errors").read_text()
        assert errors.count("TLS certificate reloaded") >= 2, errors
        failures = errors.count("TLS certificate reload failed")
        # One message per distinct broken file state, not one per check.
        assert 2 <= failures <= 4, errors

        # A mismatched pair at startup is refused.
        subprocess.run(["openssl", "genrsa", "-out", root / "private", "2048"], check=True, stderr=subprocess.PIPE)
        env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "db"),
                   CUTIE_SECURITY_FILE=str(root / "profile.json"))
        refused = subprocess.run([release], env=env, capture_output=True, text=True, timeout=30)
        assert refused.returncode != 0, refused
        print("A mismatched key was refused at startup")
