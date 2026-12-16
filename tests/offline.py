"""Exercise a preloaded Linux image without host ports, registry pulls or real data."""
import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import time
from contextlib import ExitStack

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials


def docker(*args, data=None, env=None, check=True):
    return subprocess.run(["docker", *args], input=data, env=env, check=check,
                          stdout=subprocess.PIPE, timeout=60).stdout


def request(container, creds, method, path, body=b"", headers=None):
    host = "127.0.0.1:9000"
    req = AWSRequest(method=method, url=f"http://{host}{path}", data=body,
                     headers={"Host": host, "Content-Length": str(len(body)), **(headers or {})})
    S3SigV4Auth(creds, "s3", "us-east-1").add_auth(req)
    headers = "".join(f"{k}: {v}\r\n" for k, v in req.headers.items())
    packet = f"{method} {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n".encode() + body
    # Only loopback exists. Relay raw bytes through stdin, never through shell arguments.
    reply = docker("exec", "-i", container, "/bin/bash", "-ec",
                   "exec 3<>/dev/tcp/127.0.0.1/9000; cat >&3; cat <&3", data=packet)
    head, sep, result = reply.partition(b"\r\n\r\n")
    if not sep or not head.startswith(b"HTTP/1.1 200 "):
        raise RuntimeError(f"{method} {path}: {head[:80]!r}")
    if method == "HEAD":
        return {name.lower(): value.strip() for name, value in
                (line.split(b":", 1) for line in head.split(b"\r\n")[1:])}
    return result


def run(image):
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image).decode().strip()
    creds = Credentials("offline-test", secrets.token_hex(32))
    env = dict(os.environ, CUTIE_ACCESS_KEY=creds.access_key, CUTIE_SECRET_KEY=creds.secret_key)
    flags = ["--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges:true"]
    payload = secrets.token_bytes(1024 * 1024)
    digest = hashlib.sha256(payload).hexdigest()
    checksum = base64.b64encode(bytes.fromhex(digest))
    key = "/offline-check/sample.bin"
    with ExitStack() as cleanup:
        def volume():
            # Docker generates a fresh volume name. No existing volume is accepted.
            name = docker("volume", "create").decode().strip()
            cleanup.callback(docker, "volume", "rm", name)
            return name

        def start(vol):
            cid = docker("run", "-d", *flags, "-v", f"{vol}:/data",
                         "-e", "CUTIE_ACCESS_KEY", "-e", "CUTIE_SECRET_KEY",
                         image_id, env=env).decode().strip()
            cleanup.callback(docker, "rm", "-f", cid)
            ready = docker("exec", cid, "/bin/bash", "-ec",
                           "for i in {1..50}; do if (echo >/dev/tcp/127.0.0.1/9000) "
                           "2>/dev/null; then echo ready; exit; fi; sleep .1; done")
            if ready.strip() != b"ready" or request(cid, creds, "GET", "/_health") != b"ok":
                raise RuntimeError("Server did not become ready")
            return cid

        def verify(cid):
            head = request(cid, creds, "HEAD", key, headers={"x-amz-checksum-mode": "ENABLED"})
            if head.get(b"x-amz-checksum-sha256") != checksum:
                raise RuntimeError("Stored SHA256 missing or changed")
            actual = request(cid, creds, "GET", key)
            if hashlib.sha256(actual).hexdigest() != digest:
                raise RuntimeError("Payload changed")

        source, restored = volume(), volume()
        t = time.monotonic()
        first = start(source)
        print(f"Startup + health: {time.monotonic()-t:.2f}s")
        request(first, creds, "PUT", "/offline-check")
        request(first, creds, "PUT", key, payload, {"x-amz-checksum-sha256": checksum.decode()})
        docker("kill", first)
        second = start(source)
        verify(second)
        t = time.monotonic()
        docker("stop", second)
        code = docker("inspect", "--format", "{{.State.ExitCode}}", second).strip()
        if code != b"0":
            raise RuntimeError(f"Unclean shutdown before backup: {code!r}")
        print(f"Clean shutdown: {time.monotonic()-t:.2f}s")
        # Cold backup only. Include SQLite sidecars, with the original volume read-only.
        backup = docker("run", "--rm", *flags, "-v", f"{source}:/data:ro",
                        "--entrypoint", "tar", image_id, "-C", "/data", "-cf", "-", ".")
        t = time.monotonic()
        docker("run", "--rm", "-i", *flags, "-v", f"{restored}:/data",
               "--entrypoint", "tar", image_id, "-C", "/data", "-xf", "-", data=backup)
        # Both disposable volumes are stopped. Read-only SQLite connections can
        # still need to create WAL coordination files beside the databases.
        verify_flags = ["run", "--rm", *flags, "-v", f"{restored}:/data",
                        "-e", "CUTIE_ACCESS_KEY", "-e", "CUTIE_SECRET_KEY"]
        comparison = docker(*verify_flags, "-v", f"{source}:/source", image_id,
                            "--verify-copy", "/source/cutie.db", env=env)
        if comparison.strip() != b"Logical copy verified":
            raise RuntimeError("Restored volume differs from source")
        report = json.loads(docker(*verify_flags, image_id, "--check-all", env=env))
        if report != dict(verified=True, buckets=1, failed_buckets=0,
                          verified_bytes=len(payload), pending_uploads=0):
            raise RuntimeError("Restored body verification failed")
        print("Offline comparison and full volume body scan passed")
        verify(start(restored))
        print(f"Restore + health + read: {time.monotonic()-t:.2f}s")
        print(f"Restart and restore passed: SHA256 {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", default="cutie-storage:0.1.0")
    run(parser.parse_args().image)
