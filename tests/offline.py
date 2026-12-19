"""Exercise a preloaded Linux image without host ports, registry pulls or real data."""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import time
from contextlib import ExitStack

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials


def docker(*args, data=None, env=None, check=True, timeout=60):
    return subprocess.run(["docker", *args], input=data, env=env, check=check,
                          stdout=subprocess.PIPE, timeout=timeout).stdout


def request(container, creds, method, path, body=b"", headers=None, *, status=200):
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
    if not sep or not head.startswith(f"HTTP/1.1 {status} ".encode()):
        raise RuntimeError(f"{method} {path}: {head[:80]!r}")
    fields = {name.lower(): value.strip() for name, value in
              (line.split(b":", 1) for line in head.split(b"\r\n")[1:])}
    if method == "HEAD":
        return fields
    return result if status == 200 else (fields, result)


def verify_ranges(cid, creds, key, payload, etag):
    # The second request crosses a 256 KiB read boundary.
    digest = hashlib.sha256()
    total = len(payload)
    for start, stop in [(0, 262140), (262140, 262150), (262150, total)]:
        bounds = f"{start}-{stop-1}"
        fields, block = request(cid, creds, "GET", key, headers={
            "If-Match": etag.decode(), "Range": f"bytes={bounds}", "x-amz-checksum-mode": "ENABLED",
        }, status=206)
        if (fields.get(b"content-range") != f"bytes {bounds}/{total}".encode()
                or fields.get(b"etag") != etag or b"x-amz-checksum-sha256" in fields
                or len(block) != stop - start):
            raise RuntimeError("Invalid partial response")
        digest.update(block)
    if digest.digest() != hashlib.sha256(payload).digest():
        raise RuntimeError("Range reassembly failed")
    fields, _ = request(cid, creds, "GET", key, headers={"Range": f"bytes={total}-"}, status=416)
    if fields.get(b"content-range") != f"bytes */{total}".encode():
        raise RuntimeError("Unsatisfied range missing total length")
    print("Offline conditional 206 reassembly, digest and 416 passed")


def encrypted_drill(image, source, primary, standby, flags, env, cleanup, size):
    """Use separate volumes and transfer only an encrypted database through stdin."""
    from pathlib import Path
    import tempfile

    def install(vol, name, payload):
        docker("run", "-i", "--rm", *flags, "-v", f"{vol}:/data", "--entrypoint", "/bin/bash",
               image, "-ec", 'umask 077; set -C; cat > "/data/$1"', "install", name, data=payload)

    def provision(vol, key_name, db_key):
        config = dict(certificate="/data/cert", private_key="/data/private",
                      db_key_file="/data/" + key_name, users=[], protected_buckets=[], hybrid_only=True)
        install(vol, key_name, db_key)
        install(vol, key_name+"-key.json", json.dumps({"db_key_file": config["db_key_file"]}).encode())
        if vol == primary:
            install(vol, key_name+".json", json.dumps(config).encode())

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", root / "private", "-out", root / "cert"],
                       check=True, capture_output=True, timeout=30)
        for name in ("cert", "private"):
            install(primary, name, (root / name).read_bytes())
    dr_key = secrets.token_bytes(32)
    provision(primary, "live", secrets.token_bytes(32))
    provision(primary, "dr", dr_key)
    provision(standby, "dr", dr_key)
    credentials = ["-e", "CUTIE_ACCESS_KEY", "-e", "CUTIE_SECRET_KEY"]
    live = [*flags, *credentials, "-v", f"{primary}:/data", "-e", "CUTIE_SECURITY_FILE=/data/live.json"]
    # No service credentials or network are supplied to the recovery workers.
    worker = ["run", "--rm", *flags, "-v", f"{primary}:/data", "-e", "CUTIE_RECOVERY_RESERVE_MIB=1"]
    estimate = json.loads(docker(*worker, "-v", f"{source}:/source:ro", image,
                                 "--check-recovery", "encrypt", "/source/cutie.db"))
    assert estimate["sufficient"] and estimate["reserve_bytes"] == 1024**2
    convert = [*worker, "-e", "CUTIE_SECURITY_FILE=/data/live-key.json",
               "-v", f"{source}:/source", image]
    docker(*convert, "--encrypt-copy", "/source/cutie.db")
    docker(*convert, "--verify-copy", "/source/cutie.db")
    # Rotate a stopped database using only two recovery profiles. The
    # source volume remains mounted for the independent comparison.
    rotated = [*worker, "-e", "CUTIE_SECURITY_FILE=/data/dr-key.json",
               "-e", "CUTIE_DATA=/data/rotated", image]
    summary, receipt = map(json.loads, docker(*rotated, "--rotate-key", "/data/cutie.db",
                                             "/data/live-key.json").splitlines())
    if not summary["verified"] or summary["verified_bytes"] != size:
        raise RuntimeError("Rotated body verification failed")
    docker(*rotated, "--verify-copy", "/data/cutie.db", "/data/live-key.json")
    data = docker(*worker, "--entrypoint", "/bin/cat", image, "/data/rotated/cutie.db")
    if len(data) != receipt["bytes"] or hashlib.sha256(data).hexdigest() != receipt["snapshot_sha256"]:
        raise RuntimeError("Rotated file receipt mismatch")
    print("Offline database key rotation and ciphertext receipt verified")
    cid = docker("run", "-d", *live, image, env=env).decode().strip()
    cleanup.callback(docker, "rm", "-f", cid)
    ready = docker("exec", cid, "/bin/bash", "-ec",
                   "for i in {1..80}; do if (echo >/dev/tcp/127.0.0.1/9000) "
                   "2>/dev/null; then echo ready; exit; fi; sleep .1; done")
    if ready.strip() != b"ready":
        raise RuntimeError("Encrypted primary unavailable")
    started = time.monotonic()
    export = [*worker, "-e", "CUTIE_SECURITY_FILE=/data/dr-key.json"]
    receipt = docker(*export, "-e", "CUTIE_DATA=/data/g1", image,
                     "--snapshot", "/data/cutie.db", "/data/live-key.json")
    manifest = json.loads(receipt.splitlines()[-1])
    payload = docker("exec", cid, "cat", "/data/g1/cutie.db")
    if hashlib.sha256(payload).hexdigest() != manifest["snapshot_sha256"]:
        raise RuntimeError("Transport checksum mismatch")
    unchanged = docker(*export, "-e", "CUTIE_DATA=/data/g2", image,
                       "--snapshot", "/data/cutie.db", "/data/live-key.json",
                       "/data/g1/cutie.db", manifest["snapshot_sha256"])
    if json.loads(unchanged.splitlines()[-1]) != manifest:
        raise RuntimeError("Idle incremental export rewrote unchanged ciphertext")
    digest = manifest["snapshot_sha256"]
    gap = json.loads(docker("run", "--rm", *flags, "-v", f"{primary}:/data:ro",
                            "-e", "CUTIE_SECURITY_FILE=/data/dr-key.json", "-e", "CUTIE_DATA=/data/g2",
                            image, "--snapshot-gap", "/data/g1/cutie.db", digest, digest))
    assert gap == dict(base_sha256=digest, snapshot_sha256=digest, changes={})
    print("Offline snapshot comparison on a read-only volume passed")
    docker("kill", cid)
    install(standby, "transfer", payload)
    # No source volume, service credentials, TLS private key or original DB key.
    dr = ["run", "--rm", *flags, "-v", f"{standby}:/data", "-e", "CUTIE_DATA=/data/recovered",
          "-e", "CUTIE_SECURITY_FILE=/data/dr-key.json", "-e", "CUTIE_RECOVERY_RESERVE_MIB=1", image]
    result = docker(*dr, "--restore-snapshot", "/data/transfer", manifest["snapshot_sha256"])
    if json.loads(result.splitlines()[-1]) != manifest:
        raise RuntimeError("Standby receipt mismatch")
    check = json.loads(docker(*dr, "--check-all"))
    if not check["verified"] or check["verified_bytes"] != size or check["buckets"] != 1:
        raise RuntimeError("Standby content check failed")
    print(f"Offline full and idle incremental snapshots, transfer, stop and isolated recovery: {time.monotonic()-started:.2f}s")
    # Exercise a sealed volume mounted read-only with the same ephemeral test credentials.
    readonly = docker("run", "-d", *flags, *credentials, "-v", f"{primary}:/data:ro",
                      "-e", "CUTIE_DATA=/data/g2", "-e", "CUTIE_SECURITY_FILE=/data/dr.json",
                      image, "--serve-snapshot", manifest["snapshot_sha256"], env=env).decode().strip()
    cleanup.callback(docker, "rm", "-f", readonly)
    ready = docker("exec", readonly, "/bin/bash", "-ec",
                   "for i in {1..80}; do if (echo >/dev/tcp/127.0.0.1/9000) "
                   "2>/dev/null; then echo ready; exit; fi; sleep .1; done")
    if ready.strip() != b"ready":
        raise RuntimeError("Standby could not open a read-only volume")
    docker("stop", readonly)
    print("Read-only snapshot listener on a read-only volume passed")
    from offline_promotion import drill
    drill(docker, image, flags, credentials, env, cleanup, install, cid, standby, payload,
          manifest["snapshot_sha256"])


def run(image, standby=False):
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image).decode().strip()
    creds = Credentials("offline-test", secrets.token_hex(32))
    env = dict(os.environ, CUTIE_ACCESS_KEY=creds.access_key, CUTIE_SECRET_KEY=creds.secret_key)
    # The image binds 0.0.0.0, and plain HTTP off loopback is opt-in. With
    # --network=none only the container's own loopback can reach the port.
    flags = ["--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges:true", "-e", "CUTIE_INSECURE_HTTP=1"]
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
            verify_ranges(cid, creds, key, payload, head[b"etag"])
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
        restored_server = start(restored)
        verify(restored_server)
        print(f"Restore + health + read: {time.monotonic()-t:.2f}s")
        print(f"Restart and restore passed: SHA256 {digest}")
        request(restored_server, creds, "PUT", "/offline-delivery")
        config = (b"<NotificationConfiguration><QueueConfiguration><Id>linux</Id>"
                  b"<Queue>arn:cutie:sqs:local:000000000000:offline-delivery</Queue>"
                  b"<Event>s3:ObjectCreated:Put</Event></QueueConfiguration></NotificationConfiguration>")
        request(restored_server, creds, "PUT", "/offline-check?notification", config)
        request(restored_server, creds, "PUT", "/offline-check/message", b"123456789",
                {"x-amz-checksum-crc64nvme": "rosUhgp5mIg="})
        docker("kill", restored_server)
        reboot = start(restored)
        head = request(reboot, creds, "HEAD", "/offline-check/message", headers={"x-amz-checksum-mode": "ENABLED"})
        assert head[b"x-amz-checksum-crc64nvme"] == b"rosUhgp5mIg="
        listing = request(reboot, creds, "GET", "/offline-delivery?list-type=2")
        names = re.findall(rb"<Key>(events/[0-9A-F]{16}-[0-9a-f]{32}\.json)</Key>", listing)
        if len(names) != 2:
            raise RuntimeError("Test and creation messages did not survive restart")
        event = json.loads(request(reboot, creds, "GET", "/offline-delivery/" + names[1].decode()))
        if event["Records"][0]["s3"]["object"]["key"] != "message":
            raise RuntimeError("Offline event body mismatch")
        print("Offline queue test and creation messages survived restart")
        if standby:
            encrypted_drill(image_id, source, volume(), volume(), flags, env, cleanup, len(payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", default="cutie-storage:0.1.0")
    parser.add_argument("--standby", action="store_true", help="also exercise encrypted recovery, requires host openssl")
    options = parser.parse_args()
    run(options.image, options.standby)
