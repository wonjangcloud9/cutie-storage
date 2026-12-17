"""Use the unmodified CLI with account-prefixed DNS via a loopback TLS tunnel."""

import json
import os
import select
import socket
import socketserver
import subprocess
import threading


def control_cli(root, domain, port, owner, secret):
    class Tunnel(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            method, host, _ = self.rfile.readline(1024).split()
            if method != b"CONNECT" or host != f"{owner}.{domain}:{port}".encode():
                return
            for _ in range(32):
                if self.rfile.readline(8192) == b"\r\n":
                    break
            else:
                return
            with socket.create_connection(("127.0.0.1", port), timeout=10) as upstream:
                self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
                peers = {self.request: upstream, upstream: self.request}
                while ready := select.select(list(peers), [], [], 10)[0]:
                    for peer in ready:
                        data = peer.recv(65536)
                        if not data:
                            return
                        peers[peer].sendall(data)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Tunnel) as local:
        proxy = f"http://127.0.0.1:{local.server_address[1]}"
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("AWS_") and not k.lower().endswith("_proxy")
        }
        env.update(
            HTTPS_PROXY=proxy,
            https_proxy=proxy,
            AWS_CONFIG_FILE=os.devnull,
            AWS_SHARED_CREDENTIALS_FILE=os.devnull,
            AWS_EC2_METADATA_DISABLED="true",
            AWS_ACCESS_KEY_ID="test",
            AWS_SECRET_ACCESS_KEY=secret,
            AWS_MAX_ATTEMPTS="1",
            AWS_PAGER="",
        )

        def call(cmd, *args):
            return subprocess.check_output(
                [
                    "aws",
                    "--region",
                    "us-east-1",
                    "--endpoint-url",
                    f"https://{domain}:{port}",
                    "--ca-bundle",
                    root / "cert",
                    "s3control",
                    cmd,
                    "--account-id",
                    owner,
                    "--resource-arn",
                    "arn:aws:s3:::archive",
                    *args,
                ],
                env=env,
                timeout=15,
            )

        thread = threading.Thread(target=local.serve_forever, daemon=True)
        thread.start()
        try:
            call(
                "tag-resource",
                "--tags",
                "Key=zone,Value=local",
                "Key=dept,Value=archive",
            )
            tags = json.loads(call("list-tags-for-resource"))["Tags"]
            assert {item["Key"]: item["Value"] for item in tags} == {
                "zone": "local",
                "dept": "archive",
            }
            call("untag-resource", "--tag-keys", "zone", "dept")
        finally:
            local.shutdown()
            thread.join()
        print("AWS CLI control tag merge, list and removal passed")
