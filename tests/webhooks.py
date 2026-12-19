"""Webhook relay: ordered at-least-once push of a local queue, retries, signing and restart."""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time

import base64
import re
import ssl
from urllib.request import Request, urlopen

from local_store import binary, new_client

ARN = "arn:cutie:sqs:local:000000000000:"


class Receiver:
    def __init__(self, port=0, tls=None):
        self.got, self.fail, self.lock = [], 0, threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                with outer.lock:
                    if outer.fail:
                        outer.fail -= 1
                        code = 500
                    else:
                        outer.got.append((dict(self.headers), body))
                        code = 204
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.http.server_port}/hook?source=cutie"

    def wait(self, count, seconds=20):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            with self.lock:
                if len(self.got) >= count:
                    return list(self.got)
            time.sleep(0.1)
        raise AssertionError(f"received {len(self.got)} of {count}")


def serve(root, secret, errors, hooks):
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "db"), CUTIE_ACCESS_KEY="test",
               CUTIE_SECRET_KEY=secret, CUTIE_WEBHOOKS_FILE=str(hooks))
    env.pop("CUTIE_SECURITY_FILE", None)
    proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=errors)
    line = proc.stdout.readline().decode()
    if "HTTP " not in line:
        proc.wait(timeout=10)
        raise AssertionError(f"server refused to start: {errors}")
    return proc, new_client("http://" + line.split("HTTP ")[1].split()[0], secret)


def stop(proc):
    proc.terminate()
    proc.wait(timeout=15)


def keys(received):
    return [json.loads(body)["Records"][0]["s3"]["object"]["key"] for _, body in received]


def authority(root):
    """A test CA and a server certificate it signed for 127.0.0.1."""
    run = lambda *a: subprocess.run(["openssl", *map(str, a)], check=True, capture_output=True)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test CA",
        "-keyout", root / "ca.key", "-out", root / "ca.pem")
    run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
        "-keyout", root / "leaf.key", "-out", root / "leaf.csr")
    (root / "leaf.ext").write_text("basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\n")
    run("x509", "-req", "-in", root / "leaf.csr", "-CA", root / "ca.pem", "-CAkey", root / "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", root / "leaf.ext", "-out", root / "leaf.pem")


def refused(root, config, message):
    path = root / "bad.json"
    path.write_text(json.dumps(config))
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "bad"), CUTIE_ACCESS_KEY="test",
               CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_WEBHOOKS_FILE=str(path))
    env.pop("CUTIE_SECURITY_FILE", None)
    result = subprocess.run([binary], env=env, capture_output=True, timeout=10)
    assert result.returncode != 0 and message.encode() in result.stderr, result.stderr


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        refused(root, [{"queue": "events", "url": "http://hooks.example/x"}], "plain http to a remote host")
        refused(root, [{"queue": "events", "url": "https://u:p@hooks.example/x"}], "must not carry credentials")
        refused(root, [{"queue": "events", "url": "http://127.0.0.1/x", "extra": 1}], "unknown field")
        refused(root, [{"queue": "a", "url": "http://127.0.0.1/x"}, {"queue": "a", "url": "http://127.0.0.1/y"}],
                "twice")
        print("Startup refused remote plain http, credentials in the URL, unknown fields and duplicates")

        receiver = Receiver()
        signing, token = secrets.token_hex(32), secrets.token_hex(16)
        (root / "signing").write_text(signing + "\n")
        (root / "token").write_text(token)
        hooks = root / "hooks.json"
        hooks.write_text(json.dumps([{"queue": "events", "url": receiver.url,
                                      "signing_key_file": str(root / "signing"),
                                      "auth_token_file": str(root / "token")}]))
        secret = secrets.token_hex(32)
        errors = root / "errors"
        with errors.open("wb") as log:
            proc, s3 = serve(root, secret, log, hooks)
            try:
                s3.create_bucket(Bucket="photos")
                s3.create_bucket(Bucket="events")
                s3.put_bucket_notification_configuration(Bucket="photos", NotificationConfiguration={
                    "QueueConfigurations": [{"Id": "all", "QueueArn": ARN + "events",
                                             "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"]}]})
                got = receiver.wait(1)
                assert json.loads(got[0][1])["Event"] == "s3:TestEvent"
                for i in range(20):
                    s3.put_object(Bucket="photos", Key=f"p{i:02}.jpg", Body=b"x" * i)
                got = receiver.wait(21)
                assert keys(got[1:]) == [f"p{i:02}.jpg" for i in range(20)], keys(got[1:])
                headers, body = got[5]
                assert headers["Authorization"] == "Bearer " + token
                expected = hmac.new(signing.encode(), body, hashlib.sha256).hexdigest()
                assert headers["X-Cutie-Signature"] == "sha256=" + expected
                assert headers["X-Cutie-Event-Key"].startswith("events/")
                assert len({h["X-Cutie-Event-Key"] for h, _ in got}) == 21
                deadline = time.monotonic() + 10
                while s3.list_objects_v2(Bucket="events").get("KeyCount") and time.monotonic() < deadline:
                    time.sleep(0.2)
                assert s3.list_objects_v2(Bucket="events")["KeyCount"] == 0
                print("21 events arrived in order, signed and authorized, and left the queue")

                # A failing receiver: retried with backoff, order kept, nothing lost.
                receiver.fail = 3
                s3.delete_object(Bucket="photos", Key="p00.jpg")
                s3.put_object(Bucket="photos", Key="after.jpg", Body=b"y")
                got = receiver.wait(23, seconds=30)
                assert keys(got[21:]) == ["p00.jpg", "after.jpg"], keys(got[21:])
                assert json.loads(got[21][1])["Records"][0]["eventName"] == "ObjectRemoved:Delete"
                print("Three 500 answers were retried; the delete and the next put arrived in order")
            finally:
                stop(proc)

        # Receiver down while writing: the queue persists across a restart.
        receiver.http.shutdown()
        receiver.http.server_close()
        late = Receiver()
        hooks.write_text(json.dumps([{"queue": "events", "url": late.url}]))
        port = late.http.server_port
        late.http.shutdown()
        late.http.server_close()
        with errors.open("ab") as log:
            proc, s3 = serve(root, secret, log, hooks)
            try:
                for i in range(5):
                    s3.put_object(Bucket="photos", Key=f"queued{i}", Body=b"z")
                time.sleep(2)
                assert s3.list_objects_v2(Bucket="events")["KeyCount"] == 5
            finally:
                stop(proc)
        back = Receiver(port)
        with errors.open("ab") as log:
            proc, s3 = serve(root, secret, log, hooks)
            try:
                got = back.wait(5, seconds=30)
                assert keys(got) == [f"queued{i}" for i in range(5)], keys(got)
                assert "X-Cutie-Signature" not in got[0][0] and "Authorization" not in got[0][0]
            finally:
                stop(proc)
        text = errors.read_text()
        assert "webhook events: delivery failed, retrying" in text and "delivering again" in text, text
        print("Five events queued while the receiver was down arrived after a restart")

        # HTTPS: the configured CA is trusted; without it the self-signed receiver is refused.
        authority(root)
        secure = Receiver(tls=(root / "leaf.pem", root / "leaf.key"))
        for trusted in (True, False):
            entry = {"queue": "events", "url": secure.url}
            if trusted:
                entry["ca_file"] = str(root / "ca.pem")
            hooks.write_text(json.dumps([entry]))
            with errors.open("ab") as log:
                proc, s3 = serve(root, secret, log, hooks)
                try:
                    s3.put_object(Bucket="photos", Key=f"tls-{trusted}", Body=b"t")
                    if trusted:
                        assert keys(secure.wait(1)) == ["tls-True"]
                    else:
                        time.sleep(3)
                        assert len(secure.got) == 1
                        auth = base64.b64encode(f"test:{secret}".encode()).decode()
                        text = urlopen(Request(s3.meta.endpoint_url + "/_cutie/metrics",
                                               headers={"Authorization": "Basic " + auth})).read().decode()
                        failures = re.search(r'cutie_webhook_failures_total\{queue="events"\} (\d+)', text)
                        assert failures and int(failures[1]) >= 1, text
                        assert s3.list_objects_v2(Bucket="events")["KeyCount"] == 1
                finally:
                    stop(proc)
        print("HTTPS delivered with the configured CA and refused an untrusted certificate")
