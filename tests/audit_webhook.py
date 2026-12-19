"""Audit records delivered to an HTTP collector, retried after failures, and refused without TLS."""
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from local_store import binary, test_certificate
from recovery import server

batches = []
answer = [200]
lock = threading.Lock()


class Collector(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with lock:
            code = answer[0]
            if code == 200:
                batches.append((self.headers.get("Content-Type"), self.headers.get("Authorization"), body))
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def records():
    with lock:
        return [json.loads(line) for _, _, body in batches for line in body.splitlines() if line]


def wait_for(predicate, seconds=15):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("timed out: " + repr(records()[-3:]))


if __name__ == "__main__":
    collector = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "token").write_text("audit-secret\n")
        url = f"http://127.0.0.1:{collector.server_port}/audit"

        env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root / "plain"),
                   CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY="x" * 40, CUTIE_AUDIT_WEBHOOK=url)
        env.pop("CUTIE_SECURITY_FILE", None)
        refused = subprocess.run([binary], env=env, capture_output=True, timeout=30)
        assert refused.returncode != 0 and b"CUTIE_AUDIT_WEBHOOK needs CUTIE_SECURITY_FILE" in refused.stderr, refused
        print("Without TLS the server refused to start with an audit webhook")

        os.environ["CUTIE_AUDIT_WEBHOOK"] = url
        os.environ["CUTIE_AUDIT_WEBHOOK_TOKEN_FILE"] = str(root / "token")
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[])))
        with (root / "stderr").open("w") as log, server(root / "secure", security=root, error_log=log) as (s3, _):
            s3.create_bucket(Bucket="audited-bucket")
            put = s3.put_object(Bucket="audited-bucket", Key="first", Body=b"x")
            first_id = put["ResponseMetadata"]["HTTPHeaders"]["x-amz-request-id"]
            wait_for(lambda: any(r.get("id") == first_id for r in records()))
            kind, auth, _ = batches[0]
            assert (kind, auth) == ("application/x-ndjson", "Bearer audit-secret"), batches[0][:2]
            record = next(r for r in records() if r.get("id") == first_id)
            assert record["event"] == "s3" and record["status"] == 200 and record["trace_id"], record
            assert "audited-bucket" in json.dumps(record["request"]), record
            print("Each audit record reached the collector with its request id, status and trace id")

            with lock:
                answer[0] = 503
            ids = []
            for i in range(20):
                started = time.time()
                r = s3.put_object(Bucket="audited-bucket", Key=f"during-outage-{i}", Body=b"x")
                assert time.time() - started < 2, "a failing collector must not slow requests"
                ids.append(r["ResponseMetadata"]["HTTPHeaders"]["x-amz-request-id"])
            time.sleep(1)
            assert not any(r.get("id") in ids for r in records())
            with lock:
                answer[0] = 200
            wait_for(lambda: set(ids) <= {r.get("id") for r in records()}, seconds=40)
            print("Twenty records written while the collector answered 503 arrived after it recovered")

        stderr = (root / "stderr").read_text()
        assert "audit webhook delivery failed, retrying: HTTP 503" in stderr
        assert "audit webhook: delivering again" in stderr
        assert stderr.count('"id":"' + first_id + '"') >= 1, "stderr keeps its own copy"
        assert "audit-secret" not in stderr
        print("Stderr kept its records, reported the outage once and never printed the token")
    collector.shutdown()
