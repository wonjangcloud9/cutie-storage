"""W3C traceparent on responses and audit records, and span export over OTLP/HTTP JSON."""
import json
import os
import re
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

from local_store import start, test_certificate
from recovery import server

CALLER_TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
CALLER_SPAN = "00f067aa0ba902b7"
received = []
answer = [200]


class Collector(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        received.append((self.path, self.headers.get("Content-Type"), self.headers.get("Authorization"), body))
        self.send_response(answer[0])
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def spans():
    out = []
    for _, _, _, body in received:
        for resource in json.loads(body)["resourceSpans"]:
            for scope in resource["scopeSpans"]:
                out.extend(scope["spans"])
    return out


def wait_for(predicate, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("timed out")


def with_traceparent(s3, value):
    def add(request, **_):
        request.headers["traceparent"] = value
    s3.meta.events.register("before-send.s3.*", add)
    return add


if __name__ == "__main__":
    collector = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "token").write_text("collector-secret\n")
        os.environ["CUTIE_OTLP_ENDPOINT"] = f"http://127.0.0.1:{collector.server_port}/v1/traces"
        os.environ["CUTIE_OTLP_TOKEN_FILE"] = str(root / "token")

        with start(root / "dev") as (s3, _, console):
            s3.create_bucket(Bucket="traced-bucket")
            put = s3.put_object(Bucket="traced-bucket", Key="secret-key-name", Body=b"x")
            fresh = put["ResponseMetadata"]["HTTPHeaders"]["traceparent"]
            assert re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-01", fresh), fresh

            hook = with_traceparent(s3, f"00-{CALLER_TRACE}-{CALLER_SPAN}-01")
            got = s3.get_object(Bucket="traced-bucket", Key="secret-key-name")
            got["Body"].read()
            answer_header = got["ResponseMetadata"]["HTTPHeaders"]["traceparent"]
            assert answer_header.startswith(f"00-{CALLER_TRACE}-") and CALLER_SPAN not in answer_header
            s3.meta.events.unregister("before-send.s3.*", hook)
            print("Responses carry traceparent, continuing the caller's trace with a new span id")

            hook = with_traceparent(s3, f"00-{CALLER_TRACE}-{'1' * 16}-00")
            s3.head_object(Bucket="traced-bucket", Key="secret-key-name")
            s3.meta.events.unregister("before-send.s3.*", hook)

            wait_for(lambda: any(s["name"] == "GetObject" for s in spans()))
            time.sleep(1.5)
            path, kind, auth, _ = received[0]
            assert (path, kind, auth) == ("/v1/traces", "application/json", "Bearer collector-secret")
            by_name = {s["name"]: s for s in spans()}
            get = by_name["GetObject"]
            assert get["traceId"] == CALLER_TRACE and get["parentSpanId"] == CALLER_SPAN
            assert get["spanId"] == answer_header.split("-")[2] and get["kind"] == 2
            attributes = {a["key"]: a["value"] for a in get["attributes"]}
            assert attributes["http.response.status_code"] == {"intValue": "200"}
            assert attributes["rpc.method"] == {"stringValue": "GetObject"}
            assert int(get["endTimeUnixNano"]) >= int(get["startTimeUnixNano"])
            assert {"CreateBucket", "PutObject", "GetObject"} <= set(by_name)
            assert "HeadObject" not in by_name, "an unsampled caller exports no span"
            raw = b"".join(b for *_, b in received)
            assert b"traced-bucket" not in raw and b"secret-key-name" not in raw
            print("Spans reached the collector with the caller's parent, no bucket or key, and unsampled calls skipped")

            answer[0] = 500
            before = len(spans())
            for i in range(3):
                s3.put_object(Bucket="traced-bucket", Key=f"k{i}", Body=b"x")
            time.sleep(2)
            req = console
            req.full_url = console.full_url.rstrip("/") + "/metrics"
            with urlopen(req) as r:
                metrics = r.read().decode()
            exported = int(re.search(r"^cutie_trace_spans_exported_total (\d+)$", metrics, re.M)[1])
            failed = int(re.search(r"^cutie_trace_spans_failed_total (\d+)$", metrics, re.M)[1])
            assert exported >= before and failed >= 3, metrics
            print("A failing collector did not affect requests and was counted")

        # Secure server: audit records carry the same trace and span ids.
        answer[0] = 200
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[])))
        with (root / "audit").open("w") as log, server(root / "secure", security=root, error_log=log) as (s3, _):
            hook = with_traceparent(s3, f"00-{CALLER_TRACE}-{CALLER_SPAN}-01")
            listed = s3.list_buckets()
            span = listed["ResponseMetadata"]["HTTPHeaders"]["traceparent"].split("-")[2]
        events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
        listing = [e for e in events if e.get("event") == "s3" and e.get("trace_id") == CALLER_TRACE]
        assert listing and listing[-1]["span_id"] == span, events[-3:]
        print("Audit records carried the trace and span ids of the response")
    collector.shutdown()
