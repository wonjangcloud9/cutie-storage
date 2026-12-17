"""Optional headless Chrome test. Uses private loopback origins and a temporary profile."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import hashlib
import json
import secrets
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread

from urllib.parse import urlencode

from botocore.auth import S3SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from local_store import start


class Page(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(self.server.html)


chrome = os.getenv("CUTIE_TEST_CHROME") or shutil.which("chromium") or shutil.which("google-chrome")
if not chrome:
    raise RuntimeError("Set CUTIE_TEST_CHROME to a Chrome or Chromium executable")
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    secret = secrets.token_hex(32)
    with start(root / "db", secret=secret) as (s3, _, _), ThreadingHTTPServer(("127.0.0.1", 0), Page) as web:
        origin = f"http://127.0.0.1:{web.server_port}"
        obj = dict(Bucket="invoices", Key="invoice.pdf")
        s3.create_bucket(Bucket=obj["Bucket"])
        s3.put_bucket_cors(Bucket=obj["Bucket"], CORSConfiguration={"CORSRules": [
            dict(AllowedOrigins=[origin], AllowedMethods=["PUT", "GET"],
                 AllowedHeaders=["content-type"], ExposeHeaders=["ETag"])]})
        params = dict(**obj, ContentType="application/octet-stream")
        put = s3.generate_presigned_url("put_object", Params=params)
        get = s3.generate_presigned_url("get_object", Params=obj)
        fields = urlencode({
            "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(b"invoice").digest()).decode(),
            "x-amz-meta-team": "report + 7",
            "x-amz-tagging": "type=invoice",
        })
        signed = AWSRequest(method="PUT", url=f"{s3.meta.endpoint_url}/invoices/tagged?{fields}")
        S3SigV4QueryAuth(Credentials("test", secret), "s3", "us-east-1", expires=60).add_auth(signed)
        web.html = ("""<!doctype html><body>waiting<script>
        async function run(put, get, signed) {
          const upload = await fetch(put, {method:"PUT", headers:{"Content-Type":"application/octet-stream"}, body:"invoice"});
          const etag = upload.headers.get("etag");
          const download = await fetch(get);
          if (!upload.ok || !etag || !download.ok || await download.text() !== "invoice" ||
              download.headers.get("etag") !== etag) throw Error();
          const send = body => fetch(signed, {method:"PUT", headers:{"Content-Type":"application/octet-stream"}, body});
          const tagged = await send("invoice");
          if (!tagged.ok || tagged.headers.get("etag") !== etag || (await send("changed")).status !== 400)
            throw Error();
          let blocked = false;
          try {
            await fetch(put, {method:"PUT", headers:{"Content-Type":"application/octet-stream", "X-Extra":"1"}, body:"second"});
          } catch { blocked = true; }
          if (!blocked) throw Error();
          document.body.textContent = "passed";
        }
        run(""" + json.dumps(put) + "," + json.dumps(get) + "," + json.dumps(signed.url) +
                    """).catch(() => {document.body.textContent = "failed"});</script>""").encode()
        thread = Thread(target=web.serve_forever, daemon=True)
        thread.start()
        try:
            check = subprocess.run([chrome, "--headless", "--no-first-run", "--disable-background-networking",
                                    "--disable-sync", "--disable-extensions", "--disable-component-update",
                                    "--user-data-dir=" + str(root / "browser"), "--virtual-time-budget=9000",
                                    "--dump-dom", origin], capture_output=True, timeout=35)
            assert check.returncode == 0 and b"<body>passed</body>" in check.stdout
            assert s3.get_object(**obj)["Body"].read() == b"invoice"
            tagged = {"Bucket": "invoices", "Key": "tagged"}
            stored = s3.get_object(**tagged)
            assert stored["Body"].read() == b"invoice" and stored["Metadata"]["team"] == "report + 7"
            assert s3.get_object_tagging(**tagged)["TagSet"] == [{"Key": "type", "Value": "invoice"}]
        finally:
            web.shutdown()
            thread.join()
    print("Browser signed PUT, checksum refusal, tags, metadata, exposed ETag, GET and preflight rejection passed")
