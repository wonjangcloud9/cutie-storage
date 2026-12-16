"""Bucket CORS lifecycle, browser headers and encrypted restart on isolated ports."""
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
from urllib.parse import urlsplit

import boto3
from botocore.exceptions import ClientError
from local_store import binary, start, test_certificate
from recovery import server


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
    else:
        raise AssertionError(f"expected {code}")


def send(url, method, status, origin, requested=None, names=None, body=None):
    parsed = urlsplit(url)
    conn = http.client.HTTPConnection(parsed.netloc, timeout=4)
    headers = {"Origin": origin}
    if requested:
        headers["Access-Control-Request-Method"] = requested
    if names:
        headers["Access-Control-Request-Headers"] = names
    try:
        conn.request(method, parsed.path + ("?" + parsed.query if parsed.query else ""), body, headers)
        res = conn.getresponse()
        data = res.read()
        assert res.status == status, (method, res.status)
        if status == 403:
            assert "Access-Control-Allow-Origin" not in res.headers
        return res.headers, data
    finally:
        conn.close()


bucket = dict(Bucket="reports")
obj = dict(**bucket, Key="report")
origin = "https://app.example.org"
rule = dict(ID="upload", AllowedOrigins=[origin], AllowedMethods=["PUT", "GET", "HEAD"],
            AllowedHeaders=["Content-Type", "x-amz-*"], ExposeHeaders=["ETag"], MaxAgeSeconds=60)
rules = [rule, dict(AllowedOrigins=["https://*.example.org"], AllowedMethods=["GET"],
                    AllowedHeaders=["Range"], MaxAgeSeconds=10)]
config = dict(CORSConfiguration={"CORSRules": rules})

with tempfile.TemporaryDirectory() as folder:
    with start(folder, Path(os.getenv("CUTIE_PRE_CORS_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"old")
    with start(folder) as (s3, _, _):
        raw = s3.meta.endpoint_url + "/reports/report"
        reject("NoSuchCORSConfiguration", s3.get_bucket_cors, **bucket)
        send(raw, "OPTIONS", 403, origin, "PUT")
        s3.put_bucket_cors(**bucket, **config)
        assert s3.get_bucket_cors(**bucket)["CORSRules"] == rules
        for invalid in [dict(AllowedMethods=["PATCH"]), dict(AllowedOrigins=["https://a.example.org/path"]),
                        dict(AllowedOrigins=["https://*.*.example.org"]), dict(AllowedHeaders=["a*b*c"]),
                        dict(ExposeHeaders=["bad name"]), dict(MaxAgeSeconds=-1)]:
            reject("InvalidArgument", s3.put_bucket_cors, **bucket,
                   CORSConfiguration=dict(CORSRules=[dict(rule, **invalid)]))
        reject("InvalidArgument", s3.put_bucket_cors, **bucket, CORSConfiguration=dict(CORSRules=[rule] * 101))
        try:
            s3.put_bucket_cors(**bucket, CORSConfiguration=dict(CORSRules=[dict(rule, ID="X" * 65536)]))
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 400
        else:
            raise AssertionError("oversized CORS accepted")
        reject("BadDigest", s3.put_bucket_cors, **bucket, **config, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        assert s3.get_bucket_cors(**bucket)["CORSRules"] == rules
        assert s3.get_object(**obj)["Body"].read() == b"old"
        h, _ = send(raw, "OPTIONS", 200, origin, "PUT", "CONTENT-Type, X-AmZ-MeTa-Test")
        assert h["Access-Control-Allow-Origin"] == origin and h["Access-Control-Allow-Credentials"] == "true"
        assert h["Access-Control-Allow-Headers"] == "content-type, x-amz-meta-test"
        assert h["Access-Control-Max-Age"] == "60" and "PUT" in h["Access-Control-Allow-Methods"]
        assert "Access-Control-Request-Headers" in h["Vary"]
        assert send(raw, "OPTIONS", 200, origin, "GET")[0]["Access-Control-Max-Age"] == "60"
        assert send(raw, "OPTIONS", 200, origin, "GET", "Range")[0]["Access-Control-Max-Age"] == "10"
        for site, method, names in [(origin, "DELETE", None), (origin, "PUT", "x-other"),
                                    ("https://example.org", "GET", None), (origin + ".invalid", "GET", None),
                                    ("null", "GET", None), ("http://app.example.org", "GET", None)]:
            send(raw, "OPTIONS", 403, site, method, names)
        for path in ("/_health", "/_cutie/", "/absent/report"):
            send(s3.meta.endpoint_url + path, "OPTIONS", 403, origin, "GET")
        # Preflight grants no S3 permissions.
        unsigned = http.client.HTTPConnection(urlsplit(raw).netloc, timeout=4)
        unsigned.request("GET", "/reports/report", headers={"Origin": origin})
        assert unsigned.getresponse().status == 403
        unsigned.close()
        put = s3.generate_presigned_url("put_object", Params=obj)
        h, _ = send(put, "PUT", 200, origin, body=b"uploaded")
        assert h["Access-Control-Expose-Headers"] == "ETag" and h["Access-Control-Allow-Origin"] == origin
        get = s3.generate_presigned_url("get_object", Params=obj)
        h, data = send(get, "GET", 200, origin)
        assert data == b"uploaded" and h["Vary"] == "Origin"
        assert h["Access-Control-Allow-Origin"] == origin and h["ETag"]
        assert "Access-Control-Allow-Origin" not in send(get, "GET", 200, "https://other.invalid")[0]
        s3.put_bucket_cors(**bucket, CORSConfiguration=dict(CORSRules=[dict(AllowedOrigins=["*"], AllowedMethods=["GET"])]))
        h, _ = send(get, "GET", 200, origin)
        assert h["Access-Control-Allow-Origin"] == "*" and "Access-Control-Allow-Credentials" not in h
        s3.delete_bucket_cors(**bucket)
        s3.delete_bucket_cors(**bucket)
        send(raw, "OPTIONS", 403, origin, "PUT")
        s3.put_bucket_cors(**bucket, **config)
        s3.delete_object(**obj)
        s3.delete_bucket(**bucket)
        s3.create_bucket(**bucket)
        reject("NoSuchCORSConfiguration", s3.get_bucket_cors, **bucket)
    print("CORS rule ordering, denied preflight, signed uploads, invalid changes and recreation passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    secret = secrets.token_hex(32)
    (root / "writer").write_text(secret)
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
        hybrid_only=hybrid, bucket_owner_id="012345678901", protected_buckets=["reports"],
        users=[dict(name="writer", access_key="writer", role="writer", buckets=["reports"],
                    secret_file=str(root / "writer"))])))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        s3.create_bucket(**bucket)
        s3.put_bucket_cors(**bucket, **config, ChecksumAlgorithm="SHA256")
        writer = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                              verify=str(root / "cert"), aws_access_key_id="writer", aws_secret_access_key=secret)
        for client, args in [(writer, bucket), (s3, dict(**bucket, ExpectedBucketOwner="000000000000"))]:
            reject("AccessDenied", client.get_bucket_cors, **args)
            reject("AccessDenied", client.put_bucket_cors, **args, **config)
            reject("AccessDenied", client.delete_bucket_cors, **args)
    shutil.copytree(root / "db", root / "restore")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        assert s3.get_bucket_cors(**bucket)["CORSRules"] == rules
        s3.delete_bucket_cors(**bucket)
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert sum(e["status"] == 403 for e in events) == 6
    changes = [e["request"] for e in events if e["request"]["operation"] == "PutBucketCors"]
    assert len(changes) == 3 and all(len(c["cors_body_sha256"]) == 64 for c in changes)
    assert all(origin not in str(e) for e in events)
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("CORS admin permissions, owner checks and encrypted policy restore passed")
