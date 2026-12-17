"""Resolve the private test zone on loopback only, without changing host DNS."""

import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import binary, test_certificate

from recovery import secret, server
from hybrid_server import prepare_archive, sealed_environment, verify_directory_session, verify_legacy_adapters

domain = "s3.cutie.test"
dns = socket.getaddrinfo
hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"


def resolve(name, *args, **kwargs):
    assert name in ("127.0.0.1", domain) or name.endswith("." + domain), name
    return dns("127.0.0.1", *args, **kwargs)


def api(style, user="test"):
    return boto3.client(
        "s3",
        endpoint_url=f"https://{domain}:{port}",
        region_name="us-east-1",
        aws_access_key_id=user,
        aws_secret_access_key=secret if user == "test" else limited,
        verify=str(root / "cert"),
        config=Config(
            signature_version="s3v4", retries={"max_attempts": 0}, proxies={}, s3={"addressing_style": style}
        ),
    )


def request(host, path, method="GET", **headers):
    connection = http.client.HTTPSConnection(domain, port, context=context, timeout=5)
    try:
        connection.request(method, path, headers={"Host": host, **headers})
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def deny(operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == "AccessDenied", e
    else:
        raise AssertionError("cross-bucket operation succeeded")


with (
    tempfile.TemporaryDirectory() as folder,
    patch.dict(os.environ, CUTIE_S3_DOMAIN=domain, CUTIE_INVENTORY_BUCKET="reports"),
    patch("socket.getaddrinfo", resolve),
):
    root = Path(folder)
    for invalid in ("", "https://test.invalid", "*.s3.test", "127.0.0.1", "s3.test:9000", "s3..test"):
        env = dict(
            os.environ,
            CUTIE_DATA=str(root / "invalid"),
            CUTIE_S3_DOMAIN=invalid,
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=secret,
            CUTIE_BIND="127.0.0.1:0",
        )
        result = subprocess.run([binary], env=env, capture_output=True, timeout=5)
        assert result.returncode and b"DNS domain" in result.stderr and not (root / "invalid").exists()
    test_certificate(root / "cert", root / "private", domain=domain)
    context = ssl.create_default_context(cafile=str(root / "cert"))
    limited = secrets.token_hex(32)
    (root / "writer").write_text(limited)
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(
        json.dumps(
            dict(
                certificate=str(root / "cert"),
                private_key=str(root / "private"),
                db_key_file=str(root / "key"),
                users=[
                    dict(
                        name="writer",
                        access_key="writer",
                        secret_file=str(root / "writer"),
                        buckets=["archive"],
                        role="writer",
                    )
                ],
                protected_buckets=[],
                hybrid_only=hybrid,
            )
        )
    )
    prepare_archive(root)
    bucket = dict(Bucket="archive")
    obj = dict(**bucket, Key="private/자료 +%?#")
    other = dict(Bucket="private", Key=obj["Key"])
    with patch.dict(os.environ, sealed_environment(root)), (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (local, _):
        port = urlsplit(local.meta.endpoint_url).port
        virtual, path, writer = api("virtual"), api("path"), api("virtual", "writer")
        base = f"{domain}:{port}"
        host = f"archive.{base}"
        virtual.create_bucket(**bucket)
        deny(writer.get_bucket_default_storage_class, **bucket)
        signed = urlsplit(virtual.generate_presigned_url("get_bucket_default_storage_class", Params=bucket))
        lookup = signed.path + "?" + signed.query
        status, _, xml = request(host, lookup)
        assert status == 200 and b"<DefaultStorageClass>STANDARD</DefaultStorageClass>" in xml
        assert request(f"private.{base}", lookup)[0] == 403
        assert request(host, lookup.replace("default-storage-class", "location"))[0] == 403
        path.create_bucket(Bucket="private")
        path.put_object(**other, Body=b"isolated")
        writer.put_object(**obj, Body=b"report")
        assert path.get_object(**obj)["Body"].read() == b"report"
        deny(writer.get_object, **other)
        deny(writer.copy_object, **obj, CopySource=other)
        for key in ("_health", "_cutie/", "_cutie/metrics", "archive/file"):
            writer.put_object(**bucket, Key=key, Body=b"ordinary")
            assert writer.get_object(**bucket, Key=key)["Body"].read() == b"ordinary"
        assert request(base, "/_health")[2] == b"ok"
        assert request(host, "/_health")[0] == 403
        for bad in (
            "other.test",
            "archive." + domain + ".invalid",
            "prefix" + domain,
            "127.0.0.1",
            "a." + domain,
            host + ":1",
        ):
            assert request(bad, "/_health")[0] == 400
        origin = "https://app.cutie.test"
        virtual.put_bucket_cors(
            **bucket,
            CORSConfiguration=dict(CORSRules=[dict(AllowedMethods=["GET"], AllowedOrigins=[origin])]),
        )
        preflight = {"Origin": origin, "Access-Control-Request-Method": "GET"}
        assert (
            request(host, "/private/file", "OPTIONS", **preflight)[1]["Access-Control-Allow-Origin"] == origin
        )
        assert request(f"private.{base}", "/archive/file", "OPTIONS", **preflight)[0] == 403
        url = urlsplit(writer.generate_presigned_url("get_object", Params=obj))
        assert url.netloc == host
        resource = url.path + "?" + url.query
        status, headers, body = request(
            host, resource, Origin=origin, **{"X-Forwarded-Host": f"private.{base}"}
        )
        assert status == 200 and body == b"report" and headers["Access-Control-Allow-Origin"] == origin
        assert request(f"private.{base}", resource)[0] == 403
        session = dict(**obj, UploadId=writer.create_multipart_upload(**obj)["UploadId"])
        args = dict(**session, PartNumber=1)
        part = writer.upload_part(**args, Body=b"new")
        assert writer.get_part(**args)["Body"].read() == b"new"
        deny(writer.get_part, **dict(args, Bucket="private"))
        writer.complete_multipart_upload(
            **session, MultipartUpload=dict(Parts=[dict(PartNumber=1, ETag=part["ETag"])])
        )
        assert virtual.get_part(**args, Range="bytes=1-")["Body"].read() == b"ew"
        assert path.get_part(**args)["Body"].read() == b"new"
        subprocess.run(
            ["node", "tests/js/virtual.mjs"],
            check=True,
            timeout=20,
            env=dict(os.environ, NODE_EXTRA_CA_CERTS=str(root / "cert")),
            text=True,
            input=json.dumps(
                dict(
                    endpoint=f"https://{base}",
                    part=args,
                    admin=dict(accessKeyId="test", secretAccessKey=secret),
                    credentials=dict(accessKeyId="writer", secretAccessKey=limited),
                )
            ),
        )
        assert path.get_object(**other)["Body"].read() == b"isolated"
        result = virtual.delete_objects(**bucket, Delete={"Objects": [{"Key": obj["Key"]}]})
        assert result["Deleted"][0]["Key"] == obj["Key"]
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    verify_directory_session(events)
    verify_legacy_adapters(events)
    # Deleting a fast, local-only rule can race the background snapshot.
    analysis = [e for e in events if (e.get("request") or {}).get("operation") == "AnalyticsDelivery"]
    assert all(e["peer"] is None and e["request"]["actor"] == "analytics"
               and e["status"] in (200, 409) for e in analysis)
    events = [e for e in events if e not in analysis]
    jobs = [e for e in events if (e.get("request") or {}).get("operation") == "InventoryDelivery"]
    assert len(jobs) == 1 and jobs[0]["status"] == 200 and jobs[0]["peer"] is None
    events = [e for e in events if e not in jobs]
    assert events and (not hybrid or all(e["tls_group"] == "X25519MLKEM768" for e in events))
    assert any(
        e["status"] == 403
        and (e.get("request") or {}).get("bucket") == "private"
        and e["request"]["operation"] == "GetPart"
        for e in events
    )
    print(
        "Virtual-host and path TLS routing, actor isolation, CORS, presigning, copy denial and GetPart passed"
    )
