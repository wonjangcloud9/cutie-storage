"""Signed reads of staged and completed parts, with no fallback to the live key."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from check_bodies import check
from local_store import binary, start, test_certificate
from recovery import server


def reject(code, client, **args):
    try:
        client.get_part(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
        return exc.response["ResponseMetadata"]["HTTPHeaders"]
    else:
        raise AssertionError(f"expected {code}")


def staged(client, obj, **options):
    upload = client.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256", **options)
    return dict(**obj, UploadId=upload["UploadId"])


def put(client, session, number, body):
    result = client.upload_part(**session, PartNumber=number, Body=body, ChecksumAlgorithm="SHA256")
    return dict(PartNumber=number, ETag=result["ETag"], ChecksumSHA256=result["ChecksumSHA256"])


def part(s3, session, number, body, status, version=None):
    response = s3.get_part(**session, PartNumber=number, ChecksumMode="ENABLED")
    assert response["Body"].read() == body and response["ContentLength"] == len(body)
    assert response["ETag"] == '"' + hashlib.md5(body).hexdigest() + '"'
    assert response["MultipartUploadStatus"] == status and response.get("VersionId") == version
    assert response["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()


bucket = dict(Bucket="archive")
obj = dict(**bucket, Key="private-name/한글 + %25?#")
first = os.urandom(5 * 1024**2 + 11)
last = b"tail-data"
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    plain = root / "plain"
    prior = Path(os.getenv("CUTIE_PRE_GET_PART_BIN", binary))
    with start(plain, prior) as (s3, _, _):
        s3.create_bucket(**bucket)
        previous = dict(**bucket, Key="before-upgrade")
        finished = staged(s3, previous)
        old_part = put(s3, finished, 1, last)
        s3.complete_multipart_upload(**finished, MultipartUpload={"Parts": [old_part]})
        s3.put_object(**obj, Body=b"original")
        upload = staged(s3, obj)
        a = put(s3, upload, 1, first)
    if prior == binary:
        with sqlite3.connect(plain / "cutie.db") as conn:
            conn.execute("DROP TABLE completed_parts")
    with start(plain) as (s3, _, _):
        reject("NoSuchUpload", s3, **finished, PartNumber=1)
        assert s3.get_object(**previous, PartNumber=1)["Body"].read() == last
        part(s3, upload, 1, first, "IN_PROGRESS")
        args = dict(**upload, PartNumber=2)
        reject("NoSuchPart", s3, **args)
        reject("InvalidArgument", s3, **upload, PartNumber=10001)
        reject("NoSuchUpload", s3, **dict(args, Key="other"))
        put(s3, upload, 2, b"earlier")
        b = put(s3, upload, 2, last)
        part(s3, upload, 2, last, "IN_PROGRESS")
        headers = reject("InvalidRange", s3, **args, Range="bytes=100-")
        assert headers["content-range"] == "bytes */9"
        r = s3.get_part(**args, Range="bytes=-4", ChecksumMode="ENABLED")
        assert r["Body"].read() == b"data" and r["ContentRange"] == "bytes 5-8/9"
        assert r["ResponseMetadata"]["HTTPStatusCode"] == 206 and "ChecksumSHA256" not in r
        url = s3.generate_presigned_url("get_part", Params=args, ExpiresIn=60)
        with urlopen(url, timeout=5) as response:
            assert response.read() == last
        for invalid in [
            url.split("?")[0] + "?part&uploadId=" + upload["UploadId"] + "&partNumber=2",
            url + "&partNumber=1",
        ]:
            try:
                urlopen(invalid, timeout=5)
            except HTTPError as err:
                assert err.code in (400, 403)
            else:
                raise AssertionError("unsigned or modified part request accepted")
        s3.complete_multipart_upload(**upload, MultipartUpload={"Parts": [a, b]})
        part(s3, upload, 2, last, "COMPLETED")
        reject("NoSuchPart", s3, **upload, PartNumber=3)
        s3.put_bucket_versioning(**bucket, VersioningConfiguration=dict(Status="Enabled"))
        s3.delete_object(**obj)
        part(s3, upload, 2, last, "COMPLETED", "null")
    damaged = root / "damaged"
    shutil.copytree(plain, damaged)
    with sqlite3.connect(damaged / "cutie.db") as conn:
        assert conn.execute("UPDATE completed_parts SET etag='invalid' WHERE number=2").rowcount == 1
    assert check(damaged, bucket["Bucket"], verified=False)["history"]["mismatched"] == 1
    with start(damaged) as (s3, _, _):
        reject("BadDigest", s3, **args)
    with start(plain) as (s3, _, _):
        part(s3, upload, 1, first, "COMPLETED", "null")
        s3.delete_object(**obj, VersionId="null")
        reject("NoSuchUpload", s3, **args)
        aborted = staged(s3, obj)
        put(s3, aborted, 1, b"")
        part(s3, aborted, 1, b"", "IN_PROGRESS")
        s3.abort_multipart_upload(**aborted)
        reject("NoSuchUpload", s3, **aborted, PartNumber=1)
    print("GetPart upgrade, replace, range, presigning, null version, marker, deletion and abort passed")

    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(secrets.token_bytes(32))
    users = []
    for name in ["writer", "peer", "reader"]:
        (root / name).write_text(secrets.token_hex(32))
        users.append(
            dict(
                name=name,
                access_key=name,
                secret_file=str(root / name),
                buckets=["archive"],
                role="reader" if name == "reader" else "writer",
            )
        )
    profile = root / "profile.json"
    profile.write_text(
        json.dumps(
            dict(
                certificate=str(root / "cert"),
                private_key=str(root / "private"),
                db_key_file=str(root / "key"),
                users=users,
                protected_buckets=[],
                bucket_owner_id="012345678901",
                hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            )
        )
    )
    db = root / "encrypted"
    with (root / "log").open("wb") as log, server(db, security=root, error_log=log) as (s3, _):

        def sdk(name):
            return boto3.client(
                "s3",
                endpoint_url=s3.meta.endpoint_url,
                region_name="us-east-1",
                verify=str(root / "cert"),
                aws_access_key_id=name,
                aws_secret_access_key=(root / name).read_text(),
                config=Config(signature_version="s3v4", retries={"max_attempts": 0}),
            )

        writer, peer, reader = map(sdk, ["writer", "peer", "reader"])
        s3.create_bucket(**bucket)
        upload = staged(writer, obj)
        a = put(writer, upload, 1, last)
        args = dict(**upload, PartNumber=1)
        part(writer, upload, 1, last, "IN_PROGRESS")
        reject("NoSuchUpload", peer, **args)
        reject("AccessDenied", reader, **args)
        reject("AccessDenied", writer, **args, ExpectedBucketOwner="111111111111")

        def deny(action):
            s3.put_bucket_policy(
                **bucket,
                Policy=json.dumps(
                    dict(
                        Version="2012-10-17",
                        Statement=[
                            dict(
                                Effect="Deny", Principal="*", Action=action, Resource="arn:aws:s3:::archive/*"
                            )
                        ],
                    )
                ),
            )

        deny("s3:GetIncompleteUpload")
        reject("AccessDenied", writer, **args)
        s3.delete_bucket_policy(**bucket)
        writer.complete_multipart_upload(**upload, MultipartUpload={"Parts": [a]})
        part(reader, upload, 1, last, "COMPLETED")
        deny("s3:GetObject")
        reject("AccessDenied", reader, **args)
        s3.delete_bucket_policy(**bucket)
        writer.put_object(**obj, Body=b"new")
        reject("NoSuchUpload", reader, **args)
        s3.put_bucket_versioning(**bucket, VersioningConfiguration=dict(Status="Enabled"))
        s3.put_object_lock_configuration(**bucket, ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled"))
        held = staged(s3, obj, ObjectLockLegalHoldStatus="ON")
        part_one = put(s3, held, 1, last)
        v = s3.complete_multipart_upload(**held, MultipartUpload={"Parts": [part_one]})["VersionId"]
        s3.put_object(**obj, Body=b"next")
        part(s3, held, 1, last, "COMPLETED", v)
        reject("AccessDenied", reader, **held, PartNumber=1)
        deny("s3:GetObjectVersion")
        reject("AccessDenied", s3, **held, PartNumber=1)
        s3.delete_bucket_policy(**bucket)
        archive = root / "archive"
        receipt = json.loads(
            subprocess.check_output(
                [binary, "--snapshot", db / "cutie.db", profile],
                env=dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_DATA=str(archive)),
                timeout=60,
            ).splitlines()[-1]
        )
    with (
        (root / "readlog").open("wb") as log,
        server(archive, security=root, error_log=log, snapshot=receipt["snapshot_sha256"]) as (s3, _),
    ):
        part(s3, held, 1, last, "COMPLETED", v)
    events = [json.loads(line) for line in (root / "log").read_text().splitlines() if line.startswith("{")]
    reads = [e for e in events if (e.get("request") or {}).get("operation") == "GetPart"]
    assert {200, 403, 404} <= {e["status"] for e in reads}
    assert "private-name" not in json.dumps(reads) and held["UploadId"] not in json.dumps(reads)
    print(
        "GetPart hybrid owner isolation, bucket denies, version restrictions and held snapshot reads passed"
    )
