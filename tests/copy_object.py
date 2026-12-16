"""CopyObject authorization, conditional writes and retention on isolated stores."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile

import boto3
from botocore.exceptions import ClientError
from local_store import start, test_certificate
from recovery import server


def reject(status, method, *, collision=False, **args):
    try:
        method(**args)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == status, exc
        if status == 412:
            assert (exc.response["Error"].get("Condition") == "If-None-Match") == collision
    else:
        raise AssertionError("unexpected success")


src = dict(Bucket="source", Key="folder/한글 + %3F?versionId=test")
dst = dict(Bucket="target", Key="backup")
data = os.urandom(512 * 1024 + 13)
digest = base64.b64encode(hashlib.sha256(data).digest()).decode()

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    with start(root) as (s3, _, _):
        s3.create_bucket(Bucket="source")
        s3.create_bucket(Bucket="target")
        put = s3.put_object(**src, Body=data, Metadata={"rev": "first"}, ContentType="text/plain")
        reject(403, s3.copy_object, **dst, CopySource=src, ExpectedSourceBucketOwner="012345678901")
        reject(412, s3.copy_object, **dst, CopySource=src, CopySourceIfMatch='"different"')
        reject(412, s3.copy_object, **dst, CopySource=src, CopySourceIfNoneMatch=put["ETag"])
        modified = s3.head_object(**src)["LastModified"]
        reject(412, s3.copy_object, **dst, CopySource=src, CopySourceIfModifiedSince=modified)
        reject(501, s3.copy_object, **dst, CopySource=src, ServerSideEncryption="AES256")
        reject(501, s3.copy_object, **dst, CopySource=src, ObjectLockEventHold="ON")
        reject(400, s3.copy_object, **src, CopySource=src)

        def create(_):
            try:
                s3.copy_object(**dst, CopySource=src, IfNoneMatch="*", CopySourceIfMatch=put["ETag"])
                return True
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
                assert exc.response["Error"]["Condition"] == "If-None-Match"
                assert "x-cutie-internal-create-conflict" not in exc.response["ResponseMetadata"]["HTTPHeaders"]
                return False

        with ThreadPoolExecutor(4) as pool:
            assert sum(pool.map(create, range(4))) == 1
        reject(412, s3.copy_object, **dst, CopySource=src, CopySourceIfMatch='"stale"', IfNoneMatch="*")
        obj = s3.get_object(**dst, ChecksumMode="ENABLED")
        assert obj["Metadata"] == {"rev": "first"} and obj["ContentType"] == "text/plain"
        assert obj["Body"].read() == data and obj["ChecksumCRC32"] == put["ChecksumCRC32"]
        reject(412, s3.copy_object, **dst, CopySource=src, IfMatch='"stale"')
        result = s3.copy_object(**dst, CopySource=dst, MetadataDirective="REPLACE",
                                Metadata={"rev": "copy"}, ContentType="application/octet-stream",
                                IfMatch=obj["ETag"], ChecksumAlgorithm="SHA256")
        assert result["CopyObjectResult"]["ChecksumSHA256"] == digest
        assert s3.head_object(**dst)["Metadata"] == {"rev": "copy"}
        s3.put_object(**src, Body=b"")
        s3.copy_object(**dst, CopySource=src)
        assert s3.get_object(**dst)["Body"].read() == b""
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("UPDATE objects SET data=? WHERE bucket='source'", (b"damaged",))
    with start(root) as (s3, _, _):
        reject(400, s3.copy_object, **dst, CopySource=src)
        assert s3.get_object(**dst)["Body"].read() == b""
    print("Conditional create race, metadata replacement, empty copies and rollback passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    cert = root / "cert"
    test_certificate(cert, root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for name, role, buckets in [("writer", "writer", ["source", "target"]),
                                ("limited", "writer", ["target"]), ("reader", "reader", ["source", "target"])]:
        path = root / name
        path.write_text(secrets.token_hex(32))
        users.append(dict(name=name, access_key=name, role=role, secret_file=str(path), buckets=buckets))
    owner = "012345678901"
    hybrid = os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1"
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(cert), private_key=str(root / "private"), db_key_file=str(root / "key"),
        bucket_owner_id=owner, users=users, protected_buckets=["target"], hybrid_only=hybrid)))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        def sdk(name):
            return boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                                verify=str(cert), aws_access_key_id=name, aws_secret_access_key=(root / name).read_text())

        writer, limited, reader = map(sdk, ["writer", "limited", "reader"])
        for name in ("source", "target"):
            s3.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
        s3.put_object_lock_configuration(Bucket="target", ObjectLockConfiguration=dict(
            ObjectLockEnabled="Enabled", Rule=dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=1))))
        prior = s3.put_object(**src, Body=b"held", ObjectLockLegalHoldStatus="ON")["VersionId"]
        old = dict(**src, VersionId=prior)
        current = s3.put_object(**src, Body=data, ChecksumAlgorithm="SHA256")["VersionId"]
        args = dict(**dst, CopySource=src, IfNoneMatch="*")
        for client in (limited, reader):
            reject(403, client.copy_object, **args)
        reject(403, limited.copy_object, **src, CopySource=dst)
        reject(403, writer.copy_object, **dst, CopySource=old, IfNoneMatch="*")
        reject(403, writer.copy_object, **args, ObjectLockLegalHoldStatus="ON")
        reject(403, writer.copy_object, **args, ExpectedSourceBucketOwner="000000000000")
        reject(403, writer.copy_object, **args, ExpectedBucketOwner="000000000000")
        reject(403, s3.copy_object, **dst, CopySource=src)
        result = writer.copy_object(**args, ExpectedSourceBucketOwner=owner, ExpectedBucketOwner=owner)
        assert result["CopySourceVersionId"] == current and result["CopyObjectResult"]["ChecksumSHA256"] == digest
        copied = dict(**dst, VersionId=result["VersionId"])
        reject(412, writer.copy_object, collision=True, **args)
        marker = s3.delete_object(**src)["VersionId"]
        reject(404, s3.copy_object, Bucket="target", Key="deleted", CopySource=src, IfNoneMatch="*")
        restored = s3.copy_object(**src, CopySource=old)
        assert restored["CopySourceVersionId"] == prior and restored["VersionId"] != prior
        assert s3.get_object(**src)["Body"].read() == b"held"
        assert s3.get_object_legal_hold(**src)["LegalHold"]["Status"] == "OFF"
        assert s3.get_object_legal_hold(**old)["LegalHold"]["Status"] == "ON"
        locked = dict(Bucket="source", Key="explicit")
        s3.copy_object(**locked, CopySource=old, ObjectLockLegalHoldStatus="ON")
        assert s3.get_object_legal_hold(**locked)["LegalHold"]["Status"] == "ON"
        assert s3.list_object_versions(Bucket="source")["DeleteMarkers"][0]["VersionId"] == marker
    shutil.copytree(root / "db", root / "restore")
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        assert len(s3.list_object_versions(Bucket="target")["Versions"]) == 1
        assert s3.get_object(**copied)["Body"].read() == data
        assert s3.get_object_retention(**copied)["Retention"]["Mode"] == "COMPLIANCE"
        reject(403, s3.delete_object, **old)
    events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
    assert any(e["request"]["operation"] == "CopyObject" and e["request"]["actor"] == "writer"
               and e["status"] == 200 for e in events)
    copied_events = [e["request"] for e in events if e["request"]["operation"] == "CopyObject"]
    assert any(e["source_bucket"] == "source" and e["source_key_sha256"] == hashlib.sha256(
        src["Key"].encode()).hexdigest() for e in copied_events)
    assert "folder/" not in (root / "audit").read_text()
    if hybrid:
        assert all(e["tls_group"] == "X25519MLKEM768" for e in events)
    print("Copy permissions, protected destination, held source and encrypted version restore passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    with start(root) as (s3, _, _):
        s3.create_bucket(Bucket="source")
        s3.create_bucket(Bucket="target")
        session = dict(**src, UploadId=s3.create_multipart_upload(**src, ChecksumAlgorithm="SHA256")["UploadId"])
        parts = []
        full = hashlib.sha256()
        for number, size in enumerate([32 * 1024 * 1024, 37], 1):
            body = os.urandom(size)
            full.update(body)
            reply = s3.upload_part(**session, PartNumber=number, Body=body, ChecksumAlgorithm="SHA256")
            parts.append(dict(PartNumber=number, ETag=reply["ETag"], ChecksumSHA256=reply["ChecksumSHA256"]))
        s3.complete_multipart_upload(**session, MultipartUpload=dict(Parts=parts))
        s3.put_bucket_versioning(Bucket="source", VersioningConfiguration={"Status": "Enabled"})
        result = s3.copy_object(**dst, CopySource=src)["CopyObjectResult"]
        assert result["ChecksumType"] == "FULL_OBJECT"
        assert result["ChecksumSHA256"] == base64.b64encode(full.digest()).decode()
        assert "-" not in result["ETag"]
        output = s3.get_object(**dst)
        check = hashlib.sha256()
        for block in output["Body"].iter_chunks(1024 * 1024):
            check.update(block)
        assert check.digest() == full.digest()
        s3.put_object(**dst, Body=b"retain")
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("UPDATE history_parts SET sha256='incorrect' WHERE number=2")
    with start(root) as (s3, _, _):
        reject(400, s3.copy_object, **dst, CopySource=src)
        assert s3.get_object(**dst)["Body"].read() == b"retain"
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("UPDATE history_parts SET sha256=? WHERE number=2", (parts[1]["ChecksumSHA256"],))
        db.execute("UPDATE history SET data=zeroblob(length(data)) WHERE bucket='source'")
    with start(root) as (s3, _, _):
        reject(400, s3.copy_object, **dst, CopySource=src)
        assert s3.get_object(**dst)["Body"].read() == b"retain"
    with sqlite3.connect(root / "cutie.db") as db:
        db.execute("DELETE FROM history_parts")
    with start(root) as (s3, _, _):
        reject(501, s3.copy_object, **dst, CopySource=src)
        assert s3.get_object(**dst)["Body"].read() == b"retain"
    print("Multipart checksum conversion, corruption and missing layout checks passed")
