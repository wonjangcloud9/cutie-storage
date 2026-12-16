"""Versioned object annotations, authorization, digests and encrypted recovery."""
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

import boto3
from botocore.exceptions import ClientError

from local_store import binary, start, test_certificate
from recovery import server


def reject(code, operation, **args):
    try:
        operation(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"expected {code}")


bucket = dict(Bucket="archive")
obj = dict(**bucket, Key="docs/계약 + report")
copy = dict(**bucket, Key="copy")
note = dict(**obj, AnnotationName="review.김")
text = "검토 결과".encode()
digest = base64.b64encode(hashlib.sha256(text).digest()).decode()
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    plain = root / "plain"
    with start(plain, Path(os.getenv("CUTIE_PRE_ANNOTATIONS_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket)
        tag = s3.put_object(**obj, Body=b"parent")["ETag"]
    with start(plain) as (s3, _, _):
        put = s3.put_object_annotation(**note, AnnotationPayload=text, ObjectIfMatch=tag, ChecksumAlgorithm="SHA256")
        assert put["ChecksumSHA256"] == digest and put["Key"] == obj["Key"]
        reject("PreconditionFailed", s3.put_object_annotation, **note, ObjectIfMatch='"stale"', AnnotationPayload=b"x")
        reject("PreconditionFailed", s3.delete_object_annotation, **note, ObjectIfMatch='"stale"')
        reject("BadDigest", s3.put_object_annotation, **note, AnnotationPayload=b"x", ChecksumCRC32="AAAAAA==")
        reject("UnsupportedMediaType", s3.put_object_annotation, **note, AnnotationPayload=b"\xff")
        reject("InvalidRequest", s3.put_object_annotation, **note, AnnotationPayload=b"")
        reject("EntityTooLarge", s3.put_object_annotation, **note, AnnotationPayload=b"x" * (1024**2 + 1))
        for name in ["s3-data", "aWsPrefix", "bad name", "a/b"]:
            reject("InvalidAnnotationName", s3.put_object_annotation, **obj, AnnotationName=name, AnnotationPayload=b"y")
        reject("AnnotationNameTooLong", s3.put_object_annotation, **obj, AnnotationName="가"*171, AnnotationPayload=b"y")
        got = s3.get_object_annotation(**note, ChecksumMode="ENABLED")
        assert got["ETag"] == put["ETag"] and got["ContentLength"] == len(text)
        assert got["ChecksumSHA256"] == digest and got["AnnotationPayload"].read() == text
        for name in ["review.a", "review.b", "other"]:
            s3.put_object_annotation(**obj, AnnotationName=name, AnnotationPayload=b"v")
        page = s3.list_object_annotations(**obj, AnnotationPrefix="review.", MaxAnnotationResults=2)
        assert page["AnnotationCount"] == 2
        assert [a["AnnotationName"] for a in page["Annotations"]] == ["review.a", "review.b"]
        end = s3.list_object_annotations(**obj, AnnotationPrefix="review.", ContinuationToken=page["NextContinuationToken"])
        assert "NextContinuationToken" not in end and end["AnnotationCount"] == 1
        assert end["Annotations"][0]["Size"] == len(text)
        s3.copy_object(**copy, CopySource=obj)
        assert s3.get_object_annotation(**copy, AnnotationName=note["AnnotationName"])["AnnotationPayload"].read() == text
        s3.copy_object(**copy, CopySource=copy, MetadataDirective="REPLACE", Metadata={"review":"yes"})
        assert s3.list_object_annotations(**copy)["AnnotationCount"] == 4
        s3.copy_object(**copy, CopySource=copy, MetadataDirective="REPLACE", AnnotationDirective="EXCLUDE")
        assert s3.list_object_annotations(**copy)["AnnotationCount"] == 0
        s3.copy_object(**copy, CopySource=obj, AnnotationDirective="EXCLUDE")
        assert s3.list_object_annotations(**copy)["AnnotationCount"] == 0
        s3.put_object_annotation(**copy, AnnotationName="test", AnnotationPayload=b"a"*1024**2)
        s3.put_object(**copy, Body=b"new")
        reject("NoSuchAnnotation", s3.get_object_annotation, **copy, AnnotationName="test")
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status":"Enabled"})
        s3.put_object(**obj, Body=b"latest")
        assert s3.list_object_annotations(**obj)["AnnotationCount"] == 0
        previous = dict(**note, VersionId="null")
        assert s3.get_object_annotation(**previous)["AnnotationPayload"].read() == text
        s3.delete_object_annotation(**obj, AnnotationName="other", VersionId="null", ObjectIfMatch=tag)
        assert s3.list_object_annotations(**obj, VersionId="null")["AnnotationCount"] == 3
        s3.copy_object(**copy, CopySource=dict(**obj, VersionId="null"))
        assert s3.list_object_annotations(**copy)["AnnotationCount"] == 3
        s3.delete_object(**obj, VersionId="null")
    with sqlite3.connect(plain / "cutie.db") as db:
        assert db.execute("SELECT count(*) FROM annotations").fetchone()[0] == 3
        db.execute("UPDATE annotations SET payload='incorrect'")
    with start(plain) as (s3, _, _):
        reject("BadDigest", s3.copy_object, **obj, CopySource=copy)
        assert s3.get_object(**obj)["Body"].read() == b"latest"
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_DATA=str(plain))
    env.pop("CUTIE_SECURITY_FILE", None)
    check = subprocess.run([binary, "--check-all"], env=env, capture_output=True, timeout=15)
    assert check.returncode != 0 and json.loads(check.stdout)["failed_buckets"] == 1
    print("Annotation conditions, checksums, pagination, copy, version upgrade, deletion and corruption passed")

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    users = []
    for role in ("reader", "writer"):
        (root / role).write_text(secrets.token_hex(32))
        users.append(dict(name=role, role=role, access_key=role, secret_file=str(root / role), buckets=["archive", "sealed"]))
    profile = root / "profile.json"
    profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
        db_key_file=str(root / "key"), users=users, protected_buckets=["sealed"],
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1")))
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
        def user(role):
            return boto3.client("s3", region_name="us-east-1", endpoint_url=s3.meta.endpoint_url, verify=str(root/"cert"),
                                aws_access_key_id=role, aws_secret_access_key=(root / role).read_text())

        reader, writer = user("reader"), user("writer")
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="sealed")
        s3.put_object(Bucket="sealed", Key="doc", IfNoneMatch="*", Body=b"sealed")
        reject("AccessDenied", writer.put_object_annotation, Bucket="sealed", Key="doc", AnnotationName="n", AnnotationPayload=b"x")
        version = writer.put_object(**obj, Body=b"first")["VersionId"]
        reject("AccessDenied", reader.put_object_annotation, **note, AnnotationPayload=text)
        result = writer.put_object_annotation(**note, AnnotationPayload=text)
        assert result["ObjectVersionId"] == version
        assert reader.get_object_annotation(**note)["AnnotationPayload"].read() == text
        reject("AccessDenied", writer.get_object_annotation, **note, VersionId=version)
        reject("AccessDenied", reader.delete_object_annotation, **note)
        s3.put_object_legal_hold(**obj, VersionId=version, LegalHold={"Status":"ON"})
        reject("AccessDenied", writer.put_object_annotation, **note, AnnotationPayload=b"x")
        reject("AccessDenied", s3.delete_object_annotation, **note)
        s3.put_object(**obj, Body=b"second")
        s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(Version="2012-10-17", Statement=dict(
            Principal="*", Effect="Deny", Action=["s3:GetObject", "s3:PutObject"], Resource="arn:aws:s3:::archive/*"))))
        reject("AccessDenied", writer.put_object_annotation, **note, AnnotationPayload=b"blocked")
        reject("AccessDenied", reader.list_object_annotations, **obj)
    (root / "next").write_bytes(os.urandom(32))
    shutil.copyfile(profile, root / "old.json")
    profile.write_text(json.dumps(dict(json.loads(profile.read_text()), db_key_file=str(root / "next"))))
    env.update(CUTIE_DATA=str(root / "restore"), CUTIE_SECURITY_FILE=str(profile))
    subprocess.run([binary, "--encrypt-copy", root / "db" / "cutie.db", root / "old.json"], env=env, check=True, timeout=30)
    assert json.loads(subprocess.check_output([binary, "--check-all"], env=env, timeout=15))["verified"]
    with (root / "audit").open("ab") as log, server(root / "restore", security=root, error_log=log) as (s3, _):
        assert s3.get_object_annotation(**note, VersionId=version)["AnnotationPayload"].read() == text
        reject("AccessDenied", s3.delete_object_annotation, **note, VersionId=version)
    raw = (root / "audit").read_bytes()
    assert text not in raw and b"review." not in raw and b"annotation_query_sha256" in raw
    print("Encrypted annotations, scoped roles, legal hold, policy and key rotation passed")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    with start(root) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"parent")
        s3.put_object_annotation(**obj, AnnotationName="a0", AnnotationPayload=b"ok")
    # Fill the remaining slots on an offline fixture only.
    with sqlite3.connect(root / "cutie.db") as db:
        db.executemany("""INSERT INTO annotations SELECT bucket,key,version,?,live,seq,payload,
                          etag,modified,algorithm,digest FROM annotations WHERE name='a0'""",
                       [(f"a{n}",) for n in range(1, 1000)])
    with start(root) as (s3, _, _):
        reject("AnnotationLimitExceeded", s3.put_object_annotation, **obj, AnnotationName="extra", AnnotationPayload=b"x")
        s3.put_object_annotation(**obj, AnnotationName="a0", AnnotationPayload=b"updated")
        s3.copy_object(**copy, CopySource=obj, AnnotationDirective="COPY")
        assert s3.list_object_annotations(**copy)["AnnotationCount"] == 1000
        assert s3.get_object_annotation(**copy, AnnotationName="a0")["AnnotationPayload"].read() == b"updated"
    print("Annotation count limit, replacement and 1000-row copy passed")
