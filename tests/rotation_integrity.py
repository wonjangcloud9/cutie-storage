"""Compare stopped conversion fixtures, including metadata invisible to an object count."""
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

from botocore.exceptions import ClientError

from local_store import binary, start, test_certificate
from recovery import server


def run(folder, *args, profile=None, success=True):
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32),
               CUTIE_DATA=str(folder))
    env.pop("CUTIE_SECURITY_FILE", None)
    if profile:
        env["CUTIE_SECURITY_FILE"] = str(profile)
    proc = subprocess.run([binary, *args], env=env, capture_output=True, timeout=60)
    assert (proc.returncode == 0) == success, (args, proc.stdout, proc.stderr)
    assert b"private-reports" not in proc.stdout + proc.stderr
    assert b"private-name" not in proc.stdout + proc.stderr
    return proc.stdout


def reject(call, *, status=501, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == status, e
    else:
        raise AssertionError("Unexpected success")


def check_headers(s3, obj, pending):
    # Use only random fixture material. Even an incomplete SSE request must fail closed.
    fake = secrets.token_hex(16)
    reject(s3.put_object, **obj, Body=b"ignored", SSEKMSKeyId=fake)
    reject(s3.put_object, **obj, Body=b"ignored", BucketKeyEnabled=True)
    reject(s3.put_object, **obj, Body=b"ignored", ServerSideEncryption="AES256")
    reject(s3.create_multipart_upload, **obj, ServerSideEncryption="aws:kms")
    # Incomplete SSE-C headers on a read are an argument error, as in S3.
    reject(s3.get_object, status=400, **obj, SSECustomerKey=fake)
    reject(s3.head_object, status=400, **obj, SSECustomerKey=fake)
    reject(s3.get_object_attributes, **obj, ObjectAttributes=["ETag"], SSECustomerKey=fake)
    reject(s3.upload_part, status=403, **pending, PartNumber=1, Body=b"ignored", SSECustomerKey=fake)
    reject(s3.upload_part_copy, **pending, PartNumber=1, CopySource=obj, CopySourceSSECustomerKey=fake)
    reject(s3.copy_object, **obj, CopySource=obj, CopySourceSSECustomerKey=fake)
    return fake


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    source = root / "plain"
    db = source / "cutie.db"
    obj = dict(Bucket="private-reports", Key="private-name")
    body = os.urandom(524301)
    part_body = os.urandom(262155)
    tags = dict(TagSet=[dict(Key="team", Value="reports")])
    policy = json.dumps(dict(Version="2012-10-17", Statement=dict(Effect="Deny", Principal="*",
                        Action="s3:DeleteObject", Resource="arn:aws:s3:::private-reports/private-name")))
    with start(source, Path(os.getenv("CUTIE_PRE_ROTATION_BIN", binary))) as (s3, _, _):
        s3.create_bucket(Bucket="other")
        s3.put_object(Bucket="other", Key="gone", Body=b"x")
        s3.put_object(Bucket="other", Key="zero", Body=b"")
        s3.delete_object(Bucket="other", Key="gone")
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        version = s3.put_object(**obj, Body=body, ObjectLockLegalHoldStatus="ON", Tagging="state=old")
        held = dict(**obj, VersionId=version["VersionId"])
        s3.delete_object(**obj)
        s3.put_object(**obj, Body=b"latest")
        pending = dict(**obj, UploadId=s3.create_multipart_upload(
            **obj, ObjectLockLegalHoldStatus="ON", Tagging="state=pending", ChecksumAlgorithm="SHA256")["UploadId"])
        part = s3.upload_part(**pending, PartNumber=1, Body=part_body, ChecksumAlgorithm="SHA256")
        s3.put_bucket_tagging(Bucket=obj["Bucket"], Tagging=tags)
        s3.put_bucket_policy(Bucket=obj["Bucket"], Policy=policy)
    with start(source) as (s3, _, _):
        check_headers(s3, obj, pending)
        assert s3.get_object(**obj)["Body"].read() == b"latest"
    original = hashlib.sha256(db.read_bytes()).digest()
    report = json.loads(run(source, "--check-all"))
    assert report == dict(verified=True, buckets=2, failed_buckets=0, pending_uploads=1,
                          verified_bytes=len(body) + 12 + len(part_body)), report
    run(source, "--verify-copy", db, success=False)
    alias = root / "linked"
    alias.mkdir()
    os.link(db, alias / "cutie.db")
    if os.name == "posix":
        run(alias, "--verify-copy", db, success=False)
    (alias / "cutie.db").unlink()
    test_certificate(root / "cert", root / "private")
    keys = []
    for name in ("first", "second"):
        key = root / (name + ".key")
        key.write_bytes(os.urandom(32))
        profile = root / (name + ".json")
        profile.write_text(json.dumps(dict(certificate=str(root / "cert"), private_key=str(root / "private"),
            db_key_file=str(key), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            users=[], protected_buckets=[])))
        keys.append(profile)
    first, second = keys
    converted, rotated = root / "encrypted", root / "new"
    run(converted, "--encrypt-copy", db, profile=first)
    encrypted = converted / "cutie.db"
    baseline = hashlib.sha256(encrypted.read_bytes()).digest()
    for index, (args, target) in enumerate([
        ([encrypted], second), ([encrypted, first], first),
        ([encrypted, second], first), ([db, first], second), ([encrypted, first], None),
    ]):
        rejected = root / f"rotation-{index}"
        run(rejected, "--rotate-key", *args, profile=target, success=False)
        assert not (rejected / "cutie.db").exists()
    status, receipt = map(json.loads, run(rotated, "--rotate-key", encrypted, first, profile=second).splitlines())
    assert status == report
    final = rotated / "cutie.db"
    assert receipt == {"snapshot_sha256": hashlib.sha256(final.read_bytes()).hexdigest(),
                       "bytes": final.stat().st_size}
    restored = root / "restored"
    run(restored, "--restore-snapshot", final, receipt["snapshot_sha256"], profile=second)
    assert json.loads(run(restored, "--check-all", profile=second)) == report
    run(rotated, "--rotate-key", encrypted, first, profile=second, success=False)
    assert hashlib.sha256(encrypted.read_bytes()).digest() == baseline
    assert hashlib.sha256(final.read_bytes()).hexdigest() == receipt["snapshot_sha256"]
    assert run(rotated, "--verify-copy", db, profile=second) == b"Logical copy verified\n"
    run(rotated, "--verify-copy", converted / "cutie.db", first, profile=second)
    run(rotated, "--verify-copy", converted / "cutie.db", second, profile=second, success=False)
    run(rotated, "--check-all", profile=first, success=False)
    assert json.loads(run(rotated, "--check-all", profile=second)) == report
    if os.name == "posix":
        assert not (rotated / "cutie.db").stat().st_mode & 0o077

    for index, sql in enumerate([
        "UPDATE history SET hold=0 WHERE hold=1",
        "DELETE FROM history_tags",
        "DELETE FROM upload_locks",
        "DELETE FROM upload_tags",
        "DELETE FROM bucket_settings WHERE kind='policy'",
        "UPDATE owner_identity SET id='other'",
        "UPDATE sqlite_sequence SET seq=seq+100 WHERE name='history'",
        "UPDATE history SET data=zeroblob(length(data)) WHERE hold=1",
        "UPDATE upload_parts SET data=zeroblob(length(data))",
        "UPDATE objects SET data=zeroblob(length(data)) WHERE key='private-name'",
        "DROP TABLE bucket_settings",
    ]):
        target = root / str(index)
        shutil.copytree(source, target)
        conn = sqlite3.connect(target / "cutie.db")
        conn.create_function("cutie_history_writer", 0, lambda: 1)
        with conn:
            assert conn.execute(sql).rowcount != 0
        conn.close()
        run(target, "--verify-copy", db, success=False)
        if "zeroblob" in sql:
            rejected = json.loads(run(target, "--check-all", success=False))
            assert not rejected["verified"] and rejected["failed_buckets"] == 1
            # Even an identical logical copy fails verification before publication.
            damaged = root / f"preexisting-{index}"
            run(damaged, "--encrypt-copy", target / "cutie.db", profile=first, success=False)
            assert not (damaged / "cutie.db").exists()
            run(root / f"legacy-{index}", "--encrypt-legacy-copy", target / "cutie.db", profile=first, success=False)
            refused = root / f"reject-{index}"
            run(refused, "--rotate-key", damaged / "cutie.encrypting", first, profile=second, success=False)
            assert not (refused / "cutie.db").exists() and (refused / "cutie.encrypting").exists()
    # A source that cannot be validated must never receive a published destination.
    invalid = root / "invalid"
    shutil.copytree(source, invalid)
    with sqlite3.connect(invalid / "cutie.db") as conn:
        conn.execute("CREATE TABLE unkeyed_fixture(value TEXT)")
    candidate = root / "candidate"
    run(candidate, "--encrypt-copy", invalid / "cutie.db", profile=second, success=False)
    assert not (candidate / "cutie.db").exists() and (candidate / "cutie.encrypting").exists()
    assert original == hashlib.sha256(db.read_bytes()).digest()

    shutil.copyfile(second, root / "profile.json")
    with (root / "audit").open("wb") as log, server(rotated, security=root, error_log=log) as (s3, _):
        if os.name == "posix":
            busy = root / "busy"
            run(busy, "--rotate-key", rotated / "cutie.db", second, profile=first, success=False)
            assert not (busy / "cutie.db").exists() and not (busy / "cutie.encrypting").exists()
        fake = check_headers(s3, obj, pending)
        assert s3.get_object(**held)["Body"].read() == body
        assert s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON"
        assert s3.get_bucket_tagging(Bucket=obj["Bucket"])["TagSet"] == tags["TagSet"]
        assert s3.get_bucket_policy(Bucket=obj["Bucket"])["Policy"] == policy
        assert len(s3.list_object_versions(Bucket=obj["Bucket"])["Versions"]) == 2
        assert len(s3.list_multipart_uploads(Bucket=obj["Bucket"])["Uploads"]) == 1
        s3.complete_multipart_upload(**pending, MultipartUpload=dict(Parts=[dict(
            PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])]))
        assert s3.get_object(**obj)["Body"].read() == part_body
        assert s3.get_object_legal_hold(**obj)["LegalHold"]["Status"] == "ON"
        assert s3.get_object_tagging(**obj)["TagSet"] == [dict(Key="state", Value="pending")]
    log = (root / "audit").read_bytes()
    assert fake.encode() not in log and base64.b64encode(fake.encode()) not in log
    print("Rotation, two buckets, 11 inconsistent copies, held versions, pending parts and SSE rejection passed")


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    source = dict(Bucket="archive", Key="private-name")
    target = dict(Bucket="archive", Key="target")
    with start(root) as (s3, _, _):
        s3.create_bucket(Bucket="archive")
        upload = s3.create_multipart_upload(**source, ChecksumAlgorithm="CRC32")
        part = s3.upload_part(**source, UploadId=upload["UploadId"], PartNumber=1, Body=b"source")
        s3.complete_multipart_upload(**source, UploadId=upload["UploadId"], MultipartUpload=dict(
            Parts=[dict(PartNumber=1, ETag=part["ETag"], ChecksumCRC32=part["ChecksumCRC32"])]))
        dest = dict(**target, UploadId=s3.create_multipart_upload(**target)["UploadId"])
        before = s3.upload_part(**dest, PartNumber=1, Body=b"retain")
    with sqlite3.connect(root / "cutie.db") as conn:
        conn.execute("UPDATE object_parts SET crc32='incorrect'")
    assert json.loads(run(root, "--check-all", success=False))["failed_buckets"] == 1
    with start(root) as (s3, _, _):
        try:
            s3.upload_part_copy(**dest, PartNumber=1, CopySource=source)
        except ClientError as e:
            assert e.response["Error"]["Code"] == "BadDigest", e
        else:
            raise AssertionError("Expected part checksum rejection")
        assert s3.list_parts(**dest)["Parts"][0]["ETag"] == before["ETag"]
    print("Corrupted CRC32 rejected during full source part copy, staged part retained")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    bucket = dict(Bucket="range-copy")
    source = dict(**bucket, Key="live")
    payload = b"z" * (6 * 1024**2)
    with start(root) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**source, Body=payload, ChecksumAlgorithm="SHA256")
        archive = dict(Bucket="held-copy")
        s3.create_bucket(**archive, ObjectLockEnabledForBucket=True)
        history = dict(**archive, Key="retained")
        held = s3.put_object(**history, Body=payload, ObjectLockLegalHoldStatus="ON")["VersionId"]
        s3.put_object(**history, Body=b"next")
        destination = dict(**bucket, Key="resume")
        dest = dict(**destination, UploadId=s3.create_multipart_upload(**destination)["UploadId"])
        prior = s3.upload_part(**dest, PartNumber=1, Body=b"retained part")
    with sqlite3.connect(root / "cutie.db") as conn:
        for table, key in (("objects", "live"), ("history", "retained")):
            row, = conn.execute(f"SELECT rowid FROM {table} WHERE key=? AND length(data)=?",
                                (key, len(payload))).fetchone()
            with conn.blobopen(table, "data", row) as blob:
                blob.write(b"x")
    with start(root) as (s3, _, _):
        for damaged in (source, dict(**history, VersionId=held)):
            try:
                s3.upload_part_copy(**dest, PartNumber=1, CopySource=damaged, CopySourceRange="bytes=0-99")
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "BadDigest", exc
            else:
                raise AssertionError("range copied from a damaged object")
            assert s3.list_parts(**dest)["Parts"][0]["ETag"] == prior["ETag"]
            assert s3.get_part(**dest, PartNumber=1)["Body"].read() == b"retained part"
        assert s3.get_object_legal_hold(**history, VersionId=held)["LegalHold"]["Status"] == "ON"
    print("Damaged live and held source ranges rejected without replacing the pending part")
