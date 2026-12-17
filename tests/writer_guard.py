"""Single-host handoff between independent encrypted stores and three database keys and monitoring tokens."""

from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from unittest.mock import patch

from botocore.exceptions import ClientError

from local_store import binary, test_certificate
from recovery import server


def tool(*args):
    return subprocess.run(
        [sys.executable, "tools/writer_guard.py", guard, *args], capture_output=True, timeout=10
    )


def grant(writer, generation, data):
    return dict(directory=str(guard), data_directory=str(data), writer=writer, generation=generation)


def configure(name, authorization):
    folder = root / name
    if not folder.exists():
        folder.mkdir()
        test_certificate(folder / "cert", folder / "private")
        (folder / "key").write_bytes(secrets.token_bytes(32))
        (folder / "token").write_text(secrets.token_hex(32))
    profile = dict(
        metrics_token_file=str(folder / "token"),
        certificate=str(folder / "cert"),
        private_key=str(folder / "private"),
        db_key_file=str(folder / "key"),
        users=[],
        protected_buckets=[],
        hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
    )
    if authorization != "bootstrap":
        profile["writer_guard"] = authorization
    (folder / "profile.json").write_text(json.dumps(profile))
    return folder


def check_monitoring(client, active, *others):
    # Connect directly to the temporary listener and never follow redirects with a token.
    url = urlsplit(client.meta.endpoint_url)
    context = ssl.create_default_context(cafile=str(active / "cert"))
    for profile in (active, *others):
        conn = HTTPSConnection(url.hostname, url.port, context=context, timeout=5)
        try:
            bearer = "Bearer " + (profile / "token").read_text()
            conn.request("GET", "/_cutie/metrics", headers={"Authorization": bearer})
            response = conn.getresponse()
            body = response.read()
            if profile == active:
                assert response.status == 200 and b'filter_id="owner"' in body
            else:
                assert response.status == 401 and b'filter_id="owner"' not in body
        finally:
            conn.close()


def command(data, security, *args, refuse=False):
    env = dict(
        os.environ,
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secrets.token_hex(32),
        CUTIE_DATA=str(data),
        CUTIE_SECURITY_FILE=str(security / "profile.json"),
        CUTIE_BIND="127.0.0.1:0",
    )
    result = subprocess.run([binary, *args], env=env, capture_output=True, timeout=15)
    if refuse:
        assert result.returncode and b"HTTPS " not in result.stdout, result.stderr
        return result.stderr
    assert not result.returncode, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


def copy(source, source_profile, archive, standby, restored):
    receipt = command(archive, standby, "--snapshot", source / "cutie.db", source_profile / "profile.json")
    sha = receipt["snapshot_sha256"]
    assert command(restored, standby, "--restore-snapshot", archive / "cutie.db", sha) == receipt
    assert command(restored, standby, "--check-all")["verified"]
    return sha


if os.name != "posix":
    sys.exit("writer guard acceptance needs Unix")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).resolve()
    guard = root / "guard"
    primary, secondary, returned = root / "primary", root / "secondary", root / "returned"
    a = configure("a", "bootstrap")
    b = configure("b", grant("standby", 2, secondary))
    obj = dict(Bucket="guard-test", Key="held")
    bucket = {"Bucket":obj["Bucket"]}
    rule = {"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}
    with patch.dict(os.environ,CUTIE_SEAL_BODIES="1"), server(primary, security=a, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket=obj["Bucket"], ObjectLockEnabledForBucket=True)
        s3.put_bucket_metrics_configuration(Bucket=obj["Bucket"], Id="owner", MetricsConfiguration={"Id": "owner"})
        check_monitoring(s3, a, b)
        ver = s3.put_object(**obj, Body=b"before", ObjectLockLegalHoldStatus="ON")["VersionId"]
    active = dict(writer="primary", generation=1)
    assert json.loads(tool("init", "primary").stdout) == active
    assert tool("init", "standby").returncode
    for malformed in [None, {}, grant("bad name", 1, primary), grant("primary", 0, primary)]:
        command(primary, configure("a", malformed), refuse=True)
    configure("a", grant("primary", 1, primary))
    assert b"existing database" in command(root / "missing", a, refuse=True)
    assert not (root / "missing").exists()
    record = guard / "writer.json"
    saved = record.read_bytes()
    for malformed in [b"{}", b"x" * 257, saved + saved]:
        record.write_bytes(malformed)
        command(primary, a, refuse=True)
        assert tool("transfer", "primary", "1", "standby").returncode
    record.unlink()
    (root / "link").write_bytes(saved)
    record.symlink_to(root / "link")
    command(primary, a, refuse=True)
    assert tool("transfer", "primary", "1", "standby").returncode
    record.unlink()
    record.write_bytes(saved)
    switch = ("transfer", "primary", "1", "standby")
    with server(primary, security=a, error_log=subprocess.DEVNULL) as (s3, proc):
        s3.put_bucket_encryption(**bucket, ServerSideEncryptionConfiguration={"Rules":[rule]})
        policy = dict(Effect="Deny", Principal="*", Action="s3:PutObject", Resource="arn:aws:s3:::guard-test/*",
                      Condition={"StringNotEquals":{"s3:x-amz-server-side-encryption":"AES256"}})
        s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(Version="2012-10-17", Statement=[policy])))
        upload = s3.create_multipart_upload(
            **obj, ServerSideEncryption="AES256", ChecksumAlgorithm="CRC64NVME", ObjectLockLegalHoldStatus="ON"
        )
        session = dict(**obj, UploadId=upload["UploadId"])
        part = s3.upload_part(**session, PartNumber=1, Body=b"123456789", ChecksumCRC64NVME="rosUhgp5mIg=")
        sha = copy(primary, a, root / "snapshot", b, secondary)
        assert b"busy" in command(secondary, b, refuse=True)
        assert b"busy" in tool(*switch).stderr
        with server(root / "snapshot", security=b, snapshot=sha, error_log=subprocess.DEVNULL) as (reader, _):
            check_monitoring(reader, b, a)
            assert reader.get_object(**obj)["Body"].read() == b"before"
        assert record.read_bytes() == saved
        proc.kill()
        proc.wait(timeout=5)
    assert b"not authorized" in command(secondary, b, refuse=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: tool(*switch), range(16)))
    assert sum(r.returncode == 0 for r in results) == 1
    assert json.loads(tool("check").stdout) == dict(writer="standby", generation=2)
    assert tool(*switch).returncode
    assert b"not authorized" in command(primary, a, refuse=True)
    assert b"directory mismatch" in command(primary, b, refuse=True)
    c = configure("c", grant("primary", 3, returned))
    with server(secondary, security=b, error_log=subprocess.DEVNULL) as (s3, _):
        check_monitoring(s3, b, a, c)
        assert s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]["BucketKeyEnabled"] is False
        s3.delete_bucket_encryption(**bucket)
        done = s3.complete_multipart_upload(
            **session, MultipartUpload=dict(Parts=[dict(PartNumber=1, ETag=part["ETag"])])
        )
        assert done["ChecksumCRC64NVME"] == "rosUhgp5mIg="
        assert b"busy" in command(primary, a, refuse=True)
        copy(secondary, b, root / "next", c, returned)
    assert json.loads(tool("transfer", "standby", "2", "primary").stdout)["generation"] == 3
    for path, profile in [(primary, a), (secondary, b)]:
        assert b"not authorized" in command(path, profile, refuse=True)
    with server(returned, security=c, error_log=subprocess.DEVNULL) as (s3, _):
        check_monitoring(s3, c, a, b)
        restored = s3.get_bucket_encryption(**bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
        assert "BucketKeyEnabled" not in restored and restored["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]=="AES256"
        try:
            s3.put_object(**obj, Body=b"unapproved")
        except ClientError as exc:
            assert exc.response["Error"]["Code"]=="AccessDenied"
        else:
            raise AssertionError("encryption policy lost on failback")
        print("Writer handoff preserved explicit initiation and enforced the policy after encryption reset")
        assert s3.get_object(**obj)["Body"].read() == b"123456789"
        assert s3.get_object(**obj, VersionId=ver)["Body"].read() == b"before"
        for version in (ver, done["VersionId"]):
            try:
                s3.delete_object(**obj, VersionId=version)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("deleted held version")
    print(
        "Single-host writer guard: crash, competing transfers, token isolation, resumed upload and held failback passed"
    )
