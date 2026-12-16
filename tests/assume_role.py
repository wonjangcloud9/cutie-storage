"""Local STS role trust, native profiles, identity boundaries and staged-upload continuity."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import binary, test_certificate
from recovery import secret, server


ACCOUNT = "123456789012"
PREFIX = f"arn:aws:iam::{ACCOUNT}:role/"
EXTERNAL = "tenant+" + secrets.token_hex(16) + "/test:1"
SESSION = "report+daily@example.com"
ROLE = dict(RoleArn=PREFIX + "Publish", RoleSessionName=SESSION, ExternalId=EXTERNAL)


def sdk(name, service="sts"):
    if isinstance(name, dict):
        credentials = dict(aws_access_key_id=name["AccessKeyId"], aws_secret_access_key=name["SecretAccessKey"],
                           aws_session_token=name["SessionToken"])
    else:
        credentials = dict(aws_access_key_id=name, aws_secret_access_key=secret if name == "test" else (root/name).read_text())
    return boto3.client(service, region_name="us-east-1", endpoint_url=endpoint, verify=str(root/"cert"),
                        config=Config(retries={"max_attempts": 0}), **credentials)


def deny(call, status=403, expected="AccessDenied", **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == status, (call.__name__, status, exc.response["Error"]["Code"])
        assert exc.response["Error"]["Code"] == expected, (call.__name__, exc.response["Error"]["Code"])
        return
    raise AssertionError(call.__name__)


def profiles():
    """Both an SDK-native AssumeRole profile and a standalone process provider."""
    config = root/"config"
    shared = root/"credentials"
    shared.write_text("[source]\naws_access_key_id = issuer\naws_secret_access_key = " + (root/"issuer").read_text()+"\n")
    shared.chmod(0o600)
    external = root/"tenant"
    external.write_text(EXTERNAL)
    external.chmod(0o600)
    process = [sys.executable, str(Path("tools/session_credentials.py").resolve()), "--endpoint", endpoint,
               "--ca-file", str(root/"cert"), "--access-key", "issuer", "--secret-file", str(root/"issuer"),
               "--role-arn", PREFIX + "Publish", "--external-id-file", str(external), "--role-session-name", SESSION]
    config.write_text(f"""[profile reports]
region = us-east-1
role_arn = {PREFIX}Publish
role_session_name = {SESSION}
source_profile = source
external_id = {EXTERNAL}
[profile process]
region = us-east-1
credential_process = {shlex.join(process)}
""")
    config.chmod(0o600)
    env = dict(HOME=str(root), PATH=os.environ["PATH"], AWS_CONFIG_FILE=str(config), AWS_PAGER="",
               AWS_SHARED_CREDENTIALS_FILE=str(shared), AWS_EC2_METADATA_DISABLED="true",
               AWS_ENDPOINT_URL_STS=endpoint, AWS_ENDPOINT_URL_S3=endpoint, AWS_CA_BUNDLE=str(root/"cert"),
               AWS_MAX_ATTEMPTS="1", HTTPS_PROXY="http://127.0.0.1:1", NO_PROXY="127.0.0.1,localhost")
    for profile, method in (("reports", "assume-role"), ("process", "custom-process")):
        env["AWS_PROFILE"] = profile
        with patch.dict(os.environ, env, clear=True):
            session = boto3.Session()
            assert session.get_credentials().method == method
            assert session.client("s3").get_object(**obj)["Body"].read() == b"held"
            identity = session.client("sts").get_caller_identity()
            assert identity["Arn"] == f"arn:aws:sts::{ACCOUNT}:assumed-role/Publish/{SESSION}"
        if os.getenv("CUTIE_SESSION_CLI") == "1":
            result = subprocess.run(["aws", "--profile", profile, "s3api", "get-object", "--bucket", "archive",
                                     "--key", "receipt", root/profile], env=env, timeout=30, capture_output=True)
            assert result.returncode == 0 and (root/profile).read_bytes() == b"held", profile
            print("CLI profile passed", method)


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root/"cert", root/"private")
    (root/"key").write_bytes(os.urandom(32))
    users = []
    for name in ("issuer", "replacement", "peer", "viewer", "static"):
        path = root/name
        path.write_text(secrets.token_hex(32))
        path.chmod(0o600)
        users.append(dict(access_key=name, name="job" if name in ("issuer", "replacement") else name,
                          role="reader" if name == "static" else "issuer", secret_file=str(path),
                          buckets=["archive"] if name == "static" else []))
    grant = dict(name="Publish", role="writer", trusted_access_keys=["issuer", "peer", "replacement"],
                 buckets=["archive", "staging"], external_id=EXTERNAL)
    roles = [grant, dict(grant, name="Separate"), dict(name="Read", role="reader", buckets=["archive"],
                                                      trusted_access_keys=["viewer"], max_session_seconds=7200)]
    cfg = dict(certificate=str(root/"cert"), private_key=str(root/"private"), db_key_file=str(root/"key"),
               hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1", users=users, bucket_owner_id=ACCOUNT,
               assume_roles=roles, protected_buckets=[])
    profile = root/"profile.json"

    def invalid(**changes):
        profile.write_text(json.dumps({**cfg, **changes}))
        env = dict(os.environ, CUTIE_SECURITY_FILE=str(profile), CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret,
                   CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(root/"invalid"))
        result = subprocess.run([binary], env=env, timeout=6, capture_output=True)
        assert result.returncode and b"HTTPS" not in result.stdout

    invalid(bucket_owner_id=None)
    invalid(assume_roles=[])
    for change in (dict(buckets=["archive"]), dict(session_tokens=True), dict(name="assumed-role/collision")):
        invalid(users=[dict(users[0], **change), *users[1:]])
    for change in (dict(trusted_access_keys=[]), dict(trusted_access_keys=["static"]), dict(role="issuer"),
                   dict(trusted_access_keys=["unknown"]), dict(trusted_access_keys=["issuer","issuer"]),
                   dict(max_session_seconds=3599), dict(max_session_seconds=43201), dict(external_id=None),
                   dict(buckets=["*"]), dict(buckets=[]), dict(name="bad/name"), dict(name="read")):
        invalid(assume_roles=[*roles, dict(grant, **{"name": "Check", **change})])
    profile.write_text(json.dumps(cfg))
    obj = dict(Bucket="archive", Key="receipt")
    with (root/"audit").open("wb") as log, server(root/"data", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        admin.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        admin.create_bucket(Bucket="outside")
        admin.create_bucket(Bucket="staging")
        held = admin.put_object(**obj, Body=b"held", ObjectLockLegalHoldStatus="ON")["VersionId"]
        sts = sdk("issuer")
        deny(sdk("issuer","s3").get_object, **obj)
        deny(sts.get_session_token)
        for key in ("static", "viewer", "test"):
            deny(sdk(key).assume_role, **ROLE)
        deny(sts.assume_role, RoleArn=ROLE["RoleArn"], RoleSessionName=SESSION)
        for change in (dict(ExternalId="different"), dict(RoleArn=PREFIX + "Missing"),
                       dict(RoleArn="arn:aws:iam::999999999999:role/Publish")):
            deny(sts.assume_role, **{**ROLE, **change})
        for change in (dict(DurationSeconds=3601), dict(RoleSessionName="bad/name"), dict(Policy="{}"),
                       dict(Tags=[dict(Key="service",Value="ignored")]), dict(SourceIdentity="job")):
            deny(sts.assume_role, 400, "ValidationError", **{**ROLE, **change})
        start = int(time.time())
        issued = sts.assume_role(**ROLE)
        credentials = issued["Credentials"]
        assert start+3600 <= credentials["Expiration"].timestamp() <= time.time()+3600
        identity = sdk(credentials).get_caller_identity()
        assert identity["Arn"] == issued["AssumedRoleUser"]["Arn"] == f"arn:aws:sts::{ACCOUNT}:assumed-role/Publish/{SESSION}"
        assert identity["UserId"] == issued["AssumedRoleUser"]["AssumedRoleId"]
        deny(sdk(credentials).assume_role, **ROLE)
        deny(sdk(credentials).get_session_token)
        writer = sdk(credentials,"s3")
        assert writer.get_object(**obj)["Body"].read() == b"held"
        deny(writer.delete_object, **obj, VersionId=held)
        target = dict(Bucket="archive", Key="copied")
        writer.copy_object(**target, CopySource=obj)
        admin.put_object(Bucket="outside", Key="receipt", Body=b"private")
        deny(writer.copy_object, **target, CopySource=dict(Bucket="outside", Key="receipt"))
        assert writer.get_object(**target)["Body"].read() == b"held"
        read = sdk("viewer").assume_role(RoleArn=PREFIX+"Read",RoleSessionName=SESSION, DurationSeconds=7200)
        reader = sdk(read["Credentials"],"s3")
        assert reader.get_object(**obj)["Body"].read() == b"held"
        deny(reader.put_object, **obj, Body=b"rejected")
        pending = dict(Bucket="staging", Key="upload")
        upload = dict(**pending, UploadId=writer.create_multipart_upload(**pending)["UploadId"])
        part = dict(**upload, PartNumber=1)
        receipt = writer.upload_part(**part, Body=b"resume")
        for key, role in (("peer", "Publish"), ("issuer", "Separate")):
            delegated = sdk(key).assume_role(**dict(ROLE, RoleArn=PREFIX+role))
            other = sdk(delegated["Credentials"],"s3")
            deny(other.get_part, 404, "NoSuchUpload", **part)
            deny(other.abort_multipart_upload, 404, "NoSuchUpload", **upload)
        profiles()
    # Revoke one key, keep the logical identity and exercise a short parent deadline.
    users.pop(0)
    for role in roles[:2]:
        role["trusted_access_keys"] = ["replacement","peer"]
    deadline = int(time.time()) + 5
    users[0]["expires_at_unix"] = deadline
    profile.write_text(json.dumps(cfg))
    with (root/"audit").open("ab") as log, server(root/"data", security=root, error_log=log) as (admin, _):
        endpoint = admin.meta.endpoint_url
        deny(sdk("issuer").assume_role, **ROLE)
        deny(sdk(credentials, "s3").get_object, 403, "InvalidAccessKeyId", **obj)
        fresh = sdk("replacement").assume_role(**dict(ROLE, RoleSessionName="resumed"))["Credentials"]
        assert fresh["Expiration"].timestamp() == deadline
        writer = sdk(fresh, "s3")
        assert writer.get_part(**part)["Body"].read() == b"resume"
        writer.complete_multipart_upload(**upload, MultipartUpload={"Parts":[dict(
            PartNumber=1, ETag=receipt["ETag"], ChecksumCRC32=receipt["ChecksumCRC32"])]})
        assert admin.get_object(**pending)["Body"].read() == b"resume"
        assert admin.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"] == "ON"
        time.sleep(max(0, deadline + 0.1 - time.time()))
        deny(sdk(fresh).get_caller_identity)
        deny(sdk("replacement").assume_role, **ROLE)
    raw = (root/"audit").read_text()
    assert EXTERNAL not in raw and SESSION not in raw and (root/"issuer").read_text() not in raw
    assert all(credentials[k] not in raw for k in ("AccessKeyId", "SecretAccessKey", "SessionToken"))
    events = [json.loads(line) for line in raw.splitlines() if line.startswith("{")]
    fp = lambda value: hashlib.sha256(value.encode()).hexdigest()
    record = next(e for e in events if e.get("result",{}).get("issued_access_key_sha256") == fp(credentials["AccessKeyId"]))
    assert record["request"]["access_key_sha256"] == fp("issuer")
    assert record["request"]["role_arn_sha256"] == fp(ROLE["RoleArn"])
    assert record["request"]["role_session_sha256"] == fp(SESSION)
    assert any(e["request"]["actor"] == "assumed-role/123456789012/Publish/job" for e in events if e.get("request"))
    print("AssumeRole trust, profiles, ownership, WORM, restart, revocation, expiry and audit passed")
