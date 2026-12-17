"""Use only private, temporary binary providers to exercise local KMS envelopes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import binary
from recovery import server, secret
from sealed_parts import setup


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call.__name__)


def settings(arn):
    return dict(ObjectEncryption=dict(SSEKMS=dict(KMSKeyArn=arn)))


def check(s3, obj, arn, data, before):
    head = s3.head_object(**obj)
    reply = s3.get_object(**obj)
    for result in (head, reply):
        assert result["ServerSideEncryption"] == "aws:kms"
        assert result["SSEKMSKeyId"] == arn
        for field in ("ETag", "ContentLength", "LastModified", "Metadata"):
            assert result[field] == before[field]
    assert reply["Body"].read() == data
    assert s3.get_object(**obj, Range="bytes=262139-262150")["Body"].read() == data[262139:262151]


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
    root = Path(folder).resolve()
    live = root / "live"
    profile = setup(root / "primary")
    backup = setup(root / "backup")
    config = root / "object-kms.json"
    os.environ["CUTIE_OBJECT_KMS_CONFIG"] = str(config)
    first = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"
    second = first.replace("11111111-", "22222222-")
    providers = {}
    for n, arn in enumerate((first, second)):
        path = root / f"local-{n}"
        path.write_bytes(os.urandom(32))
        path.chmod(0o600)
        providers[arn] = ["/bin/cat", str(path)]
    config.write_text(json.dumps(providers))
    config.chmod(0o600)
    b = dict(Bucket="office")
    obj = dict(**b, Key="report")
    data = os.urandom(524289)

    def command(dest, security, *args, fail=False):
        env = dict(os.environ, CUTIE_DATA=str(dest), CUTIE_SECURITY_FILE=str(security),
                   CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret, CUTIE_BIND="127.0.0.1:0")
        proc = subprocess.run([binary, *args], env=env, capture_output=True, timeout=30)
        assert (proc.returncode != 0) == fail, (args, proc.stderr[-300:])
        return proc.stdout

    with server(live, security=profile.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(**b)
        s3.put_object(**obj, Body=data, Metadata={"check": "unchanged"})
        before = s3.head_object(**obj)
        assert before["ServerSideEncryption"] == "AES256"
        reject("AccessDenied", s3.update_object_encryption, **obj, **settings(first.replace("11111111-", "33333333-")))
        reject("NotImplemented", s3.update_object_encryption, **obj, VersionId="null", **settings(first))
        deny = dict(Version="2012-10-17", Statement=[
            dict(Effect="Deny", Principal="*", Action="s3:UpdateObjectEncryption",
                 Resource="arn:aws:s3:::office/report")
        ])
        s3.put_bucket_policy(**b, Policy=json.dumps(deny))
        reject("AccessDenied", s3.update_object_encryption, **obj, **settings(first))
        s3.delete_bucket_policy(**b)
        s3.update_object_encryption(**obj, **settings(first))
        check(s3, obj, first, data, before)
        reject("AccessDenied", s3.put_object, **obj, Body=b"replacement")
        reject("AccessDenied", s3.copy_object, **b, Key="copy", CopySource=obj)
        upload = s3.create_multipart_upload(**b, Key="parts")
        part = dict(**b, Key="parts", UploadId=upload["UploadId"])
        reject("AccessDenied", s3.upload_part_copy, **part, PartNumber=1, CopySource=obj)
        s3.abort_multipart_upload(**part)
        reject("AccessDenied", s3.put_bucket_versioning, **b, VersioningConfiguration={"Status":"Enabled"})
        s3.put_object(**b, Key="other", Body=b"unmodified")
        reject("AccessDenied", s3.copy_object, **obj, CopySource=dict(**b, Key="other"))
        s3.create_bucket(Bucket="locked", ObjectLockEnabledForBucket=True)
        s3.put_object(Bucket="locked", Key="object", Body=b"locked")
        reject("InvalidBucketState", s3.update_object_encryption, Bucket="locked", Key="object", **settings(first))
    with server(live, security=profile.parent, error_log=subprocess.DEVNULL) as (s3, _):
        check(s3, obj, first, data, before)
        s3.update_object_encryption(**obj, **settings(second))
        check(s3, obj, second, data, before)
    config.write_text(json.dumps({second: providers[second]}))
    assert json.loads(command(live, profile, "--check-all"))["verified"]
    clone = root / "clone"
    source = (live / "cutie.db", profile)
    command(clone, backup, "--encrypt-copy", *source)
    command(clone, backup, "--verify-copy", *source)
    command(root / "blocked", backup, "--rotate-body-keys", *source, fail=True)
    assert not (root / "blocked" / "cutie.db").exists()
    with patch.dict(os.environ):
        del os.environ["CUTIE_OBJECT_KMS_CONFIG"]
        command(live, profile, "--check-all", fail=True)
        command(clone, backup, "--verify-copy", *source, fail=True)
        command(live, profile, fail=True)
    config.write_text(json.dumps({second: providers[first]}))
    command(live, profile, "--check-all", fail=True)
    command(clone, backup, "--verify-copy", *source, fail=True)
    config.write_text(json.dumps({second: providers[second]}))
    with server(clone, security=backup.parent, error_log=subprocess.DEVNULL) as (s3, _):
        check(s3, obj, second, data, before)
        assert s3.get_object(**b, Key="other")["Body"].read() == b"unmodified"
    print("Local KMS wrapping, rewrap, range, copy controls, missing/wrong provider and recovery passed")
