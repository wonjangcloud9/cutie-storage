"""Check compatibility opt-ins and revocation on a disposable loopback server."""
import base64
import hmac
import json
import os
import secrets
import tempfile
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from local_store import start


def check(url, expected, **kwargs):
    try:
        with urlopen(Request(url, **kwargs), timeout=5) as response:
            status = response.status
    except HTTPError as error:
        status = error.code
        error.close()
    assert status in expected, (url, status, expected)


def post(url, secret, *, bucket="public-test", year=2099, size=3, duplicate=False, target=None):
    conditions = [{"bucket": bucket}, {"key": "form"}, ["content-length-range", 1, size]]
    policy = json.dumps(dict(expiration=f"{year}-01-01T00:00:00Z", conditions=conditions))
    encoded = base64.b64encode(policy.encode())
    signature = base64.b64encode(hmac.digest(secret.encode(), encoded, "sha1"))
    fields = [("key", "form"), ("AWSAccessKeyId", "test"), ("policy", encoded.decode()),
              ("signature", signature.decode())]
    if target:
        fields.append(("bucket", target))
    if duplicate:
        fields.append(("KEY", "form"))
    body = "".join(f'--abc\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                   for k, v in fields)
    body += '--abc\r\nContent-Disposition: form-data; name="file"; filename="f"\r\n\r\nabc\r\n--abc--\r\n'
    check(url, (403,) if target else (400, 403), data=body.encode(), headers={"Content-Type": "multipart/form-data; boundary=abc"})


secret = secrets.token_hex(32)
with tempfile.TemporaryDirectory() as root, patch.dict(
    os.environ, CUTIE_MINIO_COMPAT="1", CUTIE_COMPAT_PUBLIC="1", CUTIE_LEGACY_POST="1"
), start(root, secret=secret) as (client, _, _):
    url = client.meta.endpoint_url + "/public-test"
    bucket = dict(Bucket="public-test")
    obj = dict(**bucket, Key="file")
    client.create_bucket(**bucket)
    check(url, (403,))
    check(url + "/file", (403,), data=b"test", method="PUT")
    post(url, "invalid")
    post(url, secret, bucket="another-bucket")
    post(url, secret, year=2001)
    post(url, secret, target="another-bucket")
    post(url, secret, size=2)
    post(url, secret, duplicate=True)
    assert not client.list_objects_v2(**bucket).get("Contents")
    client.put_bucket_acl(**bucket, ACL="public-read-write")
    check(url, (200,))
    check(url + "/file", (200,), data=b"test", method="PUT")
    check(url + "/file", (403,))
    client.put_bucket_acl(**bucket, ACL="private")
    check(url, (403,))
    check(url + "/file", (403,), data=b"test", method="PUT")
    client.put_object_acl(**obj, ACL="public-read")
    check(url + "/file", (200,))
    client.put_public_access_block(**bucket, PublicAccessBlockConfiguration={
        "IgnorePublicAcls": True, "BlockPublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    check(url + "/file", (403,))
    client.delete_public_access_block(**bucket)
    check(url + "/file", (200,))
    client.put_object(**obj, Body=b"replacement")
    check(url + "/file", (403,))
print("Compatibility permissions, overwrite and signed POST rejection passed")

# The guest has a distinct SigV4 verifier and no administrative routes.
import boto3
from botocore.exceptions import ClientError


def refused(operation, **kwargs):
    try:
        operation(**kwargs)
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] in (400, 403, 501), error
    else:
        raise AssertionError(operation.__name__)


with tempfile.TemporaryDirectory() as root, patch.dict(
    os.environ, CUTIE_MINIO_COMPAT="1", CUTIE_COMPAT_PUBLIC="1",
    CUTIE_DEV_GUEST_KEY="guest", CUTIE_DEV_GUEST_SECRET=secrets.token_hex(32),
    CUTIE_DEV_ACCOUNT_ID="123456789012"
), start(root, secret=secret) as (owner, _, _):
    def identity(service, access, password):
        return boto3.client(service, endpoint_url=owner.meta.endpoint_url, region_name="us-east-1",
                            aws_access_key_id=access, aws_secret_access_key=password)

    guest = identity("s3", "guest", os.environ["CUTIE_DEV_GUEST_SECRET"])
    iam = identity("iam", "test", secret)
    assert iam.get_user()["User"]["Arn"] == "arn:aws:iam::123456789012:root"
    refused(iam.create_user, UserName="unavailable")
    refused(identity("iam", "guest", os.environ["CUTIE_DEV_GUEST_SECRET"]).get_user)
    refused(identity("iam", "test", secrets.token_hex(32)).get_user)
    refused(guest.create_bucket, **bucket)
    owner.create_bucket(**bucket)
    owner.put_object(**obj, Body=b"private")
    refused(guest.get_object, **obj)
    refused(guest.put_object, **obj, Body=b"never")
    refused(guest.list_objects_v2, **bucket)
    owner.put_bucket_acl(**bucket, ACL="public-read-write")
    assert guest.list_objects_v2(**bucket)["KeyCount"] == 1
    guest.put_object(**obj, Body=b"guest")
    refused(guest.delete_object, **obj)
    refused(guest.put_object_acl, **obj, ACL="public-read")
    refused(guest.get_object, **obj)
    owner.put_object_acl(**obj, ACL="public-read")
    assert guest.get_object(**obj)["Body"].read() == b"guest"
    owner.put_bucket_acl(**bucket, ACL="private")
    refused(guest.put_object, **obj, Body=b"never")
    owner.put_object_acl(**obj, ACL="private")
    refused(guest.get_object, **obj)
    owner.put_object(**obj, Body=b"shared", ACL="public-read-write")
    assert guest.get_object(**obj)["Body"].read() == b"shared"
    refused(guest.put_object, **obj, Body=b"never")
    copied = dict(**bucket, Key="copy")
    owner.copy_object(**copied, CopySource=obj, ACL="public-read")
    assert guest.get_object(**copied)["Body"].read() == b"shared"
    owner.copy_object(**copied, CopySource=obj)
    refused(guest.get_object, **copied)
print("Guest data permissions and IAM discovery isolation passed")

with tempfile.TemporaryDirectory() as root, patch.dict(
    os.environ, CUTIE_MINIO_COMPAT="1", CUTIE_COMPAT_PUBLIC="1",
    CUTIE_DEV_GUEST_KEY="guest", CUTIE_DEV_GUEST_SECRET=secrets.token_hex(32),
    CUTIE_DEV_ACCOUNT_ID="123456789012", CUTIE_DEV_IAM_USERS="1",
    CUTIE_LIFECYCLE_DAY_SECONDS="2", CUTIE_SWEEP_SECONDS="1"
):
    import time
    from pathlib import Path
    wrapping = Path(root) / "iam.key"
    wrapping.write_bytes(os.urandom(32))
    wrapping.chmod(0o600)
    os.environ["CUTIE_IAM_KEY_FILE"] = str(wrapping)
    bucket = dict(Bucket="scoped-iam")
    obj = dict(**bucket, Key="logs/report")
    with start(root, secret=secret) as (owner, _, _):
        owner.create_bucket(**bucket)
        iam = identity("iam", "test", secret)
        user = iam.create_user(UserName="reader")["User"]
        assert iam.get_user(UserName="reader")["User"]["UserId"] == user["UserId"]
        assert [u["UserName"] for u in iam.list_users()["Users"]] == ["reader"]
        keys = iam.create_access_key(UserName="reader")["AccessKey"]
        for file in Path(root).rglob("cutie.db*"):
            if file.is_file():
                assert keys["SecretAccessKey"].encode() not in file.read_bytes()
        principal = identity("s3", keys["AccessKeyId"], keys["SecretAccessKey"])
        refused(principal.list_objects_v2, **bucket)
        refused(principal.put_object, **obj, Body=b"forbidden")
        refused(principal.put_bucket_acl, **bucket, ACL="public-read")
        acl = owner.get_bucket_acl(**bucket)
        acl["Grants"].append(dict(Grantee=dict(Type="CanonicalUser", ID=user["UserId"]), Permission="READ"))
        owner.put_bucket_acl(**bucket, AccessControlPolicy=dict(Owner=acl["Owner"], Grants=acl["Grants"]))
        principal.head_bucket(**bucket)
        owner.put_object(**obj, Body=b"archive", ACL="authenticated-read")
        assert principal.get_object(**obj)["Body"].read() == b"archive"
        check(owner.meta.endpoint_url+"/scoped-iam/logs/report", [403])
        refused(principal.put_object, **obj, Body=b"forbidden")
    with start(root, secret=secret) as (owner, _, _):
        principal = identity("s3", keys["AccessKeyId"], keys["SecretAccessKey"])
        iam = identity("iam", "test", secret)
        assert principal.list_objects_v2(**bucket)["KeyCount"] == 1
        owner.put_bucket_acl(**bucket, ACL="private")
        refused(principal.list_objects_v2, **bucket)
        iam.delete_access_key(UserName="reader", AccessKeyId=keys["AccessKeyId"])
        refused(principal.get_object, **obj)
        iam.delete_user(UserName="reader")
        assert not iam.list_users()["Users"]
        owner.put_bucket_lifecycle_configuration(**bucket, LifecycleConfiguration={"Rules":[
            dict(ID="cold", Prefix="logs/", Status="Enabled", Transitions=[dict(Days=1,StorageClass="GLACIER")])]})
        for _ in range(40):
            if owner.head_object(**obj).get("StorageClass")=="GLACIER":
                break
            time.sleep(.2)
        assert owner.head_object(**obj)["StorageClass"] == "GLACIER"
        refused(owner.get_object, **obj)
        owner.restore_object(**obj, RestoreRequest={"Days": 1})
        assert "expiry-date" in owner.head_object(**obj)["Restore"]
        assert owner.get_object(**obj)["Body"].read() == b"archive"
        time.sleep(2.2)
        refused(owner.get_object, **obj)
        owner.put_object(**obj,Body=b"new")
        assert owner.get_object(**obj)["Body"].read() == b"new"
print("IAM restart, scoped grants, revocation, class transition and temporary restore passed")

with tempfile.TemporaryDirectory() as root, patch.dict(
    os.environ, CUTIE_MINIO_COMPAT="1", CUTIE_LIFECYCLE_DAY_SECONDS="2", CUTIE_SWEEP_SECONDS="1"
), start(root, secret=secret) as (owner, _, _):
    bucket = dict(Bucket="historical-archive")
    owner.create_bucket(**bucket)
    owner.put_bucket_versioning(**bucket, VersioningConfiguration={"Status":"Enabled"})
    target = dict(**bucket, Key="versions/item")
    old = dict(**target, VersionId=owner.put_object(**target, Body=b"old")["VersionId"])
    owner.put_object(**target, Body=b"new")
    owner.put_bucket_lifecycle_configuration(**bucket, LifecycleConfiguration={"Rules":[
        dict(ID="old", Status="Enabled", Prefix="versions/",
             NoncurrentVersionTransitions=[dict(NoncurrentDays=1, StorageClass="GLACIER")])]})
    for _ in range(50):
        if owner.head_object(**old).get("StorageClass")=="GLACIER":
            break
        time.sleep(.2)
    assert owner.head_object(**old)["StorageClass"]=="GLACIER"
    refused(owner.get_object, **old)
    assert owner.get_object(**target)["Body"].read()==b"new"
    owner.restore_object(**old, RestoreRequest={"Days": 2})
    assert owner.get_object(**old)["Body"].read()==b"old"
    assert owner.get_object(**target)["Body"].read()==b"new"
print("Version-specific archive and restore preserved the current object")
