"""Check compatibility opt-ins and revocation on a disposable loopback server."""
import base64
import hashlib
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

    # A named grantee reads through an object ACL and writes through a bucket ACL.
    # A copy needs both, and carries no tags along.
    other = dict(Bucket="other-bucket", Key="private")
    owner.create_bucket(Bucket=other["Bucket"])
    owner.put_object(**other, Body=b"other")

    def grant(read, write, target):
        acl = read(**target)
        named = dict(Grantee=dict(Type="CanonicalUser", ID="guest"), Permission="FULL_CONTROL")
        write(**target, AccessControlPolicy=dict(Owner=acl["Owner"], Grants=[*acl["Grants"], named]))

    owner.put_object(**obj, Body=b"granted")
    refused(guest.get_object, **obj)
    grant(owner.get_object_acl, owner.put_object_acl, obj)
    assert guest.get_object(**obj)["Body"].read() == b"granted"
    refused(guest.put_object, **obj, Body=b"never")
    refused(guest.copy_object, **copied, CopySource=obj)
    grant(owner.get_bucket_acl, owner.put_bucket_acl, bucket)
    refused(guest.copy_object, **copied, CopySource=other)
    refused(guest.copy_object, **other, CopySource=obj)
    refused(guest.copy_object, **copied, CopySource=obj, ACL="public-read")
    guest.copy_object(**copied, CopySource=obj)
    assert owner.get_object(**copied)["Body"].read() == b"granted"
    refused(guest.get_object, **copied)
    owner.put_object_tagging(**obj, Tagging={"TagSet": [{"Key": "team", "Value": "a"}]})
    refused(guest.copy_object, **copied, CopySource=obj)
    owner.put_object(**obj, Body=b"replaced")
    refused(guest.get_object, **obj)

    # A policy opens one tagging action on one key, until it is blocked or removed.
    tags = {"TagSet": [{"Key": "team", "Value": "b"}]}
    calls = {
        "s3:GetObjectTagging": (guest.get_object_tagging, {}),
        "s3:PutObjectTagging": (guest.put_object_tagging, {"Tagging": tags}),
        "s3:DeleteObjectTagging": (guest.delete_object_tagging, {}),
    }

    def policy(action, resource):
        return json.dumps(dict(Version="2012-10-17", Statement=[dict(
            Effect="Allow", Principal={"AWS": "*"}, Action=action, Resource=resource)]))

    key = "arn:aws:s3:::public-test/file"
    for action in calls:
        owner.put_object_tagging(**obj, Tagging=tags)
        owner.put_bucket_policy(**bucket, Policy=policy(action, key))
        assert owner.get_bucket_policy_status(**bucket)["PolicyStatus"]["IsPublic"]
        for other_action, (call, extra) in calls.items():
            refused(call, **copied, **extra)
            refused(call, **obj, **extra, VersionId="null")
            if other_action != action:
                refused(call, **obj, **extra)
        check(owner.meta.endpoint_url + "/public-test/file?tagging", (403,))
        call, extra = calls[action]
        call(**obj, **extra)
        block = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy"), False)
        owner.put_public_access_block(**bucket, PublicAccessBlockConfiguration={
            **block, "RestrictPublicBuckets": True})
        refused(call, **obj, **extra)
        owner.put_public_access_block(**bucket, PublicAccessBlockConfiguration={
            **block, "BlockPublicPolicy": True, "RestrictPublicBuckets": False})
        refused(owner.put_bucket_policy, **bucket, Policy=policy(action, key))
        owner.delete_public_access_block(**bucket)
    owner.delete_bucket_policy(**bucket)
    for call, extra in calls.values():
        refused(call, **obj, **extra)
    for resource in ("arn:aws:s3:::public-test/*", "arn:aws:s3:::*", "arn:aws:s3:::other-bucket/file"):
        refused(owner.put_bucket_policy, **bucket, Policy=policy("s3:GetObjectTagging", resource))

    # A pattern for every bucket still applies only where it is stored.
    owner.put_bucket_acl(**bucket, ACL="private")
    refused(guest.list_objects_v2, **bucket)
    owner.put_bucket_policy(**bucket, Policy=policy("s3:ListBucket", ["arn:aws:s3:::*", "arn:aws:s3:::*/*"]))
    assert guest.list_objects_v2(**bucket)["KeyCount"] == 2
    refused(guest.list_objects_v2, Bucket=other["Bucket"])
    refused(guest.get_object, **obj)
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


def chunked(client, signed, sent, key=secret):
    import http.client
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    endpoint = client.meta.endpoint_url
    request = AWSRequest("PUT", endpoint + "/labels/stream", data=signed)
    request.headers["X-Amz-Content-SHA256"] = hashlib.sha256(signed).hexdigest()
    SigV4Auth(Credentials("test", key), "s3", "us-east-1").add_auth(request)
    connection = http.client.HTTPConnection(endpoint.removeprefix("http://"), timeout=10)
    connection.request("PUT", "/labels/stream", iter([sent[:3], sent[3:]]), dict(request.headers),
                       encode_chunked=True)
    status = connection.getresponse().status
    connection.close()
    return status


# REDUCED_REDUNDANCY is a label for clients that name it. Data is stored as ever.
with tempfile.TemporaryDirectory() as root:
    label = dict(StorageClass="REDUCED_REDUNDANCY")
    obj = dict(Bucket="labels", Key="object")
    with patch.dict(os.environ, CUTIE_MINIO_COMPAT="1"), start(root, secret=secret) as (owner, _, _):
        owner.create_bucket(Bucket="labels")

        def class_of(**target):
            listed = owner.list_objects_v2(Bucket=target["Bucket"], Prefix=target["Key"])["Contents"][0]
            found = owner.head_object(**target).get("StorageClass", "STANDARD")
            assert listed["StorageClass"] == found
            return found

        for versioning in (False, True):
            if versioning:
                owner.put_bucket_versioning(Bucket="labels", VersioningConfiguration={"Status": "Enabled"})
                assert class_of(**obj) == label["StorageClass"]
            owner.put_object(**obj, Body=b"plain")
            assert class_of(**obj) == "STANDARD"
            owner.put_object(**obj, Body=b"labelled", **label)
            assert class_of(**obj) == label["StorageClass"]
            assert owner.get_object(**obj)["Body"].read() == b"labelled"
            copy = dict(Bucket="labels", Key="copy")
            owner.copy_object(**copy, CopySource=obj)
            assert class_of(**copy) == "STANDARD"
            owner.copy_object(**copy, CopySource=copy, **label)
            assert class_of(**copy) == label["StorageClass"]
            owner.copy_object(**copy, CopySource=copy, MetadataDirective="REPLACE")
            assert class_of(**copy) == "STANDARD"
            assert owner.get_object(**copy)["Body"].read() == b"labelled"
            staged = dict(Bucket="labels", Key="parts")
            upload = owner.create_multipart_upload(**staged, **label)["UploadId"]
            assert owner.list_multipart_uploads(Bucket="labels")["Uploads"][0]["StorageClass"] == label["StorageClass"]
            part = owner.upload_part(**staged, UploadId=upload, PartNumber=1, Body=b"part")
            assert owner.list_parts(**staged, UploadId=upload)["StorageClass"] == label["StorageClass"]
            owner.complete_multipart_upload(**staged, UploadId=upload, MultipartUpload={
                "Parts": [dict(PartNumber=1, ETag=part["ETag"])]})
            assert class_of(**staged) == label["StorageClass"]
            owner.put_object(**obj, Body=b"last", **label)
        refused(owner.put_bucket_lifecycle_configuration, Bucket="labels", LifecycleConfiguration={"Rules": [
            dict(ID="label", Prefix="", Status="Enabled", Transitions=[dict(Days=1, **label)])]})
        for digest in ("", "YWJyYWNhZGFicmE="):
            def corrupt(params, **_):
                params["headers"]["Content-MD5"] = digest
            owner.meta.events.register("before-call.s3.PutObject", corrupt)
            try:
                owner.put_object(**obj, Body=b"unchecked")
            except ClientError as error:
                assert error.response["Error"]["Code"] == "InvalidDigest", error
            else:
                raise AssertionError("accepted a malformed Content-MD5")
            owner.meta.events.unregister("before-call.s3.PutObject", corrupt)
        assert owner.get_object(**obj)["Body"].read() == b"last"
        # A chunked upload without a length is still held to its signed digest.
        assert chunked(owner, b"stream", b"stream") == 200
        assert owner.get_object(Bucket="labels", Key="stream")["Body"].read() == b"stream"
        assert chunked(owner, b"stream", b"forged") == 400
        assert chunked(owner, b"stream", b"stream", key="invalid") == 403
        assert owner.get_object(Bucket="labels", Key="stream")["Body"].read() == b"stream"
    # Stored labels stay readable without the option. New ones are refused.
    with start(root, secret=secret) as (owner, _, _):
        assert class_of(**obj) == label["StorageClass"]
        refused(owner.put_object, **obj, Body=b"never", **label)
        refused(owner.copy_object, **obj, CopySource=obj, **label)
        refused(owner.create_multipart_upload, **obj, **label)
        assert chunked(owner, b"stream", b"stream") == 411
print("Storage class labels, their opt-in and malformed digests passed")
