"""Explicit owner-only ACL compatibility, same identity across object versions."""
import os
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import start


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


bucket = dict(Bucket="acl-records")
obj = dict(**bucket, Key="record")
preferred = dict(Rules=[dict(ObjectOwnership="BucketOwnerPreferred")])
enforced = dict(Rules=[dict(ObjectOwnership="BucketOwnerEnforced")])
blocked = "AccessControlListNotSupported"
with tempfile.TemporaryDirectory() as folder:
    with patch.dict(os.environ, CUTIE_PRIVATE_ACLS="0"), start(folder) as (s3, _, _):
        s3.create_bucket(**bucket)
        reject("NotImplemented", s3.put_bucket_ownership_controls, **bucket, OwnershipControls=preferred)
        reject(blocked, s3.put_bucket_acl, **bucket, ACL="private")
    with patch.dict(os.environ, CUTIE_PRIVATE_ACLS="1"), start(folder) as (s3, _, _):
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        version = s3.put_object(**obj, Body=b"original")["VersionId"]
        s3.put_object(**obj, Body=b"new")
        reject(blocked, s3.put_object_acl, **obj, ACL="private")
        s3.put_bucket_ownership_controls(**bucket, OwnershipControls=preferred)
        expected = s3.get_bucket_acl(**bucket)
        policy = {name: expected[name] for name in ("Owner", "Grants")}
        assert policy["Grants"] == [dict(Grantee=dict(Type="CanonicalUser", ID=policy["Owner"]["ID"]),
                                          Permission="FULL_CONTROL")]
        s3.put_bucket_acl(**bucket, ACL="private")
        s3.put_object_acl(**obj, VersionId=version, ACL="private")
        s3.put_bucket_acl(**bucket, AccessControlPolicy=policy)
        s3.put_object_acl(**obj, AccessControlPolicy=policy)
        reject(blocked, s3.put_bucket_acl, **bucket, ACL="public-read")
        reject(blocked, s3.put_object_acl, **obj, GrantRead='id="someone"')
        reject(blocked, s3.put_object_acl, **obj, AccessControlPolicy={**policy, "Owner": {"ID": "unknown"}})
        reject("NoSuchKey", s3.put_object_acl, **bucket, Key="missing", ACL="private")
    with patch.dict(os.environ, CUTIE_PRIVATE_ACLS="1"), start(folder) as (s3, _, _):
        assert s3.get_bucket_ownership_controls(**bucket)["OwnershipControls"] == preferred
        assert s3.get_object_acl(**obj, VersionId=version)["Grants"] == policy["Grants"]
        assert s3.get_bucket_acl(**bucket)["Owner"] == policy["Owner"]
        with s3.get_object(**obj, VersionId=version)["Body"] as body:
            assert body.read() == b"original"
        s3.put_bucket_ownership_controls(**bucket, OwnershipControls=enforced)
        reject(blocked, s3.put_bucket_acl, **bucket, ACL="private")
        reject(blocked, s3.put_object_acl, **obj, ACL="private")
