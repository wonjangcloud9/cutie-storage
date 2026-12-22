"""GOVERNANCE retention yields to an explicit bypass, COMPLIANCE and legal holds never do."""
from datetime import datetime, timedelta, timezone
import json

from botocore.exceptions import ClientError


def code(call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        return e.response["Error"]["Code"]
    raise AssertionError("request succeeded")


def exercise(s3):
    b = dict(Bucket="governed")
    s3.create_bucket(**b, ObjectLockEnabledForBucket=True)
    created = next(x for x in s3.list_buckets()["Buckets"] if x["Name"] == b["Bucket"])["CreationDate"]
    assert abs(datetime.now(timezone.utc) - created) < timedelta(minutes=1)
    until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=2)

    def put(key, mode, **extra):
        v = s3.put_object(**b, Key=key, Body=b"kept", ObjectLockMode=mode,
                          ObjectLockRetainUntilDate=until, **extra)["VersionId"]
        return dict(**b, Key=key, VersionId=v)

    bypass = dict(BypassGovernanceRetention=True)
    soft, batch = put("soft", "GOVERNANCE"), put("batch", "GOVERNANCE")
    hard, held = put("hard", "COMPLIANCE"), put("held", "GOVERNANCE", ObjectLockLegalHoldStatus="ON")
    shorter = dict(Retention=dict(Mode="GOVERNANCE", RetainUntilDate=until - timedelta(days=1)))
    for target in (soft, batch, hard, held):
        assert code(s3.delete_object, **target) == "AccessDenied"
        assert code(s3.delete_object, **target, BypassGovernanceRetention=False) == "AccessDenied"
        assert code(s3.put_object_retention, **target, **shorter) == "AccessDenied"
    for target in (hard, held):
        assert code(s3.delete_object, **target, **bypass) == "AccessDenied"
    assert code(s3.put_object_retention, **hard, **shorter, **bypass) == "AccessDenied"

    # A policy can forbid the bypass itself.
    deny = dict(Effect="Deny", Principal="*", Action="s3:BypassGovernanceRetention",
                Resource="arn:aws:s3:::governed/*")
    s3.put_bucket_policy(**b, Policy=json.dumps(dict(Version="2012-10-17", Statement=[deny])))
    listed = [dict(Key=t["Key"], VersionId=t["VersionId"]) for t in (batch, hard, held)]
    assert code(s3.delete_object, **soft, **bypass) == "AccessDenied"
    assert code(s3.put_object_retention, **soft, **shorter, **bypass) == "AccessDenied"
    refused = s3.delete_objects(**b, Delete=dict(Objects=listed), **bypass)
    assert len(refused["Errors"]) == 3 and "Deleted" not in refused
    s3.delete_bucket_policy(**b)

    s3.put_object_retention(**soft, **shorter, **bypass)
    s3.delete_object(**soft, **bypass)
    result = s3.delete_objects(**b, Delete=dict(Objects=listed), **bypass)
    assert [d["Key"] for d in result["Deleted"]] == ["batch"]
    assert {(e["Key"], e["Code"]) for e in result["Errors"]} == {("hard", "AccessDenied"), ("held", "AccessDenied")}
    s3.put_object_legal_hold(**held, LegalHold=dict(Status="OFF"))
    s3.delete_object(**held, **bypass)

    # A plain delete hides the object, and the error says so.
    s3.delete_object(**b, Key="hard")
    try:
        s3.head_object(**b, Key="hard")
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPHeaders"]["x-amz-delete-marker"] == "true"
    else:
        raise AssertionError("a deleted object is visible")
    assert s3.get_object(**hard)["Body"].read() == b"kept"
