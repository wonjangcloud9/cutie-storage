"""Verify encryption policy transitions on isolated WORM and multipart data."""

from contextlib import closing
import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import boto3
from botocore.exceptions import ClientError

from recovery import release, secret, server
from sealed_parts import setup, staged
from sealed_version import call

BUCKET = {"Bucket": "locked"}
HEADER = "s3:x-amz-server-side-encryption"
EXPLICIT = {"ServerSideEncryption": "AES256"}
RULE = {
    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
    "BlockedEncryptionTypes": {"EncryptionType": ["SSE-C"]},
}


def refuse(code, operation, **params):
    try:
        operation(**params)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
        return
    raise AssertionError(operation.__name__)


def policy(op, value):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::locked/inbox/*",
                    "Condition": {op: {HEADER: value}},
                }
            ],
        }
    )


def configured(s3, explicit):
    rule = dict(RULE)
    if explicit:
        rule["BucketKeyEnabled"] = False
    assert s3.get_bucket_encryption(**BUCKET)["ServerSideEncryptionConfiguration"] == {
        "Rules": [rule]
    }


def run(root, log):
    old, new, backup = [setup(root / name) for name in ("old", "new", "backup")]
    live, recovered, tip = [root / name for name in ("live", "recovered", "tip")]
    before = Path(os.getenv("CUTIE_PRE_ENCRYPTION_POLICY_BIN", release)).resolve(
        strict=True
    )
    obj = dict(BUCKET, Key="inbox/contract")
    dest = dict(BUCKET, Key="inbox/target")
    payload = secrets.token_bytes(524299)
    writers = {"ayano": secrets.token_hex(32), "risa": secrets.token_hex(32)}
    for key in (old, new):
        profile = key.parent / "profile.json"
        cfg = json.loads(profile.read_text())
        for user, password in writers.items():
            path = key.parent / user
            path.write_text(password)
            cfg["users"].append(
                dict(
                    name=user,
                    access_key=user,
                    secret_file=str(path),
                    role="writer",
                    buckets=[BUCKET["Bucket"]],
                )
            )
        profile.write_text(json.dumps(cfg))

    def writer(admin, key, user):
        return boto3.client(
            "s3",
            endpoint_url=admin.meta.endpoint_url,
            region_name="us-east-1",
            verify=str(key.parent / "cert"),
            aws_access_key_id=user,
            aws_secret_access_key=writers[user],
        )

    with (
        patch("recovery.release", before),
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1"),
        server(live, security=old.parent, error_log=log) as (s3, _),
    ):
        s3.create_bucket(**BUCKET, ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="other")
        held = dict(
            obj,
            VersionId=s3.put_object(
                **obj, Body=payload, ObjectLockLegalHoldStatus="ON"
            )["VersionId"],
        )
        pending = dict(dest, UploadId=s3.create_multipart_upload(**dest)["UploadId"])
        first = s3.upload_part(**pending, PartNumber=1, Body=b"earlier")
        selection = {"Parts": [dict(PartNumber=1, ETag=first["ETag"])]}
    scan = ("--check-encryption", BUCKET["Bucket"])
    gate = (*scan, "--require-explicit-uploads")
    assert call(live, old, *scan)["uploads_without_explicit_aes256"] == 1
    call(live, old, *gate, fail=True)
    call(live, old, "--check-encryption", "missing", fail=True)
    call(live, old, *scan, "--unknown", fail=True)
    with server(live, security=old.parent, error_log=log) as (s3, _):
        config = dict(BUCKET, ServerSideEncryptionConfiguration={"Rules": [RULE]})
        configured(s3, False)
        base = root / "base"
        snapshot = ("--snapshot", live / "cutie.db", old)
        initial = call(base, backup, *snapshot)["snapshot_sha256"]
        s3.put_bucket_encryption(**config)
        fake = secrets.token_hex(16)
        # A complete SSE-C write is blocked by the bucket; incomplete headers are malformed.
        refuse("AccessDenied", s3.put_object, **obj, Body=b"bad", SSECustomerAlgorithm="AES256",
               SSECustomerKey=fake)
        refuse("InvalidArgument", s3.put_object, **obj, Body=b"bad", SSECustomerKey=fake)
        refuse("AccessDenied", s3.create_multipart_upload, **dest, SSECustomerKey=fake)
        refuse(
            "AccessDenied", s3.copy_object, **dest, CopySource=held, SSECustomerKey=fake
        )
        refuse(
            "AccessDenied",
            s3.upload_part_copy,
            **pending,
            PartNumber=1,
            CopySource=held,
            SSECustomerKey=fake,
        )
        refuse(
            "AccessDenied",
            s3.upload_part,
            **pending,
            PartNumber=1,
            Body=b"bad",
            SSECustomerKey=fake,
        )
        assert fake not in (root / "audit").read_text()
        configured(s3, True)
        assert s3.get_bucket_encryption(Bucket="other")[
            "ServerSideEncryptionConfiguration"
        ] == {"Rules": [RULE]}
        refuse(
            "MalformedPolicy",
            s3.put_bucket_policy,
            **BUCKET,
            Policy=policy("StringEquals", "aws:kms"),
        )
        s3.put_bucket_policy(**BUCKET, Policy=policy("StringNotEquals", "AES256"))
        refuse("AccessDenied", s3.put_object, **obj, Body=b"forbidden")
        refuse("AccessDenied", s3.copy_object, **dest, CopySource=held)
        refuse("AccessDenied", s3.create_multipart_upload, **dest)
        refuse("AccessDenied", s3.upload_part, **pending, PartNumber=1, Body=b"bad")
        refuse(
            "AccessDenied",
            s3.upload_part_copy,
            **pending,
            PartNumber=1,
            CopySource=held,
        )
        refuse(
            "AccessDenied",
            s3.complete_multipart_upload,
            **pending,
            MultipartUpload=selection,
        )
        staged(s3, pending, 1, b"earlier")
        refuse(
            "NoSuchUpload",
            s3.upload_part,
            **dict(pending, UploadId=pending["UploadId"] + "-aes256"),
            PartNumber=1,
            Body=b"bad",
        )
        s3.put_object(**obj, Body=b"later", **EXPLICIT)
        s3.copy_object(**dest, CopySource=held, **EXPLICIT)
        accepted = dict(
            dest,
            UploadId=s3.create_multipart_upload(
                **dest, **EXPLICIT, ObjectLockLegalHoldStatus="ON"
            )["UploadId"],
        )
        part = s3.upload_part_copy(**accepted, PartNumber=1, CopySource=held)[
            "CopyPartResult"
        ]
        chosen = {"Parts": [dict(PartNumber=1, ETag=part["ETag"])]}
        personal = dict(BUCKET, Key="inbox/owner")
        with closing(writer(s3, old, "ayano")) as owner:
            refuse("AccessDenied", owner.put_bucket_encryption, **config)
            refuse("AccessDenied", owner.put_object, **personal, Body=b"bad")
            owned = dict(
                personal,
                UploadId=owner.create_multipart_upload(**personal, **EXPLICIT)[
                    "UploadId"
                ],
            )
            own_part = owner.upload_part(**owned, PartNumber=1, Body=b"owned")
            own_choice = {"Parts": [dict(PartNumber=1, ETag=own_part["ETag"])]}
        s3.put_bucket_policy(**BUCKET, Policy=policy("Null", "true"))
        refuse("AccessDenied", s3.put_object, **dest, Body=b"forbidden")
        pin = call(tip, backup, *snapshot, base / "cutie.db", initial)[
            "snapshot_sha256"
        ]
        assert pin != initial
    with server(base, security=backup.parent, snapshot=initial, error_log=log) as (
        previous,
        _,
    ):
        configured(previous, False)
        staged(previous, pending, 1, b"earlier")
        assert previous.get_object(**held)["Body"].read() == payload
        refuse("NoSuchBucketPolicy", previous.get_bucket_policy, **BUCKET)
    print(
        "Pinned generations preserved distinct encryption rules, policies and pending uploads"
    )
    if before != Path(release).resolve():
        # Use the disposable source, never the pinned snapshot, for the downgrade check.
        env = dict(
            os.environ,
            CUTIE_DATA=str(live),
            CUTIE_SECURITY_FILE=str(old.parent / "profile.json"),
            CUTIE_BIND="127.0.0.1:0",
            CUTIE_ACCESS_KEY="test",
            CUTIE_SECRET_KEY=secret,
        )
        refused = subprocess.run([before], env=env, capture_output=True, timeout=15)
        assert refused.returncode and b"inconsistent bucket policy" in refused.stderr
        assert call(live, old, *scan)["verified"]
        print(
            "Earlier writer refused the new encryption condition and current reader verified the source"
        )
    with server(tip, security=backup.parent, snapshot=pin, error_log=log) as (s3, _):
        configured(s3, True)
        refuse("AccessDenied", s3.delete_bucket_encryption, **BUCKET)
        staged(s3, accepted, 1, payload)
    args = (tip / "cutie.db", backup)
    call(recovered, new, "--rotate-body-keys", *args)
    assert call(recovered, new, "--verify-body-rotation", *args)["verified"]
    stats = call(recovered, new, *scan)
    assert stats["authenticated_readback"] and stats["pending_uploads"] == 3
    assert stats["uploads_without_explicit_aes256"] == 1 and stats["pending_parts"] == 3
    call(recovered, new, *gate, fail=True)
    assert call(recovered, new, "--check-all")["explicit_aes256_buckets"] == 1
    with server(recovered, security=new.parent, error_log=log) as (s3, _):
        configured(s3, True)
        with closing(writer(s3, new, "risa")) as other:
            refuse(
                "NoSuchUpload",
                other.upload_part,
                **owned,
                PartNumber=1,
                Body=b"replacement",
            )
            refuse(
                "NoSuchUpload",
                other.complete_multipart_upload,
                **owned,
                MultipartUpload=own_choice,
            )
            refuse("AccessDenied", other.delete_bucket_encryption, **BUCKET)
        with closing(writer(s3, new, "ayano")) as owner:
            owner.complete_multipart_upload(**owned, MultipartUpload=own_choice)
            assert owner.get_object(**personal)["Body"].read() == b"owned"
        s3.delete_bucket_encryption(**BUCKET)
        configured(s3, False)
        refuse(
            "AccessDenied",
            s3.complete_multipart_upload,
            **pending,
            MultipartUpload=selection,
        )
        done = s3.complete_multipart_upload(**accepted, MultipartUpload=chosen)
        assert done["ServerSideEncryption"] == "AES256"
        completed = dict(dest, VersionId=done["VersionId"])
        for version in (held, completed):
            assert s3.get_object(**version)["Body"].read() == payload
            assert s3.get_object_legal_hold(**version)["LegalHold"]["Status"] == "ON"
            refuse("AccessDenied", s3.delete_object, **version)
        s3.delete_bucket_policy(**BUCKET)
        s3.complete_multipart_upload(**pending, MultipartUpload=selection)
        assert s3.get_object(**dest)["Body"].read() == b"earlier"
        s3.put_bucket_encryption(
            Bucket="other", ServerSideEncryptionConfiguration={"Rules": [RULE]}
        )
        s3.delete_bucket(Bucket="other")
        s3.create_bucket(Bucket="other")
        assert s3.get_bucket_encryption(Bucket="other")[
            "ServerSideEncryptionConfiguration"
        ] == {"Rules": [RULE]}
    final = call(recovered, new, *gate)
    assert (
        final["verified"]
        and not final["authenticated_readback"]
        and not final["pending_uploads"]
    )
    report = call(recovered, new, "--check-all")
    assert report["verified"] and "explicit_aes256_buckets" not in report
    print(
        "AES256 policy, legacy upload denial, signed initiation, restored owner isolation, sealed copy, snapshot, key rotation, reset and held versions passed"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        with (root / "audit").open("wb") as log:
            run(root, log)
        events = [
            json.loads(line)
            for line in (root / "audit").read_text().splitlines()
            if line.startswith("{")
        ]
        assert any(
            e["status"] == 200
            and (e.get("request") or {}).get("operation") == "PutBucketEncryption"
            and len(e["request"]["configuration_body_sha256"]) == 64
            for e in events
        )
