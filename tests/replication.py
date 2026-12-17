"""Single-prefix replication rules, XML validation, persistence and cleanup."""

import copy
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from botocore.exceptions import ClientError

from recovery import server

ROLE = "arn:aws:iam::123456789012:role/Copy"
BUCKET = "source-documents"


def configuration(prefix="private/", status="Enabled"):
    return dict(
        Role=ROLE,
        Rules=[
            dict(
                ID="archive",
                Prefix=prefix,
                Status=status,
                Destination=dict(Bucket="arn:aws:s3:::backup-documents"),
            )
        ],
    )


def reject(code, call, **options):
    try:
        call(**options)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
        return
    raise AssertionError("expected " + code)


def exercise(root):
    version_one = configuration("기록/공개 & 저장/")
    version_two = configuration()
    rule = version_two["Rules"][0]
    rule["Filter"] = {"Prefix": rule.pop("Prefix")}
    rule.update(Priority=1, DeleteMarkerReplication={"Status": "Enabled"})
    bucket = dict(Bucket=BUCKET)
    with server(root, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(**bucket)
        reject("ReplicationConfigurationNotFoundError", s3.get_bucket_replication, **bucket)
        reject("InvalidRequest", s3.put_bucket_replication, **bucket, ReplicationConfiguration=version_one)
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        for config in (version_one, configuration("", "Disabled"), version_two):
            s3.put_bucket_replication(**bucket, ReplicationConfiguration=config)
            assert s3.get_bucket_replication(**bucket)["ReplicationConfiguration"] == config
        for change, code in [
            (dict(Status="unknown"), "InvalidArgument"),
            (dict(Destination={"Bucket": "https://invalid.example"}), "InvalidArgument"),
            (dict(Filter={"Prefix": "folder/"}), "InvalidArgument"),
            (
                dict(Destination={"Bucket": "arn:aws:s3:::backup-documents", "StorageClass": "STANDARD"}),
                "MalformedXML",
            ),
        ]:
            invalid = configuration()
            invalid["Rules"][0].update(change)
            reject(code, s3.put_bucket_replication, **bucket, ReplicationConfiguration=invalid)
        invalid = copy.deepcopy(version_two)
        invalid["Rules"][0]["DeleteMarkerReplication"]["Status"] = "Disabled"
        reject("InvalidArgument", s3.put_bucket_replication, **bucket, ReplicationConfiguration=invalid)
        invalid = configuration()
        invalid["Rules"] *= 2
        reject("MalformedXML", s3.put_bucket_replication, **bucket, ReplicationConfiguration=invalid)
        reject(
            "InvalidArgument",
            s3.put_bucket_replication,
            **bucket,
            ReplicationConfiguration=dict(configuration(), Role="invalid"),
        )
    with server(root, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_bucket_replication(**bucket)["ReplicationConfiguration"] == version_two
        for _ in range(2):
            s3.delete_bucket_replication(**bucket)
        reject("ReplicationConfigurationNotFoundError", s3.get_bucket_replication, **bucket)
        s3.put_bucket_replication(**bucket, ReplicationConfiguration=version_one)
        s3.delete_bucket(**bucket)
        s3.create_bucket(**bucket)
        reject("ReplicationConfigurationNotFoundError", s3.get_bucket_replication, **bucket)
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_replication(**bucket, ReplicationConfiguration=version_one)
    with sqlite3.connect(root / "cutie.db") as db:
        assert db.execute("UPDATE bucket_settings SET value='{}' WHERE kind='replication'").rowcount == 1
    db.close()
    try:
        with server(root, error_log=subprocess.DEVNULL):
            raise AssertionError("damaged rule accepted")
    except RuntimeError as error:
        assert str(error) == "Server did not start"
    print("Corrupted rule blocked startup")
    print(
        "Replication V1 and V2 prefix rules, versioning, replacement, invalid edits, restart and removal passed"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
