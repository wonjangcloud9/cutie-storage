"""S3 Metadata control plane plus independent checks of local tables."""

from contextlib import closing
from pathlib import Path
import os
import sqlite3
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError
from local_store import binary, start


def reject(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(f"accepted {call.__name__}")


b = dict(Bucket="warehouse")
obj = dict(**b, Key="docs/one")
enabled = dict(ConfigurationState="ENABLED")
disabled = dict(ConfigurationState="DISABLED")
journal = dict(RecordExpiration={"Expiration": "DISABLED"})
config = dict(JournalTableConfiguration=journal)
dest = dict(TableBucketArn="arn:aws:s3tables:us-east-1:000000000000:bucket/local", TableName="mytable")
legacy = dict(S3TablesDestination=dest)


def current(s3):
    result = s3.get_bucket_metadata_configuration(**b)["GetBucketMetadataConfigurationResult"]
    return result["MetadataConfigurationResult"]


with tempfile.TemporaryDirectory() as root:
    db = Path(root) / "cutie.db"
    with start(root) as (s3, _, _):
        s3.create_bucket(**b, ObjectLockEnabledForBucket=True)
        previous = s3.put_object(**obj, Body=b"previous")["VersionId"]
        reject("NoSuchConfiguration", s3.get_bucket_metadata_configuration, **b)
        reject("NoSuchConfiguration", s3.update_bucket_metadata_inventory_table_configuration,
               **b, InventoryTableConfiguration=enabled)
        s3.create_bucket_metadata_configuration(**b, MetadataConfiguration=config)
        reject("OperationAborted", s3.create_bucket_metadata_configuration, **b, MetadataConfiguration=config)
        reject("NoSuchConfiguration", s3.delete_bucket_metadata_table_configuration, **b)
        result = current(s3)
        assert result["DestinationResult"]["TableBucketArn"] == dest["TableBucketArn"]
        assert result["JournalTableConfigurationResult"]["TableStatus"] == "ACTIVE"
        assert result["InventoryTableConfigurationResult"]["ConfigurationState"] == "DISABLED"
        reject("InvalidArgument", s3.update_bucket_metadata_journal_table_configuration,
               **b, JournalTableConfiguration=dict(RecordExpiration=dict(Expiration="ENABLED", Days=6)))
        reject("MalformedXML", s3.update_bucket_metadata_annotation_table_configuration,
               **b, AnnotationTableConfiguration=dict(enabled, Role="arn:aws:iam::123456789012:role/external"))
        s3.update_bucket_metadata_inventory_table_configuration(**b, InventoryTableConfiguration=enabled)
        s3.update_bucket_metadata_annotation_table_configuration(**b, AnnotationTableConfiguration=enabled)
        expires = dict(RecordExpiration=dict(Expiration="ENABLED", Days=7))
        s3.update_bucket_metadata_journal_table_configuration(**b, JournalTableConfiguration=expires)
        version = s3.put_object(**obj, Body=b"current")["VersionId"]
        s3.put_object_annotation(**obj, AnnotationName="review", AnnotationPayload=b"approved")
        s3.put_object_legal_hold(**obj, VersionId=version, LegalHold={"Status":"ON"})
        reject("AccessDenied", s3.delete_object, **obj, VersionId=version)
        marker = s3.delete_object(**obj)["VersionId"]
        with closing(sqlite3.connect(db)) as conn:
            rows = conn.execute("SELECT version,latest,delete_marker,size FROM metadata_inventory").fetchall()
            assert sorted(rows) == sorted([(previous,0,0,8),(version,0,0,7),(marker,1,1,None)]), rows
            assert conn.execute("SELECT version,name FROM metadata_annotations").fetchall() == [(version,"review")]
        s3.delete_object(**obj, VersionId=marker)
        s3.create_bucket(Bucket="other")
        s3.put_object(Bucket="other", Key=obj["Key"], Body=b"untracked")
    with closing(sqlite3.connect(db)) as conn:
        rows = conn.execute("SELECT event,version,size FROM metadata_journal ORDER BY seq").fetchall()
        assert rows == [("CREATE", version, 7), ("DELETE_MARKER", marker, None), ("DELETE", marker, None)], rows
        conn.execute("UPDATE metadata_journal SET recorded=0 WHERE event='CREATE'")
        conn.commit()
    with start(root) as (s3, _, _):
        result = current(s3)
        assert result["JournalTableConfigurationResult"]["RecordExpiration"] == expires["RecordExpiration"]
        for kind in ("Inventory", "Annotation"):
            assert result[kind + "TableConfigurationResult"]["TableStatus"] == "ACTIVE"
        with closing(sqlite3.connect(db)) as conn:
            deadline = time.monotonic() + 5
            while conn.execute("SELECT count(*) FROM metadata_journal").fetchone()[0] != 2:
                assert time.monotonic() < deadline
                time.sleep(0.1)
            assert conn.execute("SELECT version FROM metadata_inventory WHERE latest").fetchone() == (version,)
            s3.update_bucket_metadata_inventory_table_configuration(**b, InventoryTableConfiguration=disabled)
            s3.update_bucket_metadata_annotation_table_configuration(**b, AnnotationTableConfiguration=disabled)
            assert not conn.execute("SELECT 1 FROM metadata_inventory").fetchall()
            assert not conn.execute("SELECT 1 FROM metadata_annotations").fetchall()
            s3.delete_bucket_metadata_configuration(**b)
            assert not conn.execute("SELECT 1 FROM metadata_journal").fetchall()
            assert s3.get_object(**obj)["Body"].read() == b"current"
            reject("NoSuchConfiguration", s3.get_bucket_metadata_configuration, **b)
        remote = dict(dest, TableBucketArn="arn:aws:s3tables:us-east-1:123456789012:bucket/other")
        reject("AccessDenied", s3.create_bucket_metadata_table_configuration, **b,
               MetadataTableConfiguration=dict(S3TablesDestination=remote))
        s3.create_bucket_metadata_table_configuration(**b, MetadataTableConfiguration=legacy)
        result = s3.get_bucket_metadata_table_configuration(**b)["GetBucketMetadataTableConfigurationResult"]
        assert result["Status"] == "ACTIVE"
        table = result["MetadataTableConfigurationResult"]["S3TablesDestinationResult"]
        assert table["TableName"] == "mytable" and table["TableNamespace"] == b["Bucket"]
        s3.copy_object(**b, Key="copy", CopySource=obj)
        with closing(sqlite3.connect(db)) as conn:
            assert conn.execute("SELECT key,event,size FROM metadata_journal").fetchall() == [("copy","CREATE",7)]
        s3.delete_bucket_metadata_table_configuration(**b)
        reject("NoSuchConfiguration", s3.get_bucket_metadata_table_configuration, **b)
        tier = dict(Bucket="other")
        rule = dict(Id="archive", Status="Enabled", Tierings=[dict(Days=90, AccessTier="ARCHIVE_ACCESS")])
        s3.put_bucket_intelligent_tiering_configuration(**tier, Id="archive", IntelligentTieringConfiguration=rule)
        s3.create_bucket_metadata_configuration(**tier, MetadataConfiguration=dict(config, InventoryTableConfiguration=enabled))
        s3.put_object(**tier, Key="cold", Body=b"x" * 131072, StorageClass="INTELLIGENT_TIERING")
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE object_tiers SET accessed=accessed-91*86400,due=due-91*86400")
        assert conn.execute("SELECT storage_class FROM metadata_journal").fetchall() == [("INTELLIGENT_TIERING",)]
        assert conn.execute("SELECT storage_class,archive_status FROM metadata_inventory WHERE key='cold'").fetchone() == ("INTELLIGENT_TIERING", "ARCHIVE_ACCESS")
    with start(root) as (s3, _, _):
        reject("InvalidObjectState", s3.get_object, **tier, Key="cold")
        s3.restore_object(**tier, Key="cold", RestoreRequest={})
        with closing(sqlite3.connect(db)) as conn:
            assert conn.execute("SELECT archive_status FROM metadata_inventory WHERE key='cold'").fetchone() == (None,)
        s3.create_bucket_metadata_table_configuration(**b, MetadataTableConfiguration=legacy)
    env = dict(os.environ, CUTIE_DATA=root, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=os.urandom(24).hex())
    env.pop("CUTIE_SECURITY_FILE", None)
    subprocess.run([binary, "--check-all"], env=env, check=True, capture_output=True, timeout=30)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE metadata_config SET legacy_name='../bad' WHERE bucket='warehouse'")
    result = subprocess.run([binary, "--check-all"], env=env, capture_output=True, timeout=30)
    assert result.returncode != 0 and b'"verified":false' in result.stdout, result
    print("Metadata journal, expiration, versioned inventory, annotation view and legacy local table passed")
