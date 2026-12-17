"""Age only the isolated tier clock between restarts. Never edit stored bodies."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile

from botocore.exceptions import ClientError
from local_store import start

bucket = dict(Bucket="daily-records")
ident = dict(**bucket, Id="report")
config = dict(Id="report", Status="Enabled", Tierings=[dict(Days=90, AccessTier="ARCHIVE_ACCESS")])
obj = dict(**bucket, Key="doc")
klass = "INTELLIGENT_TIERING"
payload = b"T" * (128 * 1024)


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (s3, _, _):
        s3.create_bucket(**bucket)
        reject("NoSuchConfiguration", s3.get_bucket_intelligent_tiering_configuration, **ident)
        reject("InvalidArgument", s3.put_bucket_intelligent_tiering_configuration, **ident,
               IntelligentTieringConfiguration={**config, "Id": "other"})
        s3.put_bucket_intelligent_tiering_configuration(**ident, IntelligentTieringConfiguration=config)
        assert s3.get_bucket_intelligent_tiering_configuration(**ident)["IntelligentTieringConfiguration"] == config
        listing = s3.list_bucket_intelligent_tiering_configurations(**bucket)
        assert listing["IntelligentTieringConfigurationList"] == [config]
        s3.put_object(**obj, Body=payload, StorageClass=klass)
        assert s3.list_objects_v2(**bucket)["Contents"][0]["StorageClass"] == klass
        assert s3.get_object_attributes(**obj, ObjectAttributes=["StorageClass"])["StorageClass"] == klass
        reject("InvalidBucketState", s3.put_bucket_versioning, **bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_object(**bucket, Key="small", Body=b"a", StorageClass=klass)
        s3.put_object(**bucket, Key="normal", Body=payload)
    path = Path(folder) / "cutie.db"
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("SELECT due FROM object_tiers WHERE key='small'").fetchone() == (None,)
        db.execute("UPDATE object_tiers SET accessed=accessed-86400,due=due-86400")
    with start(folder) as (s3, _, _):
        with s3.get_object(**obj)["Body"] as body:
            assert body.read() == payload
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("SELECT due-unixepoch() FROM object_tiers WHERE key='doc'").fetchone()[0] > 89*86400
        db.execute("UPDATE object_tiers SET accessed=accessed-91*86400,due=due-91*86400")
    with start(folder) as (s3, _, _):
        head = s3.head_object(**obj)
        assert head["ArchiveStatus"] == "ARCHIVE_ACCESS" and head["StorageClass"] == klass
        reject("InvalidObjectState", s3.get_object, **obj, Range="bytes=0-1")
        reject("InvalidObjectState", s3.copy_object, **bucket, Key="copy", CopySource=obj)
        reject("MalformedXML", s3.restore_object, **obj, RestoreRequest={"Days": 2})
        s3.delete_bucket_intelligent_tiering_configuration(**ident)
        reject("NoSuchConfiguration", s3.delete_bucket_intelligent_tiering_configuration, **ident)
        reject("InvalidObjectState", s3.get_object, **obj)
        s3.restore_object(**obj, RestoreRequest={})
        assert "ArchiveStatus" not in s3.head_object(**obj)
        with s3.get_object(**obj)["Body"] as body:
            assert body.read() == payload
        s3.put_object(**obj, Body=b"standard")
        assert "StorageClass" not in s3.head_object(**obj)
