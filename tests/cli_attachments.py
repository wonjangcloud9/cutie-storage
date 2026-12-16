"""Optional AWS CLI test with generated credentials, private files and local endpoint."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from local_store import start


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    secret = secrets.token_hex(32)
    env = dict(PATH=os.environ["PATH"], HOME=folder, AWS_ACCESS_KEY_ID="test",
               AWS_SECRET_ACCESS_KEY=secret, AWS_DEFAULT_REGION="us-east-1",
               AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               AWS_EC2_METADATA_DISABLED="true", AWS_PAGER="", NO_PROXY="127.0.0.1")
    executable = shutil.which("aws")
    if not executable:
        raise RuntimeError("Install AWS CLI on PATH to run this optional check")
    subprocess.run([executable, "--version"], env=env, check=True)
    with start(root / "db", secret=secret) as (s3, _, _):
        def cli(*args):
            return subprocess.check_output([executable, "--endpoint-url", s3.meta.endpoint_url, *args],
                                           timeout=90, env=env)

        source = root / "documents"
        source.mkdir()
        (source / "note.txt").write_text("첨부파일 보관")
        (source / "large.bin").write_bytes(os.urandom(40 * 1024 * 1024))
        cli("s3", "mb", "s3://archive")
        cli("s3", "mb", "s3://archive-logs")
        notify = dict(QueueConfigurations=[dict(Id="cli",QueueArn="arn:cutie:sqs:local:000000000000:archive-logs",
                                               Events=["s3:ObjectCreated:*"])])
        cli("s3api","put-bucket-notification-configuration","--bucket","archive","--notification-configuration",json.dumps(notify))
        assert json.loads(cli("s3api","get-bucket-notification-configuration","--bucket","archive")) == notify
        cli("s3api","put-object","--bucket","archive","--key","notice","--body",str(source/"note.txt"))
        entries = json.loads(cli("s3api","list-objects-v2","--bucket","archive-logs","--prefix","events/"))
        assert len(entries["Contents"]) == 2
        cli("s3api","put-bucket-notification-configuration","--bucket","archive","--notification-configuration","{}")
        cli("s3api","delete-object","--bucket","archive","--key","notice")
        logging = dict(LoggingEnabled=dict(TargetBucket="archive-logs", TargetPrefix="s3/"))
        cli("s3api", "put-bucket-logging", "--bucket", "archive", "--bucket-logging-status", json.dumps(logging))
        assert json.loads(cli("s3api", "get-bucket-logging", "--bucket", "archive")) == logging
        cors = {"CORSRules": [{"AllowedOrigins": ["https://files.example.org"],
                               "AllowedMethods": ["PUT", "GET"], "AllowedHeaders": ["content-type"],
                               "ExposeHeaders": ["ETag"], "MaxAgeSeconds": 60}]}
        cli("s3api", "put-bucket-cors", "--bucket", "archive", "--cors-configuration", json.dumps(cors))
        assert json.loads(cli("s3api", "get-bucket-cors", "--bucket", "archive")) == cors
        cli("s3api", "delete-bucket-cors", "--bucket", "archive")
        cli("s3", "sync", str(source), "s3://archive/docs/", "--acl", "bucket-owner-full-control", "--cache-control", "private",
            "--content-disposition", 'attachment; filename="document"')
        tags = {"TagSet": [{"Key": "team", "Value": "reports"}]}
        cli("s3api", "put-object-tagging", "--bucket", "archive", "--key", "docs/note.txt",
            "--tagging", json.dumps(tags))
        cli("s3", "cp", "s3://archive/docs/note.txt", "s3://archive/copy", "--acl", "bucket-owner-full-control")
        target = ["--bucket", "archive", "--key", "copy"]
        attributes = json.loads(cli("s3api", "get-object-attributes", *target, "--object-attributes",
                                    "ETag", "ObjectSize", "StorageClass"))
        assert attributes["ObjectSize"] == (source / "note.txt").stat().st_size
        assert attributes["StorageClass"] == "STANDARD" and attributes["ETag"]
        cli("s3api", "put-bucket-tagging", "--bucket", "archive", "--tagging", json.dumps(tags))
        assert json.loads(cli("s3api", "get-bucket-tagging", "--bucket", "archive")) == tags
        cli("s3api", "delete-bucket-tagging", "--bucket", "archive")
        assert json.loads(cli("s3api", "get-object-tagging", *target)) == tags
        cli("s3api", "delete-object-tagging", *target)
        assert not json.loads(cli("s3api", "get-object-tagging", *target))["TagSet"]
        cli("s3", "cp", "s3://archive/docs/large.bin", "s3://archive/big-copy")
        initial = s3.head_object(Bucket="archive", Key="big-copy")
        print("Default multipart cp preserved both headers:",
              all(h in initial for h in ("CacheControl", "ContentDisposition")))
        cli("s3", "cp", "s3://archive/docs/large.bin", "s3://archive/big-copy",
            "--metadata-directive", "REPLACE", "--cache-control", "private",
            "--content-disposition", 'attachment; filename="document"')
        for key in ("docs/note.txt", "docs/large.bin", "copy", "big-copy"):
            head = s3.head_object(Bucket="archive", Key=key)
            assert head["CacheControl"] == "private" and head["ContentDisposition"] == 'attachment; filename="document"'
        page = json.loads(cli("s3api", "list-objects", "--bucket", "archive", "--page-size", "1"))
        assert len(page["Contents"]) == 4
        cli("s3api", "get-bucket-location", "--bucket", "archive")
        cli("s3", "sync", "s3://archive/", str(root / "restored"))
        for name, copy in (("note.txt", "copy"), ("large.bin", "big-copy")):
            assert (root / "restored" / copy).read_bytes() == (source / name).read_bytes()
        result = json.loads(cli("s3api", "delete-objects", "--bucket", "archive",
                                "--delete", json.dumps({"Objects": [{"Key": v["Key"]} for v in page["Contents"]]})))
        assert not result.get("Errors") and len(result["Deleted"]) == 4
        assert not s3.list_objects_v2(Bucket="archive").get("Contents")
        cli("s3api", "put-bucket-logging", "--bucket", "archive", "--bucket-logging-status", "{}")
        assert s3.list_objects_v2(Bucket="archive-logs", Prefix="s3/")["KeyCount"] > 0
        print("CLI logging, CORS, tags, sync, copy, multipart copy, headers, V1, location and batch deletion passed")
