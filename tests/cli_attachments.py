"""Optional AWS CLI test with generated credentials, private files and local endpoint."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from local_store import start, test_certificate
from recovery import secret, server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--hybrid", action="store_true", help="Use a temporary CA, encrypted DB and hybrid-only TLS")
parser.add_argument("--classic", action="store_true", help="Use classic transfers with the CLI default checksums")
parser.add_argument("--classic-crc32", action="store_true", help="Select classic transfers and explicitly request CRC32")
options = parser.parse_args()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    env = dict(PATH=os.environ["PATH"], HOME=folder, AWS_ACCESS_KEY_ID="test",
               AWS_SECRET_ACCESS_KEY=secret, AWS_DEFAULT_REGION="us-east-1",
               AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               AWS_EC2_METADATA_DISABLED="true", AWS_PAGER="", NO_PROXY="127.0.0.1")
    executable = shutil.which("aws")
    if not executable:
        raise RuntimeError("Install AWS CLI on PATH to run this optional check")
    subprocess.run([executable, "--version"], env=env, check=True)
    if options.classic or options.classic_crc32:
        config = root / "config"
        config.write_text("[default]\ns3 =\n    preferred_transfer_client = classic\n")
        env["AWS_CONFIG_FILE"] = str(config)
    with ExitStack() as stack:
        if options.hybrid:
            test_certificate(root / "cert", root / "private")
            (root / "key").write_bytes(os.urandom(32))
            (root / "profile.json").write_text(json.dumps(dict(certificate=str(root/"cert"),
                private_key=str(root/"private"), db_key_file=str(root/"key"), protected_buckets=[],
                users=[], hybrid_only=True)))
            env["AWS_CA_BUNDLE"] = str(root/"cert")
            if os.getenv("CUTIE_TLS_DIAGNOSTICS") == "1":
                def show_tls_totals():
                    for line in (root / "audit").read_text().splitlines():
                        if line.startswith("TLS handshake failures "):
                            print(line, flush=True)
                stack.callback(show_tls_totals)
            log = stack.enter_context((root/"audit").open("wb"))
            s3, _ = stack.enter_context(server(root/"db", security=root, error_log=log))
        else:
            s3, _, _ = stack.enter_context(start(root / "db", secret=secret))

        def cli(*args, stdin=None):
            if options.classic_crc32 and (args[:2] in (("s3api", "put-object"), ("s3", "cp"))
                                          or args[:3] == ("s3", "sync", str(source))):
                args = (*args, "--checksum-algorithm", "CRC32")
            return subprocess.check_output([executable, "--endpoint-url", s3.meta.endpoint_url, *args],
                                           timeout=90, env=env, input=stdin)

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
        rule = dict(Id="reports", Filter={"Prefix": "reports/"})
        config = ("--bucket", "archive", "--id", "reports")
        cli("s3api", "put-bucket-metrics-configuration", *config, "--metrics-configuration", json.dumps(rule))
        saved = json.loads(cli("s3api", "get-bucket-metrics-configuration", *config))
        assert saved["MetricsConfiguration"] == rule
        page = json.loads(cli("s3api", "list-bucket-metrics-configurations", "--bucket", "archive"))
        assert page["MetricsConfigurationList"] == [rule]
        cli("s3api", "delete-bucket-metrics-configuration", *config)
        assert not json.loads(cli("s3api", "list-bucket-metrics-configurations", "--bucket", "archive")).get("MetricsConfigurationList")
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
            "--content-disposition", 'attachment; filename="document"', "--content-language", "ko-KR",
            "--content-encoding", "identity", "--expires", "2030-01-01T00:00:00Z")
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
        preserved = (initial.get("CacheControl") == "private" and
                     initial.get("ContentDisposition") == 'attachment; filename="document"')
        print("Multipart cp preserved both headers without replacement:", preserved)
        if options.classic:
            digest = s3.head_object(Bucket="archive", Key="docs/large.bin", ChecksumMode="ENABLED")
            assert digest.get("ChecksumCRC64NVME") and digest["ChecksumType"] == "FULL_OBJECT", digest
        if options.classic or options.classic_crc32:
            assert preserved
        cli("s3", "cp", "s3://archive/docs/large.bin", "s3://archive/big-copy",
            "--metadata-directive", "REPLACE", "--cache-control", "private",
            "--content-disposition", 'attachment; filename="document"', "--content-language", "ko-KR",
            "--content-encoding", "identity", "--expires", "2030-01-01T00:00:00Z")
        for key in ("docs/note.txt", "docs/large.bin", "copy", "big-copy"):
            head = s3.head_object(Bucket="archive", Key=key)
            assert head["CacheControl"] == "private" and head["ContentDisposition"] == 'attachment; filename="document"'
            assert head["ContentLanguage"] == "ko-KR" and head["ContentEncoding"] == "identity"
            assert head["Expires"].year == 2030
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
        for size in (262147, 11 * 1024**2 + 3):
            stream = os.urandom(size)
            cli("s3", "cp", "-", "s3://archive/stdin", stdin=stream)
            assert s3.get_object(Bucket="archive", Key="stdin")["Body"].read() == stream
            cli("s3", "rm", "s3://archive/stdin")
        assert not s3.list_objects_v2(Bucket="archive").get("Contents")
        print("CLI stdin without expected size passed for small and multipart-sized input")
        cli("s3api", "put-bucket-logging", "--bucket", "archive", "--bucket-logging-status", "{}")
        assert s3.list_objects_v2(Bucket="archive-logs", Prefix="s3/")["KeyCount"] > 0
        route = dict(Role="arn:aws:iam::123456789012:role/Copy", Rules=[dict(
            ID="backup", Status="Enabled", Filter={"Prefix": "backup/"}, Priority=1,
            DeleteMarkerReplication={"Status": "Enabled"}, Destination={"Bucket": "arn:aws:s3:::archive-copy"}
        )])
        bucket = ("--bucket", "archive")
        cli("s3api", "put-bucket-versioning", *bucket, "--versioning-configuration", "Status=Enabled")
        cli("s3api", "put-bucket-replication", *bucket, "--replication-configuration", json.dumps(route))
        assert json.loads(cli("s3api", "get-bucket-replication", *bucket))["ReplicationConfiguration"] == route
        cli("s3api", "delete-bucket-replication", *bucket)
        print("AWS CLI V2 replication rule round trip and deletion passed")
        print("CLI metrics, logging, CORS, tags, sync, copy, multipart copy, headers, V1, location and batch deletion passed")
    if options.hybrid:
        events = [json.loads(line) for line in (root/"audit").read_text().splitlines() if line.startswith("{")]
        assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
        assert any(e["request"]["operation"]=="CompleteMultipartUpload" and e["status"]==200 for e in events)
        print(f"Hybrid CLI session verified across {len(events)} audit events")
