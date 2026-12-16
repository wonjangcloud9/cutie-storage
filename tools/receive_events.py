"""Save one bounded page of local queue messages. Require a dedicated event_consumer."""
import argparse
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session


def check(ok):
    if not ok:
        raise ValueError("receipt verification failed")


def persist(directory, name, data):
    # A crash after publication but before acknowledgement is replayable.
    path = directory / name
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".pending-") as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as saved:
        info = os.fstat(saved.fileno())
        check(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.geteuid())
        check(saved.read(len(data)+1) == data)
        os.fsync(saved.fileno())
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def receive(client, args):
    info = args.directory.lstat()
    check(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.geteuid())
    page = client.list_objects_v2(Bucket=args.bucket, Prefix="events/", MaxKeys=args.limit)
    count = 0
    for item in page.get("Contents", []):
        key = item["Key"]
        check(re.fullmatch(r"events/[0-9A-F]{16}-[0-9a-f]{32}\.json", key))
        target = dict(Bucket=args.bucket, Key=key, IfMatch=item["ETag"])
        response = client.get_object(**target, ChecksumMode="ENABLED")
        with closing(response["Body"]) as stream:
            check(response["ResponseMetadata"]["HTTPHeaders"].get("x-cutie-event-receipt") == "1")
            check(response["ETag"] == item["ETag"] and response["ContentLength"] == item["Size"] <= 65536)
            data = stream.read()
        check(len(data) == item["Size"])
        check(response.get("ChecksumSHA256") == base64.b64encode(hashlib.sha256(data).digest()).decode())
        check(isinstance(json.loads(data), dict))
        persist(args.directory, key.split("/")[1], data)
        if args.ack:
            client.delete_object(**target)
        count += 1
    return {"saved": count, "acknowledged": count if args.ack else 0, "more": page["IsTruncated"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bucket")
    parser.add_argument("directory", type=Path, help="Existing private local directory (0700)")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--ca")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--ack", action="store_true", help="Conditionally delete each verified queue message after local sync")
    args = parser.parse_args()
    if os.name != "posix" or not 1 <= args.limit <= 1000 or not 1 <= args.port <= 65535:
        parser.error("Use POSIX, port 1..65535 and limit 1..1000.")
    if not all(os.getenv(name) for name in ("CUTIE_EVENT_ACCESS_KEY", "CUTIE_EVENT_SECRET_KEY")):
        parser.error("Set CUTIE_EVENT_ACCESS_KEY and CUTIE_EVENT_SECRET_KEY.")
    try:
        with closing(get_session().create_client(
            "s3", endpoint_url=f"https://127.0.0.1:{args.port}", verify=args.ca or True,
            region_name="us-east-1", aws_access_key_id=os.environ["CUTIE_EVENT_ACCESS_KEY"],
            aws_secret_access_key=os.environ["CUTIE_EVENT_SECRET_KEY"],
            config=Config(signature_version="s3v4", proxies={}, s3={"addressing_style":"path"},
                          retries={"max_attempts":0}),
        )) as client:
            print(json.dumps(receive(client, args)))
    except (BotoCoreError, ClientError, KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"Queue transfer stopped ({type(exc).__name__}). Check saved files before retrying.\n")


if __name__ == "__main__":
    main()
