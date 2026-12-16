"""Download one object over local HTTPS and publish only a verified new file."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import tempfile

from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError, ClientError, IncompleteReadError, ReadTimeoutError, ResponseStreamingError,
)
from botocore.session import get_session


def transfer(client, target, tmp, head, range_mib):
    """Retry only interrupted response streams, never an identity or hash failure."""
    size = head["ContentLength"]
    step = range_mib * 1024**2 if range_mib and size else 0
    for start in range(0, max(1, size), step or max(1, size)):
        end = min(size, start + step) if step else size
        request = dict(target, IfMatch=head["ETag"])
        if step:
            request["Range"] = f"bytes={start}-{end-1}"
        for attempt in range(3 if step else 1):
            response = client.get_object(**request)
            with closing(response["Body"]) as body:
                if (response.get("ETag") != head["ETag"]
                        or response.get("VersionId") != head.get("VersionId")
                        or response.get("ContentLength") != end - start
                        or response["ResponseMetadata"]["HTTPStatusCode"] != (206 if step else 200)
                        or response.get("ContentRange") != (
                            f"bytes {start}-{end-1}/{size}" if step else None)):
                    raise ValueError("object identity or span changed")
                try:
                    for block in body.iter_chunks(1024 * 1024):
                        if tmp.tell() + len(block) > end:
                            raise ValueError("oversized download")
                        tmp.write(block)
                except (IncompleteReadError, ReadTimeoutError, ResponseStreamingError):
                    if not step or attempt == 2:
                        raise
                    tmp.seek(start)
                    tmp.truncate()
                    continue
                if tmp.tell() != end:
                    raise ValueError("incomplete download")
                break


def download(client, target, destination, expected, range_mib=None):
    head = client.head_object(**target)
    etag = head.get("ETag")
    version = head.get("VersionId")
    if not etag or head.get("ContentLength") is None or target.get("VersionId", version) != version:
        raise ValueError("missing or unexpected object identity")

    # Pin every response. Passing a version implicitly would
    # require historical read access even for a current-only bucket reader.
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".cutie-") as tmp:
        transfer(client, target, tmp, head, range_mib)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: tmp.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError("SHA256 mismatch")
        # A concurrent creator wins. Never replace an existing file or symlink.
        os.link(tmp.name, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bucket")
    parser.add_argument("key")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--sha256", required=True, help="Trusted whole-file SHA256 in hex")
    parser.add_argument("--version-id")
    parser.add_argument("--range-mib", type=int, help="Use 1–64 MiB ranges with up to two stream retries each")
    parser.add_argument("--ca", help="Trusted CA bundle for the local server")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    if args.range_mib is not None and not 1 <= args.range_mib <= 64:
        parser.error("Range size must be 1–64 MiB.")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256) or not 1 <= args.port <= 65535:
        parser.error("Expected a 64-digit hexadecimal digest and port 1–65535.")
    if not os.getenv("CUTIE_ACCESS_KEY") or not os.getenv("CUTIE_SECRET_KEY"):
        parser.error("Set CUTIE_ACCESS_KEY and CUTIE_SECRET_KEY.")
    target = dict(Bucket=args.bucket, Key=args.key)
    if args.version_id is not None:
        target["VersionId"] = args.version_id
    try:
        with closing(get_session().create_client(
            "s3", endpoint_url=f"https://127.0.0.1:{args.port}", verify=args.ca or True,
            region_name="us-east-1", aws_access_key_id=os.environ["CUTIE_ACCESS_KEY"],
            aws_secret_access_key=os.environ["CUTIE_SECRET_KEY"],
            aws_session_token=os.getenv("CUTIE_SESSION_TOKEN"),
            config=Config(signature_version="s3v4", proxies={}, s3={"addressing_style": "path"}),
        )) as client:
            download(client, target, args.destination, args.sha256.lower(), args.range_mib)
    except ClientError as exc:
        parser.exit(1, f"Download failed ({exc.response['ResponseMetadata']['HTTPStatusCode']}).\n")
    except FileExistsError:
        parser.exit(1, "Destination already exists.\n")
    except (OSError, BotoCoreError, ValueError) as exc:
        parser.exit(1, f"Download failed ({type(exc).__name__}).\n")
    print("SHA256 verified")


if __name__ == "__main__":
    main()
