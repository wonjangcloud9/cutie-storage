"""Download one object over local HTTPS and publish only a verified new file."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import tempfile

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session


def download(client, target, destination, expected):
    head = client.head_object(**target)
    etag = head.get("ETag")
    version = head.get("VersionId")
    if not etag or head.get("ContentLength") is None or target.get("VersionId", version) != version:
        raise ValueError("missing or unexpected object identity")

    # Keep the response in one snapshot. Passing a version implicitly would
    # require historical read access even for a current-only bucket reader.
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".cutie-") as tmp:
        response = client.get_object(**target, IfMatch=etag)
        with closing(response["Body"]) as body:
            if (response.get("ETag") != etag or response.get("VersionId") != version
                    or response.get("ContentLength") != head["ContentLength"]):
                raise ValueError("object changed during transfer")
            for block in body.iter_chunks(1024 * 1024):
                tmp.write(block)
        if tmp.tell() != head["ContentLength"]:
            raise ValueError("incomplete download")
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
    parser.add_argument("--ca", help="Trusted CA bundle for the local server")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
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
            config=Config(signature_version="s3v4", proxies={}, s3={"addressing_style": "path"}),
        )) as client:
            download(client, target, args.destination, args.sha256.lower())
    except ClientError as exc:
        parser.exit(1, f"Download failed ({exc.response['ResponseMetadata']['HTTPStatusCode']}).\n")
    except FileExistsError:
        parser.exit(1, "Destination already exists.\n")
    except (OSError, BotoCoreError, ValueError) as exc:
        parser.exit(1, f"Download failed ({type(exc).__name__}).\n")
    print("SHA256 verified")


if __name__ == "__main__":
    main()
