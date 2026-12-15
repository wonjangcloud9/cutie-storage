"""Report idle multipart uploads on the local Cutie Storage endpoint. Read only."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session


def inspect_upload(client, target, initiated, pagination):
    latest = initiated
    count = size = 0
    pages = client.get_paginator("list_parts").paginate(**target, PaginationConfig=pagination)
    for page in pages:
        for part in page.get("Parts", []):
            latest = max(latest, part["LastModified"])
            count += 1
            size += part["Size"]
    return latest, count, size


def report(client, bucket, prefix, cutoff, page_size):
    pagination = {"PageSize": page_size}
    pages = client.get_paginator("list_multipart_uploads").paginate(
        Bucket=bucket, Prefix=prefix, PaginationConfig=pagination)
    candidates = []
    vanished = 0
    for page in pages:
        for upload in page.get("Uploads", []):
            initiated = upload["Initiated"]
            if initiated >= cutoff:
                continue
            target = dict(Bucket=bucket, Key=upload["Key"], UploadId=upload["UploadId"])
            try:
                latest, count, size = inspect_upload(client, target, initiated, pagination)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchUpload":
                    raise
                vanished += 1
                continue
            if latest < cutoff:
                candidates.append(dict(**target, Initiated=initiated.isoformat(),
                                       LastActivity=latest.isoformat(), Parts=count, Bytes=size))
    return dict(Bucket=bucket, Prefix=prefix, Before=cutoff.isoformat(), Vanished=vanished,
                CandidateBytes=sum(row["Bytes"] for row in candidates), Candidates=candidates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bucket")
    parser.add_argument("--prefix", default="")
    parser.add_argument("--idle-days", type=int, required=True)
    parser.add_argument("--ca", help="Use HTTPS with this trusted CA bundle")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--page-size", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.idle_days <= 36500 or not 1 <= args.page_size <= 1000 or not 1 <= args.port <= 65535:
        parser.error("Use 1–36500 days, 1–1000 items per page and a port from 1 to 65535.")
    if not os.getenv("CUTIE_ACCESS_KEY") or not os.getenv("CUTIE_SECRET_KEY"):
        parser.error("Set CUTIE_ACCESS_KEY and CUTIE_SECRET_KEY.")
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.idle_days)
    scheme = "https" if args.ca else "http"
    try:
        with closing(get_session().create_client(
            "s3", endpoint_url=f"{scheme}://127.0.0.1:{args.port}", verify=args.ca, region_name="us-east-1",
            aws_access_key_id=os.environ["CUTIE_ACCESS_KEY"],
            aws_secret_access_key=os.environ["CUTIE_SECRET_KEY"],
            config=Config(signature_version="s3v4", proxies={}, s3={"addressing_style": "path"}),
        )) as client:
            result = report(client, args.bucket, args.prefix, cutoff, args.page_size)
    except (ClientError, BotoCoreError) as exc:
        parser.exit(1, f"Scan failed: {exc}\n")
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
