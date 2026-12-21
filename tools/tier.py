"""Move one immutable Cutie version into a separate Object Lock S3 bucket."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

FIELDS = ("ContentType", "ContentEncoding", "ContentDisposition", "ContentLanguage",
          "CacheControl", "Metadata")
LIMIT = 64 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def endpoint(prefix):
    url = os.environ[prefix + "_URL"]
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username
            and not parsed.query and not parsed.fragment and parsed.path in ("", "/"),
            "expected a TLS endpoint")
    return boto3.client("s3", endpoint_url=url, region_name=os.getenv(prefix + "_REGION", "us-east-1"),
                        verify=os.getenv(prefix + "_CA") or True,
                        aws_access_key_id=os.environ[prefix + "_ACCESS_KEY"],
                        aws_secret_access_key=os.environ[prefix + "_SECRET_KEY"],
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                                      retries={"total_max_attempts": 1}))


def read(result, limit=LIMIT):
    with result["Body"] as stream:
        require(result["ContentLength"] <= limit, "object exceeds tier limit")
        body = stream.read(limit + 1)
        require(len(body) == result["ContentLength"], "incomplete read")
        return body


def digest(body):
    return hashlib.sha256(body).hexdigest()


def version(v):
    require(v and v != "null", "immutable version required")
    return v


def pinned(cold, receipt, until=None):
    require(receipt["endpoint"] == cold.meta.endpoint_url, "archive endpoint mismatch")
    target = dict(Bucket=receipt["bucket"], Key=receipt["key"], VersionId=version(receipt["version"]))
    result = cold.get_object(**target)
    data = read(result, LIMIT + 65536)
    require(result.get("VersionId") == target["VersionId"] and digest(data) == receipt["sha256"],
            "archive version or digest mismatch")
    if until:
        lock = cold.get_object_retention(**target)["Retention"]
        require(lock["Mode"] == "COMPLIANCE" and lock["RetainUntilDate"] >= until,
                "insufficient archive retention")
    header, raw = data.split(b"\n", 1)
    manifest = json.loads(header)
    require(manifest["format"] == 1 and digest(raw) == manifest["sha256"]
            and manifest["source"] == receipt["source"], "invalid archive manifest")
    return manifest, raw


def persist(path, receipt):
    # Link only after fsync. Never replace a previously published receipt.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(json.dumps(receipt, sort_keys=True).encode())
            tmp.flush()
            os.fsync(tmp.fileno())
            os.link(tmp.name, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.unlink(tmp.name)


def export(hot, cold, source, archive, receipt, days, move=False):
    require(hot.meta.endpoint_url != cold.meta.endpoint_url, "use a separate endpoint")
    require(1 <= days <= 36500, "invalid retention")
    version(source["VersionId"])
    item = hot.get_object(**source)
    body = read(item)
    require(item["VersionId"] == source["VersionId"] and not item.get("TagCount")
            and not item.get("Expires") and not item.get("WebsiteRedirectLocation")
            and not item.get("ObjectLockMode") and item.get("ObjectLockLegalHoldStatus") != "ON"
            and not item.get("SSEKMSKeyId") and not item.get("MissingMeta"), "unsupported metadata or protection")
    require(not hot.get_object_tagging(**source)["TagSet"], "tagged object")
    manifest = dict(format=1, source=source, origin=hot.meta.endpoint_url, sha256=digest(body),
                    attributes={k: item[k] for k in FIELDS if k in item})
    header = json.dumps(manifest, sort_keys=True).encode()
    require(len(header) < 65536, "metadata too large")
    data = header + b"\n" + body
    key = "cutie-tier/v1/" + digest(data)
    until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=days)
    result = cold.put_object(Bucket=archive, Key=key, Body=data,
                             ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode(),
                             ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)
    proof = dict(endpoint=cold.meta.endpoint_url, bucket=archive, key=key, source=source,
                 version=version(result.get("VersionId")), sha256=digest(data))
    pinned(cold, proof, until)
    persist(receipt, proof)
    if move:
        def guard(request, **_):
            request.headers["x-amz-if-match-archive-version"] = source["VersionId"]
        event = "before-sign.s3.DeleteObject"
        hot.meta.events.register(event, guard)
        try:
            result = hot.delete_object(**source)
            require(result.get("VersionId") == source["VersionId"], "check source before retrying")
        finally:
            hot.meta.events.unregister(event, guard)


def restore(hot, cold, receipt, dest):
    manifest, data = pinned(cold, json.loads(receipt.read_bytes()))
    require(set(manifest["attributes"]) <= set(FIELDS), "unexpected metadata")
    result = hot.put_object(**dest, **manifest["attributes"], Body=data, IfNoneMatch="*")
    check = hot.get_object(**dest, VersionId=version(result.get("VersionId")))
    require(digest(read(check)) == manifest["sha256"], "restore verification failed")


def sweep(hot, cold, bucket, prefix, directory, archive, days, after, limit, apply):
    """Archive eligible live versions. Use the receipt as a durable stop on ambiguous retries."""
    require(prefix and prefix.endswith("/") and directory.is_dir(), "supply a directory prefix and receipt directory")
    require(1 <= limit <= 1000 and after >= 1, "invalid batch or age")
    cutoff = datetime.now(timezone.utc) - timedelta(days=after)
    count = 0
    for page in hot.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        for row in page.get("Versions", []):
            if not row["IsLatest"] or row["LastModified"] > cutoff or row["Size"] > LIMIT:
                continue
            if row["VersionId"] == "null" or row.get("StorageClass") not in (None, "STANDARD", "STANDARD_IA"):
                continue
            obj = dict(Bucket=bucket, Key=row["Key"], VersionId=row["VersionId"])
            require(obj["Key"].startswith(prefix), "unexpected prefix in source listing")
            name = digest(json.dumps([hot.meta.endpoint_url, obj], sort_keys=True).encode()) + ".json"
            path = directory / name
            require(not path.exists(), "source version still present after receipt publication, inspect " + name)
            print(json.dumps(dict(source=obj, receipt=name, move=apply)), flush=True)
            if apply:
                export(hot, cold, obj, archive, path, days, True)
            count += 1
            if count >= limit:
                return count
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["copy", "move", "restore", "sweep"])
    parser.add_argument("bucket")
    parser.add_argument("key")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--archive")
    parser.add_argument("--retention-days", type=int)
    parser.add_argument("--after-days", type=int)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--apply", action="store_true", help="authorize moves in sweep mode")
    args = parser.parse_args()
    hot, cold = endpoint("CUTIE_HOT"), endpoint("CUTIE_COLD")
    require(hot.get_bucket_versioning(Bucket=args.bucket).get("Status") == "Enabled",
            "hot bucket must be versioned")
    obj = dict(Bucket=args.bucket, Key=args.key)
    if args.operation == "sweep":
        require(args.archive and args.retention_days and args.after_days,
                "specify --archive, --retention-days, --after-days")
        sweep(hot, cold, args.bucket, args.key, args.receipt, args.archive, args.retention_days,
              args.after_days, args.limit, args.apply)
    elif args.operation == "restore":
        restore(hot, cold, args.receipt, obj)
    else:
        require(args.archive and args.version and args.retention_days and not args.receipt.exists(),
                "specify --archive, --version, --retention-days and a fresh receipt path")
        export(hot, cold, dict(**obj, VersionId=args.version), args.archive, args.receipt,
               args.retention_days, args.operation == "move")


if __name__ == "__main__":
    main()
