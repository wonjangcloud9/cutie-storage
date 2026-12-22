"""Move one immutable Cutie version into a separate Object Lock S3 bucket."""
import argparse
from contextlib import contextmanager
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import sys
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

FIELDS = ("ContentType", "ContentEncoding", "ContentDisposition", "ContentLanguage",
          "CacheControl", "Metadata")
PART = 8 * 1024 * 1024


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


def blocks(stream, prefix=b""):
    while True:
        piece = stream.read(PART - len(prefix))
        if not piece and not prefix:
            return
        yield prefix + piece
        prefix = b""


def checksum(result, headers=None):
    value = hashlib.sha256()
    size = 0
    with result["Body"] as stream:
        for part in blocks(stream):
            if headers is not None and not size:
                headers.append(part[:65536].split(b"\n", 1)[0])
            value.update(part)
            size += len(part)
    require(size == result["ContentLength"], "incomplete read")
    return value.hexdigest()


def send(client, dest, stream, length, expected, attributes, prefix=b"", create=False):
    """Validate before committing, even when data spans multiple requests."""
    condition = {"IfNoneMatch": "*"} if create else {}
    chunks = blocks(stream, prefix)
    if length <= PART:
        data = next(chunks, b"")
        require(len(data) == length and not next(chunks, None) and digest(data) == expected,
                "transfer digest mismatch")
        return client.put_object(**dest, **attributes, **condition, Body=data,
                                 ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode())
    stage = client.create_multipart_upload(**dest, **attributes, ChecksumAlgorithm="SHA256")
    upload = dict(**dest, UploadId=stage["UploadId"])
    parts = []
    running = hashlib.sha256()
    count = 0
    try:
        for number, data in enumerate(chunks, 1):
            running.update(data)
            count += len(data)
            check = base64.b64encode(hashlib.sha256(data).digest()).decode()
            result = client.upload_part(**upload, PartNumber=number, Body=data, ChecksumSHA256=check)
            parts.append(dict(PartNumber=number, ETag=result["ETag"], ChecksumSHA256=check))
        require(count == length and running.hexdigest() == expected, "transfer digest mismatch")
        return client.complete_multipart_upload(**upload, **condition, MultipartUpload={"Parts": parts})
    except BaseException:
        client.abort_multipart_upload(**upload)
        raise


def digest(body):
    return hashlib.sha256(body).hexdigest()


def version(v):
    require(v and v != "null", "immutable version required")
    return v


@contextmanager
def pinned(cold, receipt, until=None):
    require(receipt["endpoint"] == cold.meta.endpoint_url, "archive endpoint mismatch")
    target = dict(Bucket=receipt["bucket"], Key=receipt["key"], VersionId=version(receipt["version"]))
    result = cold.get_object(**target)
    headers = []
    require(result.get("VersionId") == target["VersionId"] and checksum(result, headers) == receipt["sha256"],
            "archive version or digest mismatch")
    if until:
        lock = cold.get_object_retention(**target)["Retention"]
        require(lock["Mode"] == "COMPLIANCE" and lock["RetainUntilDate"] >= until,
                "insufficient archive retention")
    result = cold.get_object(**target)
    with result["Body"] as stream:
        head = stream.read(65536)
        header, raw = head.split(b"\n", 1)
        require(headers == [header], "archive header changed")
        manifest = json.loads(header)
        require(manifest["format"] == 1 and manifest["source"] == receipt["source"]
                and result.get("VersionId") == target["VersionId"], "invalid archive manifest")
        yield manifest, stream, raw, result["ContentLength"] - len(header) - 1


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


def export(hot, cold, source, archive, receipt, days, move=False, automatic=False):
    require(hot.meta.endpoint_url != cold.meta.endpoint_url, "use a separate endpoint")
    require(1 <= days <= 36500, "invalid retention")
    version(source["VersionId"])
    item = hot.get_object(**source)
    body_hash = checksum(item)
    require(item["VersionId"] == source["VersionId"] and not item.get("TagCount")
            and not item.get("Expires") and not item.get("WebsiteRedirectLocation")
            and not item.get("ObjectLockMode") and item.get("ObjectLockLegalHoldStatus") != "ON"
            and not item.get("SSEKMSKeyId") and not item.get("MissingMeta"), "unsupported metadata or protection")
    require(not hot.get_object_tagging(**source)["TagSet"], "tagged object")
    manifest = dict(format=1, source=source, origin=hot.meta.endpoint_url, sha256=body_hash,
                    attributes={k: item[k] for k in FIELDS if k in item})
    header = json.dumps(manifest, sort_keys=True).encode()
    require(len(header) < 65536, "metadata too large")
    prefix = header + b"\n"
    combined = hashlib.sha256(prefix)
    with hot.get_object(**source)["Body"] as stream:
        for part in blocks(stream):
            combined.update(part)
    key = "cutie-tier/v1/" + combined.hexdigest()
    until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=days)
    with hot.get_object(**source)["Body"] as stream:
        result = send(cold, dict(Bucket=archive, Key=key), stream, len(prefix)+item["ContentLength"],
                      combined.hexdigest(), dict(ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until),
                      prefix=prefix)
    proof = dict(endpoint=cold.meta.endpoint_url, bucket=archive, key=key, source=source,
                 version=version(result.get("VersionId")), sha256=combined.hexdigest())
    with pinned(cold, proof, until) as (stored, stream, raw, length):
        require(stored == manifest and length == item["ContentLength"], "archive metadata mismatch")
        check = hashlib.sha256(raw)
        for part in blocks(stream):
            check.update(part)
        require(check.hexdigest() == body_hash, "archive body mismatch")
    persist(receipt, proof)
    if move:
        encoded = json.dumps(proof, sort_keys=True).encode()
        require(receipt.read_bytes() == encoded, "receipt changed")
        retire(hot, source, digest(encoded) if automatic else None)


def retire(hot, source, token):
    def guard(request, **_):
        request.headers["x-amz-if-match-archive-version"] = source["VersionId"]
        if token:
            request.headers["x-amz-cutie-tier-receipt"] = token
    event = "before-sign.s3.DeleteObject"
    hot.meta.events.register(event, guard)
    try:
        result = hot.delete_object(**source)
        require(result.get("VersionId") == source["VersionId"], "check source before retrying")
    finally:
        hot.meta.events.unregister(event, guard)


def restore(hot, cold, receipt, dest, token=None):
    content = receipt.read_bytes()
    proof = json.loads(content)
    if token:
        require(digest(content) == token and all(proof["source"][k] == v for k, v in dest.items()),
                "receipt does not belong to restore request")
    with pinned(cold, proof) as (manifest, stream, raw, length):
        require(set(manifest["attributes"]) <= set(FIELDS), "unexpected metadata")
        def authorize(request, **_):
            request.headers["x-amz-cutie-tier-restore"] = token
        event = "before-sign.s3." + ("CompleteMultipartUpload" if length > PART else "PutObject")
        if token:
            hot.meta.events.register(event, authorize)
        try:
            result = send(hot, dest, stream, length, manifest["sha256"], manifest["attributes"], raw, True)
        finally:
            if token:
                hot.meta.events.unregister(event, authorize)
    check = hot.get_object(**dest, VersionId=version(result.get("VersionId")))
    require(checksum(check) == manifest["sha256"], "restore verification failed")


def sweep(hot, cold, bucket, prefix, directory, archive, days, after, limit, apply):
    """Archive eligible live versions. Use the receipt as a durable stop on ambiguous retries."""
    require(prefix and prefix.endswith("/") and directory.is_dir(), "supply a directory prefix and receipt directory")
    require(1 <= limit <= 1000 and after >= 1, "invalid batch or age")
    cutoff = datetime.now(timezone.utc) - timedelta(days=after)
    count = 0
    for page in hot.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        for row in page.get("Versions", []):
            if not row["IsLatest"] or row["LastModified"] > cutoff:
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


def worker():
    _, bucket, key, original, token = json.loads(os.environ["CUTIE_TIER_JOB"])
    hot, cold = endpoint("CUTIE_HOT"), endpoint("CUTIE_COLD")
    source = dict(Bucket=bucket, Key=key, VersionId=version(original))
    folder = Path(os.environ["CUTIE_TIER_RECEIPTS"])
    require(folder.is_absolute() and folder.is_dir() and not folder.stat().st_mode & 0o077,
            "private absolute receipts directory required")
    receipt = folder / (digest(json.dumps(source, sort_keys=True).encode()) + ".json")
    if token:
        restore(hot, cold, receipt, dict(Bucket=bucket, Key=key), token)
    else:
        # Never trust an orphan receipt as authority to retire a version.
        # Inspect interrupted moves manually before retrying.
        require(not receipt.exists(), "inspect orphan receipt before resuming")
        export(hot, cold, source, os.environ["CUTIE_TIER_BUCKET"], receipt,
               int(os.environ["CUTIE_TIER_RETENTION_DAYS"]), move=True, automatic=True)


def main():
    if sys.argv[1:] == ["worker"]:
        try:
            worker()
        except Exception as error:
            print("tier worker failed:", type(error).__name__, file=sys.stderr)
            raise SystemExit(1) from None
        return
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
