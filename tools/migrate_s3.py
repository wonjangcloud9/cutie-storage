"""Read-only source. Revalidate target histories before appending new versions."""

import hashlib
import json
import os
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

PART = 8 * 1024 * 1024
FIELDS = (
    "ContentType",
    "ContentDisposition",
    "ContentEncoding",
    "ContentLanguage",
    "CacheControl",
    "Expires",
    "Metadata",
)


def client(url, prefix):
    parts = urlsplit(url)
    local = parts.scheme == "http" and parts.hostname in {
        "127.0.0.1",
        "localhost",
        "::1",
    }
    if (
        (not local and parts.scheme != "https")
        or not parts.hostname
        or parts.username is not None
        or parts.query
        or parts.fragment
        or parts.path not in ("", "/")
    ):
        raise ValueError("Expected an HTTPS origin or loopback HTTP origin")
    return boto3.client(
        "s3",
        endpoint_url=url,
        region_name=os.getenv(prefix + "_REGION", "us-east-1"),
        aws_access_key_id=os.environ[prefix + "_ACCESS_KEY"],
        aws_secret_access_key=os.environ[prefix + "_SECRET_KEY"],
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 2},
        ),
    )


def head(server, ref):
    try:
        return server.head_object(**ref)
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
        return None


def tags(server, ref):
    return {x["Key"]: x["Value"] for x in server.get_object_tagging(**ref)["TagSet"]}


def metadata(record):
    return {k: record[k] for k in FIELDS if k in record}


def chunks(stream, digest):
    while block := stream.read(PART):
        digest.update(block)
        yield block


def checksum(server, ref, etag):
    digest = hashlib.sha256()
    with closing(server.get_object(**ref, IfMatch=etag)["Body"]) as body:
        for _ in chunks(body, digest):
            pass
    return digest.hexdigest()


def copy_current(
    source, target, src, dst, info, labels, condition=None, protection=None
):
    condition = condition or {"IfNoneMatch": "*"}
    options = metadata(info)
    if protection:
        options.update(protection)
    if labels:
        options["Tagging"] = urlencode(labels)
    digest = hashlib.sha256()
    size = info["ContentLength"]
    with closing(source.get_object(**src, IfMatch=info["ETag"])["Body"]) as body:
        if size <= PART:
            data = body.read()
            digest.update(data)
            result = target.put_object(**dst, **options, Body=data, **condition)
        else:
            upload = target.create_multipart_upload(**dst, **options)
            session = dict(dst, UploadId=upload["UploadId"])
            try:
                parts = []
                for number, block in enumerate(chunks(body, digest), 1):
                    result = target.upload_part(
                        **session, PartNumber=number, Body=block
                    )
                    parts.append({"PartNumber": number, "ETag": result["ETag"]})
                result = target.complete_multipart_upload(
                    **session, MultipartUpload={"Parts": parts}, **condition
                )
            except BaseException:
                target.abort_multipart_upload(**session)
                raise
    return digest.hexdigest(), result.get("VersionId")


def transfer(source, target, src, dst, item, apply, verify):
    existing = head(target, dst)
    info = source.head_object(**src, IfMatch=item["ETag"])
    if info.get("ObjectLockMode") or info.get("ObjectLockLegalHoldStatus") == "ON":
        return "protected"
    if info["ContentLength"] > 10000 * PART:
        return "too_large"
    if verify and not existing:
        return "missing"
    if not apply and not verify:
        return "compare" if existing else "planned"
    labels = tags(source, src)
    if existing:
        expected = checksum(source, src, info["ETag"])
    else:
        expected, _ = copy_current(source, target, src, dst, info, labels)
    current = target.head_object(**dst)
    if (
        metadata(current) != metadata(info)
        or current["ContentLength"] != info["ContentLength"]
        or checksum(target, dst, current["ETag"]) != expected
        or tags(target, dst) != labels
    ):
        return "conflict" if existing else "verification_failed"
    latest = head(source, src)
    if latest is not None and (
        latest["ETag"] == info["ETag"]
        and metadata(latest) == metadata(info)
        and tags(source, src) == labels
    ):
        return "matched" if existing else "copied"
    return "source_changed"


def history(server, bucket, prefix):
    # boto3 splits versions and markers into separate arrays. One row per page
    # retains server ordering even for ties within the same second.
    result = {}
    cursor = {}
    seen = set()
    while True:
        page = server.list_object_versions(
            Bucket=bucket, Prefix=prefix, MaxKeys=1, **cursor
        )
        rows = [
            (obj, marker)
            for field, marker in (("Versions", False), ("DeleteMarkers", True))
            for obj in page.get(field, [])
        ]
        if not rows and not page["IsTruncated"] and not cursor:
            return {}
        if len(rows) != 1:
            raise ValueError("Unexpected version page")
        obj, marker = rows[0]
        key, version = obj["Key"], obj["VersionId"]
        if (
            not key.startswith(prefix)
            or not version
            or (key, version) in seen
            or obj["IsLatest"] != (key not in result)
        ):
            raise ValueError("Ambiguous version order or changing inventory")
        seen.add((key, version))
        if len(seen) > 10000:
            raise ValueError("Over 10000 history rows. Use a narrower --prefix")
        result.setdefault(key, []).append((version, marker, obj.get("ETag")))
        if not page["IsTruncated"]:
            break
        cursor = {
            "KeyMarker": page["NextKeyMarker"],
            "VersionIdMarker": page["NextVersionIdMarker"],
        }
        # MinIO can append a listing cache token to NextKeyMarker.
        if not cursor["KeyMarker"] or cursor["VersionIdMarker"] != version:
            raise ValueError("Unexpected version cursor")
    for rows in result.values():
        rows.reverse()
    return result


def lock_options(server, ref, *, writing=False):
    # HEAD can omit retention and legal hold without permission. Require both
    # dedicated reads and never round a deadline down during SDK serialization.
    status = server.get_object_legal_hold(**ref)["LegalHold"]["Status"]
    if status not in ("ON", "OFF"):
        raise ValueError("Unknown legal hold state")
    options = {"ObjectLockLegalHoldStatus": status}
    retention = server.get_object_retention(**ref)["Retention"]
    if retention == {}:
        return options
    mode = retention["Mode"]
    deadline = retention["RetainUntilDate"]
    if mode not in {"COMPLIANCE", "GOVERNANCE"} or deadline.tzinfo is None:
        raise ValueError("Invalid retention state")
    if writing:
        if deadline <= datetime.now(deadline.tzinfo):
            raise ValueError("Expired retention cannot be replayed as a new deadline")
        if deadline.microsecond:
            deadline = deadline.replace(microsecond=0) + timedelta(seconds=1)
    options.update(ObjectLockMode=mode, ObjectLockRetainUntilDate=deadline)
    return options


def check_locks(source, target, src, dst):
    incoming = lock_options(source, src)
    stored = lock_options(target, dst)
    until = incoming.get("ObjectLockRetainUntilDate")
    if until and until.microsecond:
        incoming["ObjectLockRetainUntilDate"] = until.replace(
            microsecond=0
        ) + timedelta(seconds=1)
    if incoming != stored:
        raise ValueError("Retention or legal hold mismatch. Inspect destination")


def verify_version(source, target, src, dst, etag, expected=None):
    original = source.head_object(**src, IfMatch=etag)
    replica = target.head_object(**dst)
    if (
        original["ContentLength"] != replica["ContentLength"]
        or metadata(original) != metadata(replica)
        or tags(source, src) != tags(target, dst)
        or (expected or checksum(source, src, etag))
        != checksum(target, dst, replica["ETag"])
    ):
        raise ValueError("Version conflict. Target retained for review")
    return replica["ETag"]


def lock_config(server, bucket, preserve=False, destination=False):
    try:
        config = server.get_object_lock_configuration(Bucket=bucket)
    except ClientError as error:
        if error.response["Error"]["Code"] in {
            "ObjectLockConfigurationNotFoundError",
            "NoSuchObjectLockConfiguration",
        }:
            if preserve:
                raise ValueError(
                    "Both buckets must have Object Lock enabled"
                ) from error
            return
        raise
    definition = config["ObjectLockConfiguration"]
    enabled = definition.get("ObjectLockEnabled") == "Enabled"
    if preserve != enabled:
        raise ValueError(
            "Use --versions --preserve-lock only with two Object Lock buckets"
        )
    if destination and definition.get("Rule"):
        raise ValueError("Target default retention could alter incoming deadlines")


def versions(args, source, target, dest, report):
    if args.apply and not args.exclusive_target:
        raise ValueError(
            "Stop other writers and confirm --exclusive-target before replay"
        )
    for server, bucket in ((source, args.bucket), (target, dest)):
        if server.get_bucket_versioning(Bucket=bucket).get("Status") != "Enabled":
            raise ValueError("Both buckets must have versioning Enabled")
        lock_config(server, bucket, args.preserve_lock, server is target)
    original = history(source, args.bucket, args.prefix)
    replica = history(target, dest, args.prefix)
    if replica.keys() - original.keys():
        raise ValueError("Target contains foreign keys")
    counts = {"matched": 0, "planned": 0, "copied": 0, "markers": 0}

    def record(key, version, target_version, marker, outcome):
        counts[outcome] += 1
        counts["markers"] += int(marker)
        if report:
            print(
                json.dumps(
                    {
                        "key": key,
                        "source_version": version,
                        "target_version": target_version,
                        "delete_marker": marker,
                        "result": outcome,
                    }
                ),
                file=report,
                flush=True,
            )

    # Check all existing history before extending any key.
    for key, rows in original.items():
        prior = replica.setdefault(key, [])
        if len(prior) > len(rows):
            raise ValueError("Target history is longer than source")
        for index, (version, marker, etag) in enumerate(rows):
            src = {"Bucket": args.bucket, "Key": key, "VersionId": version}
            if index < len(prior):
                target_id, is_marker, _ = prior[index]
                if marker != is_marker:
                    raise ValueError("Delete marker order differs")
                if not marker:
                    verify_version(
                        source,
                        target,
                        src,
                        {"Bucket": dest, "Key": key, "VersionId": target_id},
                        etag,
                    )
                    if args.preserve_lock:
                        check_locks(
                            source,
                            target,
                            src,
                            {"Bucket": dest, "Key": key, "VersionId": target_id},
                        )
                record(key, version, target_id, marker, "matched")
            else:
                if not marker:
                    info = source.head_object(**src, IfMatch=etag)
                    if info["ContentLength"] > 10000 * PART or (
                        not args.preserve_lock
                        and (
                            info.get("ObjectLockMode")
                            or info.get("ObjectLockLegalHoldStatus") == "ON"
                        )
                    ):
                        raise ValueError("Protected or oversized version")
                    if args.preserve_lock:
                        lock_options(source, src, writing=True)
                    tags(source, src)
                if not args.apply:
                    record(key, version, None, marker, "planned")
    if args.apply:
        if history(source, args.bucket, args.prefix) != original:
            raise ValueError("Source changed during planning")
        for key, rows in original.items():
            prior = replica[key]
            dst = {"Bucket": dest, "Key": key}
            for version, marker, etag in rows[len(prior) :]:
                if target.get_bucket_versioning(Bucket=dest).get("Status") != "Enabled":
                    raise ValueError("Target versioning changed")
                latest = target.list_object_versions(Bucket=dest, Prefix=key, MaxKeys=1)
                current = [
                    item["VersionId"]
                    for kind in ("Versions", "DeleteMarkers")
                    for item in latest.get(kind, [])
                    if item["Key"] == key
                ]
                if current != ([prior[-1][0]] if prior else []):
                    raise ValueError("Target changed during replay")
                condition = (
                    {"IfMatch": prior[-1][2]} if prior and not prior[-1][1] else {}
                )
                if marker:
                    result = target.delete_object(**dst, **condition)
                    if not result.get("DeleteMarker"):
                        raise ValueError("Expected a new delete marker")
                    target_id = result["VersionId"]
                    new_etag = None
                else:
                    src = {"Bucket": args.bucket, "Key": key, "VersionId": version}
                    info = source.head_object(**src, IfMatch=etag)
                    digest, target_id = copy_current(
                        source,
                        target,
                        src,
                        dst,
                        info,
                        tags(source, src),
                        condition,
                        lock_options(source, src, writing=True)
                        if args.preserve_lock
                        else None,
                    )
                    if not target_id or target_id == "null":
                        raise ValueError("Target did not create a new version")
                    new_etag = verify_version(
                        source,
                        target,
                        src,
                        dict(dst, VersionId=target_id),
                        etag,
                        digest,
                    )
                    if args.preserve_lock:
                        check_locks(source, target, src, dict(dst, VersionId=target_id))
                prior.append((target_id, marker, new_etag))
                record(key, version, target_id, marker, "copied")
        if (
            history(target, dest, args.prefix) != replica
            or history(source, args.bucket, args.prefix) != original
        ):
            raise ValueError("Inventory changed during replay")
    stats = {"scope": "versions", "results": counts}
    print(json.dumps(stats))
    if report:
        print(json.dumps(stats), file=report)
    return 2 if args.verify_only and counts["planned"] else 0


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate policy fields")
    return fields


def get_policy(server, bucket):
    try:
        raw = server.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return None
        raise
    return json.loads(raw, object_pairs_hook=unique_fields)


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def policy(args, source, target, dest, report):
    if args.prefix:
        raise ValueError("Bucket policy cannot be scoped by --prefix")
    doc = get_policy(source, args.bucket)
    if not doc:
        raise ValueError("Source has no policy. No destination changes")
    original = canonical(doc)
    statements = doc["Statement"]
    if isinstance(statements, dict):
        statements = [statements]
    public = False
    before = "arn:aws:s3:::" + args.bucket + "/"
    after = "arn:aws:s3:::" + dest + "/"
    for statement in statements:
        resources = statement["Resource"]
        single = isinstance(resources, str)
        if single:
            resources = [resources]
        if not isinstance(resources, list) or not all(
            isinstance(r, str) and r.startswith(before) for r in resources
        ):
            raise ValueError("Only source bucket object resources can be mapped")
        mapped = [after + r[len(before) :] for r in resources]
        statement["Resource"] = mapped[0] if single else mapped
        public |= statement["Effect"] == "Allow"
    body = canonical(doc)
    validation = subprocess.run(
        [args.binary(), "--check-bucket-policy", dest], input=body.encode(), check=False
    )
    if validation.returncode:
        raise ValueError("Policy validation failed. No changes made")
    current = get_policy(target, dest)
    if current is not None and current != doc:
        raise ValueError("A different destination policy already exists")
    digest = hashlib.sha256(
        canonical([args.from_url, args.bucket, args.to_url, dest, doc]).encode()
    ).hexdigest()
    outcome = "matched" if current is not None else "planned"
    if args.apply:
        if args.policy_sha256 != digest or not args.exclusive_target:
            raise ValueError(
                "Review the plan and supply --policy-sha256 and --exclusive-target"
            )
        if public and not args.allow_public_read:
            raise ValueError("Anonymous access requires --allow-public-read")
        if current is None:
            if (
                canonical(get_policy(source, args.bucket)) != original
                or get_policy(target, dest) is not None
            ):
                raise ValueError("Policy changed during planning")
            target.put_bucket_policy(Bucket=dest, Policy=body)
            if get_policy(target, dest) != doc:
                raise ValueError("Policy verification failed. Inspect target")
            outcome = "copied"
    stats = {
        "policy": doc,
        "policy_sha256": digest,
        "public_read_grant": public,
        "results": {outcome: 1},
    }
    print(json.dumps(stats))
    if report:
        print(json.dumps(stats), file=report)
    return 2 if args.verify_only and outcome != "matched" else 0


def listing(server, bucket, prefix):
    previous = None
    for page in server.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix
    ):
        for item in page.get("Contents", []):
            key = item["Key"]
            if not key.startswith(prefix) or (previous is not None and key <= previous):
                raise ValueError("Listing changed or keys are not ordered")
            previous = key
            yield item


def current(args, source, target, bucket, dest, report):
    versioning = source.get_bucket_versioning(Bucket=bucket).get("Status", "off")
    stats = {
        "mode": "apply" if args.apply else "verify" if args.verify_only else "plan",
        "source_versioning": versioning,
        "scope": "current objects only",
        "bucket": bucket,
        "target_bucket": dest,
        "objects": 0,
        "bytes": 0,
        "results": {},
    }

    def record(obj, result):
        counts = stats["results"]
        counts[result] = counts.get(result, 0) + 1
        if report:
            print(
                json.dumps(
                    {
                        "bucket": bucket,
                        "target_bucket": dest,
                        "key": obj["Key"],
                        "size": obj["Size"],
                        "result": result,
                    }
                ),
                file=report,
                flush=True,
            )

    # Merge two ordered listings without loading an entire bucket into memory.
    remote = listing(target, dest, args.prefix) if args.verify_only else iter(())
    other = next(remote, None)
    for item in listing(source, bucket, args.prefix):
        key = item["Key"]
        stats["objects"] += 1
        stats["bytes"] += item["Size"]
        while other and other["Key"] < key:
            record(other, "target_only")
            other = next(remote, None)
        if args.verify_only:
            if not other or other["Key"] != key:
                record(item, "missing")
                continue
            other = next(remote, None)
        result = transfer(
            source,
            target,
            {"Bucket": bucket, "Key": key},
            {"Bucket": dest, "Key": key},
            item,
            args.apply,
            args.verify_only,
        )
        record(item, result)
    while other:
        record(other, "target_only")
        other = next(remote, None)
    if report:
        print(json.dumps(stats), file=report)
    return stats


def migrate(args):
    report = None
    try:
        source = client(args.from_url, "MINIO" if args.source == "minio" else "SOURCE")
        target = client(args.to_url, "CUTIE")
        names = (
            [
                b["Name"]
                for page in source.get_paginator("list_buckets").paginate()
                for b in page.get("Buckets", [])
            ]
            if args.all_buckets
            else [args.bucket]
        )
        if not names:
            raise ValueError("Source has no visible buckets")
        for bucket in names:
            dest = args.target_bucket or bucket
            if args.from_url.rstrip("/") == args.to_url.rstrip("/") and bucket == dest:
                raise ValueError("Source and destination are identical")
            target.head_bucket(Bucket=dest)
            if args.apply and not args.versions and not args.policy:
                lock_config(source, bucket)
                lock_config(target, dest)
        if args.report:
            report = args.report.open("x", encoding="utf-8")
        if args.policy:
            return policy(args, source, target, dest, report)
        if args.versions:
            return versions(args, source, target, dest, report)
        summaries = [
            current(args, source, target, name, args.target_bucket or name, report)
            for name in names
        ]
        print(json.dumps({"buckets": summaries} if args.all_buckets else summaries[0]))
        allowed = (
            {"matched"}
            if args.verify_only
            else {"planned", "compare", "matched", "copied"}
        )
        return 2 if any(set(entry["results"]) - allowed for entry in summaries) else 0
    except (ClientError, BotoCoreError, ValueError, KeyError, OSError) as e:
        print(f"Migration stopped: {e}", file=sys.stderr)
        return 1
    finally:
        if report:
            report.close()
