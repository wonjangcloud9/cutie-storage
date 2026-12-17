"""Replay a quiescent Cutie Storage prefix into a dedicated versioned Object Lock bucket."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import urlencode, urlsplit

from audit_log import private_file
from botocore.exceptions import ClientError
from evidence_vault import connect, retention, rounded
from promotion_authority import wire
from writer_guard import exclusive

MAX_ROWS = 1024
MAX_BODY = 64 * 1024 * 1024
STATE = "versions.json"
HEADERS = (
    "ContentType",
    "ContentDisposition",
    "ContentEncoding",
    "ContentLanguage",
    "CacheControl",
    "Expires",
    "Metadata",
)


class ReplayError(Exception):
    """Only constant diagnostics. Never include server text, file paths or keys."""


def require(condition, reason):
    if not condition:
        raise ReplayError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(fd, state):
    # Publish a durable intent before each remote mutation. Never append to a
    # potentially torn file. An abandoned temporary file is not a checkpoint.
    raw = wire(dict(state=state, sha256=sha(wire(state))))
    require(len(raw) <= 16 * 1024 * 1024, "checkpoint too large")
    name = secrets.token_hex(16) + ".tmp"
    with private_file(name, dir_fd=fd, exclusive=True, append=True) as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(name, STATE, src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def load(fd, scope, verify):
    require(not os.fstat(fd).st_mode & 0o077, "state directory must be private")
    try:
        with private_file(STATE, dir_fd=fd) as stream:
            require(os.fstat(stream.fileno()).st_nlink == 1, "linked checkpoint")
            raw = stream.read(16 * 1024 * 1024 + 1)
    except FileNotFoundError:
        require(not verify and not os.listdir(fd), "expected existing checkpoint or empty directory")
        return dict(scope=scope, rows=[], pending=None)
    data = json.loads(raw)
    state = data["state"]
    require(raw == wire(dict(state=state, sha256=sha(wire(state)))), "damaged checkpoint")
    require(scope is None or state["scope"] == scope, "checkpoint scope changed")
    return state


def locked(client, bucket, *, target=False):
    require(client.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", "versioning required")
    try:
        conf = client.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    except ClientError as error:
        if not target and error.response["Error"]["Code"] == "ObjectLockConfigurationNotFoundError":
            return False
        raise
    require(conf.get("ObjectLockEnabled") == "Enabled", "missing object lock")
    require(not target or not conf.get("Rule"), "destination default retention conflicts with replay")
    return True


def page(client, bucket, prefix, cursor):
    # Boto3 exposes markers and data in separate arrays. One row per page
    # preserves interleaving even when multiple updates share a timestamp.
    result = client.list_object_versions(Bucket=bucket, Prefix=prefix, MaxKeys=1, **cursor)
    rows = [
        (r, kind == "DeleteMarkers") for kind in ("Versions", "DeleteMarkers") for r in result.get(kind, [])
    ]
    require(len(rows) <= 1 and "IsTruncated" in result, "ambiguous page")
    if not rows:
        require(not result["IsTruncated"], "empty truncated page")
        return None, {}
    item, marker = rows[0]
    key, version = item["Key"], item["VersionId"]
    require(item.get("IsLatest") is (key != cursor.get("KeyMarker")), "ambiguous version order")
    require(key.startswith(prefix) and version and version != "null", "unversioned history")
    after = {}
    if result["IsTruncated"]:
        require(
            result["NextKeyMarker"] == key and result["NextVersionIdMarker"] == version, "unexpected cursor"
        )
        after = dict(KeyMarker=key, VersionIdMarker=version)
    if not marker:
        require(0 <= item["Size"] <= MAX_BODY, "body exceeds 64 MiB")
    return dict(
        key=key, version=version, marker=marker, etag=item.get("ETag"), size=item.get("Size", 0)
    ), after


def history(client, bucket, prefix):
    cursor, seen, groups = {}, set(), {}
    while True:
        row, cursor = page(client, bucket, prefix, cursor)
        if row:
            identity = row["key"], row["version"]
            require(identity not in seen and len(seen) < MAX_ROWS, "repeated version or excessive history")
            seen.add(identity)
            groups.setdefault(row["key"], []).append(row)
        if not cursor:
            return {key: list(reversed(rows)) for key, rows in groups.items()}


def read(client, bucket, row, has_lock):
    if row["marker"]:
        return None, {}
    ref = dict(Bucket=bucket, Key=row["key"], VersionId=row["version"])
    annotations = client.list_object_annotations(**ref, MaxAnnotationResults=1)
    require(
        not annotations.get("Annotations") and not annotations.get("NextContinuationToken"),
        "annotations unsupported",
    )
    tags = client.get_object_tagging(**ref)["TagSet"]
    options = {}
    if tags:
        options["Tagging"] = urlencode(sorted((t["Key"], t["Value"]) for t in tags))
    if has_lock:
        hold = client.get_object_legal_hold(**ref)["LegalHold"]["Status"]
        require(hold in ("ON", "OFF"), "unknown legal hold")
        if hold == "ON":
            options["ObjectLockLegalHoldStatus"] = hold
        lock = retention(client, ref)
        if lock:
            mode, until = lock
            options.update(ObjectLockMode=mode, ObjectLockRetainUntilDate=until.isoformat())
    result = client.get_object(**ref)
    with closing(result["Body"]) as stream:
        require(
            result.get("VersionId") == row["version"] and result["ETag"] == row["etag"], "unexpected version"
        )
        require(result.get("ServerSideEncryption") == "AES256", "encrypted bodies required")
        require(result["ContentLength"] == row["size"] <= MAX_BODY, "unexpected length")
        body = stream.read(MAX_BODY + 1)
        require(len(body) == result["ContentLength"], "short read")
    for key in HEADERS:
        if key in result:
            options[key] = result[key].isoformat() if key == "Expires" else result[key]
    return body, options


def fingerprint(body, options):
    return sha(wire(dict(body=None if body is None else sha(body), options=options)))


def destination_options(options):
    result = options.copy()
    if "ObjectLockMode" in result:
        _, until = rounded(
            (result["ObjectLockMode"], datetime.fromisoformat(result["ObjectLockRetainUntilDate"]))
        )
        result["ObjectLockRetainUntilDate"] = until.isoformat()
    return result


def append(client, bucket, row, previous, body, options):
    key = row["key"]
    current, _ = page(client, bucket, key, {})
    if current and current["key"] != key:
        current = None
    require(current == previous, "destination tip changed")
    ref = dict(Bucket=bucket, Key=key)
    if current and not current["marker"]:
        ref["IfMatch"] = current["etag"]
    if row["marker"]:
        result = client.delete_object(**ref)
        require(result.get("DeleteMarker") is True, "missing marker")
    else:
        if "IfMatch" not in ref:
            ref["IfNoneMatch"] = "*"
        params = options.copy()
        if "ObjectLockMode" in params:
            params["ObjectLockRetainUntilDate"] = datetime.fromisoformat(params["ObjectLockRetainUntilDate"])
        result = client.put_object(
            **ref,
            **params,
            Body=body,
            ServerSideEncryption="AES256",
            ChecksumSHA256=base64.b64encode(hashlib.sha256(body).digest()).decode(),
        )
    tip, _ = page(client, bucket, key, {})
    require(
        tip
        and tip["key"] == key
        and tip["version"] == result["VersionId"]
        and tip["marker"] == row["marker"],
        "destination changed during append",
    )
    return tip


def compare(client, bucket, row, has_lock, expected):
    require(
        fingerprint(*read(client, bucket, row, has_lock)) == expected, "body, metadata or protection changed"
    )


def verify_replica(args, fd, target):
    # A restored copy may live at a new endpoint. Its bucket and prefix must
    # still match the independently pinned, fully reconciled journal.
    state = load(fd, None, True)
    require(sha(wire(state)) == args.checkpoint_sha256, "checkpoint mismatch")
    require(state.get("complete") and not state["pending"], "unfinished checkpoint")
    scope = state["scope"]
    require(
        scope["protocol"] == "cutie-version-replay-v1"
        and scope["prefix"] == args.prefix
        and scope["replica_bucket"] == args.replica_bucket,
        "wrong restored bucket",
    )
    locked(target, args.replica_bucket, target=True)
    rows = {}
    for entry in state["rows"]:
        row = entry["target"]
        rows.setdefault(row["key"], []).append(row)
    require(history(target, args.replica_bucket, args.prefix) == rows, "restored inventory differs")
    for entry in state["rows"]:
        compare(target, args.replica_bucket, entry["target"], True, entry["target_hash"])
    require(history(target, args.replica_bucket, args.prefix) == rows, "restored inventory changed")
    return dict(
        scope="replica",
        verified=len(state["rows"]),
        remaining=0,
        advanced=0,
        markers=sum(entry["target"]["marker"] for entry in state["rows"]),
        checkpoint_sha256=args.checkpoint_sha256,
    )


def reconcile(args, fd, source, target):
    has_lock = locked(source, args.bucket)
    locked(target, args.replica_bucket, target=True)
    scope = dict(
        protocol="cutie-version-replay-v1",
        prefix=args.prefix,
        source=args.endpoint,
        bucket=args.bucket,
        replica=args.replica_endpoint,
        replica_bucket=args.replica_bucket,
        source_lock=has_lock,
    )
    state = load(fd, scope, args.verify_only)
    src = history(source, args.bucket, args.prefix)
    dst = history(target, args.replica_bucket, args.prefix)
    processed, prior = {}, {}
    for entry in state["rows"]:
        row = entry["source"]
        key = row["key"]
        pos = processed.get(key, 0)
        require(pos < len(src.get(key, ())) and pos < len(dst.get(key, ())), "recorded version missing")
        require(src[key][pos] == row and dst[key][pos] == entry["target"], "history diverged")
        compare(source, args.bucket, row, has_lock, entry["source_hash"])
        compare(target, args.replica_bucket, entry["target"], True, entry["target_hash"])
        processed[key] = pos + 1
        prior[key] = entry["target"]
    pending = state["pending"]
    for key, versions in dst.items():
        extra = len(versions) - processed.get(key, 0)
        require(
            not extra or (extra == 1 and pending and pending["source"]["key"] == key),
            "foreign destination history",
        )
    todo = [r for key, rows in src.items() for r in rows[processed.get(key, 0) :]]
    require(all(row["size"] <= args.put_mib * 1024**2 for row in todo), "destination PUT limit exceeded")
    if pending:
        require(pending["source"] in todo, "pending source disappeared")
        todo.remove(pending["source"])
        todo.insert(0, pending["source"])
    require(not args.verify_only or not todo, "replica behind")
    # Validate the whole batch first. Unsupported or inaccessible rows must
    # not silently turn into a marker-only replay.
    plans = []
    body_bytes = 0
    held = 0
    for row in todo:
        body, options = read(source, args.bucket, row, has_lock)
        body_bytes += len(body or b"")
        held += options.get("ObjectLockLegalHoldStatus") == "ON"
        if "ObjectLockMode" in options:
            require(
                datetime.fromisoformat(options["ObjectLockRetainUntilDate"]) > datetime.now(UTC),
                "expired retention",
            )
        plans.append(
            dict(
                source=row,
                source_hash=fingerprint(body, options),
                target_hash=fingerprint(body, destination_options(options)),
            )
        )
        del body
    require(not pending or plans[0] == pending, "pending metadata changed")
    if pending:
        key = pending["source"]["key"]
        if len(dst.get(key, [])) > processed.get(key, 0):
            tip = dst[key][-1]
            require(tip["marker"] == pending["source"]["marker"], "conflicting marker")
            compare(target, args.replica_bucket, tip, True, pending["target_hash"])
    if args.plan or args.plan_sha256:
        # Bind the approved changes to both sites, the journal and the limit.
        plan_hash = sha(
            wire(
                dict(state=state, source=src, target=dst, plans=plans, limit=args.limit, put_mib=args.put_mib)
            )
        )
        require(
            history(source, args.bucket, args.prefix) == src
            and history(target, args.replica_bucket, args.prefix) == dst,
            "inventory changed before approval",
        )
        if args.plan:
            return dict(
                scope="plan",
                plan_sha256=plan_hash,
                existing=len(state["rows"]),
                pending=len(plans),
                body_bytes=body_bytes,
                markers=sum(row["marker"] for row in todo),
                held=held,
                batch=min(len(plans), args.limit),
            )
        require(args.plan_sha256 == plan_hash, "approved plan changed")
    changed = 0
    for plan in plans[: args.limit]:
        row = plan["source"]
        key = row["key"]
        body, options = read(source, args.bucket, row, has_lock)
        require(fingerprint(body, options) == plan["source_hash"], "source changed before append")
        if not state["pending"]:
            state["complete"] = False
            state["pending"] = plan
            save(fd, state)
        if len(dst.get(key, [])) > processed.get(key, 0):
            tip = dst[key][-1]
            require(tip["marker"] == row["marker"], "conflicting marker")
        else:
            tip = append(target, args.replica_bucket, row, prior.get(key), body, destination_options(options))
            dst.setdefault(key, []).append(tip)
        del body
        compare(target, args.replica_bucket, tip, True, plan["target_hash"])
        compare(source, args.bucket, row, has_lock, plan["source_hash"])
        state["rows"].append(dict(plan, target=tip))
        state["pending"] = None
        save(fd, state)
        processed[key] = processed.get(key, 0) + 1
        prior[key] = tip
        changed += 1
    require(
        history(source, args.bucket, args.prefix) == src
        and history(target, args.replica_bucket, args.prefix) == dst,
        "inventory changed",
    )
    complete = changed == len(todo)
    if not args.verify_only and state.get("complete") != complete:
        state["complete"] = complete
        save(fd, state)
    require(not args.verify_only or state.get("complete"), "unconfirmed checkpoint")
    return dict(
        scope="both",
        verified=len(state["rows"]),
        advanced=changed,
        remaining=len(todo) - changed,
        markers=sum(item["source"]["marker"] for item in state["rows"]),
        checkpoint_sha256=sha(wire(state)),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for prefix in ("", "replica-"):
        for name in ("endpoint", "bucket", "ca"):
            parser.add_argument("--" + prefix + name, required=bool(prefix))
    parser.add_argument(
        "--prefix", required=True, help="exact key prefix; an empty value selects the entire bucket"
    )
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--put-mib", type=int, default=32, help="receiver single PUT limit, 32 to 64 MiB")
    parser.add_argument("--limit", type=int, default=MAX_ROWS)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--plan", action="store_true", help="read the proposed batch without writing")
    parser.add_argument("--plan-sha256", help="only apply the previously approved plan")
    modes.add_argument("--verify-only", action="store_true", help="compare both sites without writes")
    modes.add_argument(
        "--replica-only", action="store_true", help="verify a restored copy against a trusted checkpoint"
    )
    parser.add_argument("--checkpoint-sha256", help="required only with --replica-only")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(32 <= args.put_mib <= 64, "invalid receiver limit")
        require(1 <= args.limit <= MAX_ROWS, "invalid limit")
        if args.plan_sha256 is not None:
            require(
                len(args.plan_sha256) == 64 and not (args.plan or args.verify_only or args.replica_only),
                "invalid plan approval",
            )
        if args.replica_only:
            require(args.checkpoint_sha256, "expected trusted checkpoint")
        else:
            require(
                args.endpoint and args.bucket and args.ca and not args.checkpoint_sha256, "expected source"
            )
            origins = [urlsplit(url) for url in (args.endpoint, args.replica_endpoint)]
            require(
                len({(url.hostname, url.port or 443) for url in origins}) == 2, "distinct endpoints required"
            )
            require(
                os.getenv("AWS_SECRET_ACCESS_KEY") != os.getenv("CUTIE_REPLICA_SECRET_ACCESS_KEY"),
                "distinct keys required",
            )
        args.region = "us-east-1"
        replica = argparse.Namespace(
            endpoint=args.replica_endpoint, ca=args.replica_ca, bucket=args.replica_bucket, region=args.region
        )
        with (
            exclusive(args.state_dir) as fd,
            closing(connect(replica, prefix="CUTIE_REPLICA_")) as target,
        ):
            if args.replica_only:
                report = verify_replica(args, fd, target)
            else:
                with closing(connect(args)) as source:
                    report = reconcile(args, fd, source, target)
        print(json.dumps(report, sort_keys=True))
        return 3 if report.get("remaining") else 0
    except ClientError as error:
        status = int(error.response["ResponseMetadata"]["HTTPStatusCode"])
        code = error.response["Error"]["Code"]
        if code not in {
            "AccessDenied",
            "InvalidRequest",
            "InvalidArgument",
            "InvalidBucketState",
            "BadDigest",
            "EntityTooLarge",
            "PreconditionFailed",
            "SlowDown",
            "ServiceUnavailable",
            "NoSuchVersion",
            "NoSuchKey",
            "NoSuchBucket",
            "NotImplemented",
            "InternalError",
            "SignatureDoesNotMatch",
            "ExpiredToken",
            "InvalidToken",
            "InvalidObjectState",
        }:
            code = "S3Error"
        print(f"Version replay stopped ({error.operation_name} HTTP {status} {code}).", file=sys.stderr)
        return 1
    except ReplayError as error:
        print(f"Version replay stopped ({error}).", file=sys.stderr)
        return 1
    except Exception as error:  # noqa: BLE001 - redact SDK responses and object keys.
        print(
            "Version replay stopped ("
            + type(error).__name__
            + "). Check the protected journal and server audit logs.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
