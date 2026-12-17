"""Replay a versioned Cutie Storage prefix into a dedicated versioned Object Lock bucket."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import urlencode, urlsplit

from audit_log import private_file
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)
from evidence_vault import connect, retention, rounded
from promotion_authority import wire
from replica_health import output_report, prepare_signer
from writer_guard import exclusive

MAX_ROWS = 1024
MAX_HISTORY = 2048
MAX_BODY = 768 * 1024 * 1024
PART = 8 * 1024 * 1024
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


def version_page(client, bucket, prefix, cursor, limit, modified):
    result = client.list_object_versions(Bucket=bucket, Prefix=prefix, MaxKeys=limit, **cursor)
    more = result.get("IsTruncated")
    require(type(more) is bool and not result.get("CommonPrefixes"), "ambiguous page")
    grouped = {}
    for kind in ("Versions", "DeleteMarkers"):
        previous = cursor.get("KeyMarker", "")
        for item in result.get(kind, []):
            key = item["Key"]
            require(key >= previous and key.startswith(prefix), "unexpected key order")
            grouped.setdefault(key, []).append((item, kind == "DeleteMarkers"))
            previous = key
    count = sum(map(len, grouped.values()))
    require(count <= limit and (count or not more), "invalid page length")
    rows = []
    for key in sorted(grouped):
        entries = grouped[key]
        if len({marker for _, marker in entries}) > 1:
            # Boto3 splits versions and delete markers into separate lists.
            # Re-read just the mixed key one row at a time. Neither opaque IDs
            # nor timestamps establish order when several writes share a clock tick.
            expected = {(item["VersionId"], marker): item for item, marker in entries}
            for _ in entries:
                single = client.list_object_versions(Bucket=bucket, Prefix=prefix, MaxKeys=1, **cursor)
                pair = [
                    (item, kind == "DeleteMarkers")
                    for kind in ("Versions", "DeleteMarkers")
                    for item in single.get(kind, [])
                ]
                require(len(pair) == 1, "mixed history changed")
                item, marker = pair[0]
                require(expected.pop((item["VersionId"], marker), None) == item, "mixed history changed")
                row = version_row(item, marker, cursor, modified)
                rows.append(row)
                cursor = dict(KeyMarker=key, VersionIdMarker=row["version"])
                check_cursor(single, cursor, len(rows) < count or more)
        else:
            for item, marker in entries:
                row = version_row(item, marker, cursor, modified)
                rows.append(row)
                cursor = dict(KeyMarker=key, VersionIdMarker=row["version"])
    check_cursor(result, cursor, more)
    return rows, cursor if more else {}


def check_cursor(response, cursor, more):
    require(response.get("IsTruncated") is more, "unexpected truncation")
    if more:
        require(
            response["NextKeyMarker"] == cursor["KeyMarker"]
            and response["NextVersionIdMarker"] == cursor["VersionIdMarker"],
            "unexpected cursor",
        )


def version_row(item, marker, cursor, modified):
    key, version = item["Key"], item["VersionId"]
    if modified is not None:
        when = item.get("LastModified")
        require(
            isinstance(when, datetime) and when.utcoffset() is not None, "missing source modification time"
        )
        modified[key, version] = when.astimezone(UTC)
    require(item.get("IsLatest") is (key != cursor.get("KeyMarker")), "ambiguous version order")
    require(version and version != "null", "unversioned history")
    if not marker:
        require(0 <= item["Size"] <= MAX_BODY, "body exceeds 768 MiB")
    return dict(key=key, version=version, marker=marker, etag=item.get("ETag"), size=item.get("Size", 0))


def page(client, bucket, prefix, cursor):
    rows, after = version_page(client, bucket, prefix, cursor, 1, None)
    return (rows[0] if rows else None), after


def history(client, bucket, prefix, modified=None, *, limit=MAX_ROWS):
    cursor, seen, groups = {}, set(), {}
    while True:
        batch, cursor = version_page(client, bucket, prefix, cursor, 256, modified)
        for row in batch:
            identity = row["key"], row["version"]
            require(identity not in seen and len(seen) < limit, "repeated version or excessive history")
            seen.add(identity)
            groups.setdefault(row["key"], []).append(row)
        if not cursor:
            return {key: list(reversed(rows)) for key, rows in groups.items()}


def receiver_history(args, target):
    return history(target, args.replica_bucket, args.prefix, limit=args.history_limit)


def source_history(args, source, modified=None):
    return history(source, args.bucket, args.prefix, modified, limit=args.history_limit)


def read(client, bucket, row, has_lock, *, hashes=None, retain=False, composite=None):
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
    result = client.get_object(**ref, **({"ChecksumMode": "ENABLED"} if composite else {}))
    with closing(result["Body"]) as stream:
        if composite:
            require(result.get("ChecksumSHA256") == composite, "replica composite checksum mismatch")
        require(
            result.get("VersionId") == row["version"] and result["ETag"] == row["etag"], "unexpected version"
        )
        require(result.get("ServerSideEncryption") == "AES256", "encrypted bodies required")
        require(result["ContentLength"] == row["size"] <= MAX_BODY, "unexpected length")
        if retain:
            require(row["size"] <= 64 * 1024**2, "unexpected single PUT length")
            body = stream.read(row["size"] + 1)
            require(len(body) == result["ContentLength"], "short read")
        else:
            body = scan(stream, row["size"], hashes)
    for key in HEADERS:
        if key in result:
            options[key] = result[key].isoformat() if key == "Expires" else result[key]
    return body, options


def fingerprint(body, options):
    return sha(wire(dict(body=sha(body) if isinstance(body, bytes) else body, options=options)))


def destination_options(options):
    result = options.copy()
    if "ObjectLockMode" in result:
        _, until = rounded(
            (result["ObjectLockMode"], datetime.fromisoformat(result["ObjectLockRetainUntilDate"]))
        )
        result["ObjectLockRetainUntilDate"] = until.isoformat()
    return result


def checksum(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def scan(stream, size, hashes):
    digest = hashlib.sha256()
    while size:
        length = min(PART, size)
        part = stream.read(length)
        require(len(part) == length, "short source read")
        digest.update(part)
        if hashes is not None:
            hashes.append(checksum(part))
        size -= length
    require(not stream.read(1), "long source read")
    return digest.hexdigest()


def segment(client, bucket, row, index, expected):
    start = index * PART
    end = min(start + PART, row["size"]) - 1
    result = client.get_object(
        Bucket=bucket,
        Key=row["key"],
        VersionId=row["version"],
        IfMatch=row["etag"],
        Range=f"bytes={start}-{end}",
    )
    with closing(result["Body"]) as stream:
        require(
            result["ResponseMetadata"]["HTTPStatusCode"] == 206
            and result["ContentRange"] == f"bytes {start}-{end}/{row['size']}"
            and result["ContentLength"] == end - start + 1
            and result.get("ServerSideEncryption") == "AES256"
            and result.get("VersionId") == row["version"]
            and result["ETag"] == row["etag"],
            "unexpected source range",
        )
        body = stream.read(PART + 1)
    require(len(body) == end - start + 1 and checksum(body) == expected, "source range checksum mismatch")
    return body


def staged(client, ref, upload, plan):
    # The checkpoint owns the completion list. ListParts can confirm receipts,
    # but a lost response is never enough to adopt a server-supplied ETag.
    session = dict(ref, UploadId=upload["id"])
    response = client.list_parts(**session)
    rows = response.get("Parts", [])
    receipts = upload["receipts"]
    expected = plan["checksums"]
    require(
        response["UploadId"] == upload["id"]
        and not response["IsTruncated"]
        and response["ChecksumAlgorithm"] == "SHA256"
        and len(receipts) <= len(rows) <= min(len(receipts) + 1, len(expected)),
        "unexpected staged history",
    )
    for index, row in enumerate(rows):
        require(
            row["PartNumber"] == index + 1
            and row["ChecksumSHA256"] == expected[index]
            and row["Size"] == min(PART, plan["source"]["size"] - PART * index),
            "staged checksum or length changed",
        )
        if index < len(receipts):
            require(
                receipts[index]
                == dict(PartNumber=index + 1, ETag=row["ETag"], ChecksumSHA256=expected[index]),
                "stored receipt changed",
            )
    return session


def check_idle(target, ref):
    live = target.list_multipart_uploads(Bucket=ref["Bucket"], Prefix=ref["Key"], MaxUploads=2)
    require(
        not any(v["Key"] == ref["Key"] for v in live.get("Uploads", [])),
        "existing upload requires operator review",
    )


def cancel(args, fd, target):
    state = load(fd, None, True)
    scope = state["scope"]
    require(
        scope["protocol"] == "cutie-version-replay-v1"
        and scope["replica"] == args.replica_endpoint
        and scope["replica_bucket"] == args.replica_bucket
        and scope["prefix"] == args.prefix,
        "wrong destination",
    )
    pending = state["pending"]
    require(pending and "checksums" in pending and state.get("upload"), "no recorded multipart session")
    locked(target, args.replica_bucket, target=True)
    rows = {}
    for entry in state["rows"]:
        row = entry["target"]
        rows.setdefault(row["key"], []).append(row)

    def unchanged():
        require(receiver_history(args, target) == rows, "destination history changed")

    unchanged()
    ref = dict(Bucket=args.replica_bucket, Key=pending["source"]["key"])
    session = dict(**ref, UploadId=state["upload"]["id"])
    try:
        result = target.list_parts(**session)
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchUpload" or not state.get("aborting"):
            raise
        # Only a durable, previously approved abort may recover a missing ID.
        result = None
    if result is not None:
        require(
            not result["IsTruncated"] and result["UploadId"] == session["UploadId"], "incomplete part listing"
        )
        parts = [
            {k: v[k] for k in ("PartNumber", "Size", "ETag", "ChecksumSHA256")}
            for v in result.get("Parts", [])
        ]
        pin = sha(wire(dict(state={k: v for k, v in state.items() if k != "aborting"}, parts=parts)))
        require(state.get("aborting", pin) == pin, "parts changed after abort approval")
    else:
        pin = state["aborting"]
    if args.abort_plan:
        return dict(abort_sha256=pin, parts=len(parts) if result is not None else 0, missing=result is None)
    require(args.abort_sha256 == pin, "abort approval changed")
    if result is not None:
        state["aborting"] = pin
        save(fd, state)
        target.abort_multipart_upload(**session)
    check_idle(target, ref)
    unchanged()
    del state["upload"], state["aborting"]
    state["pending"] = None
    state["complete"] = False
    save(fd, state)
    return dict(cancelled=True, confirmed_versions=len(state["rows"]))


def transfer(args, fd, state, source, target, previous, options, stats):
    plan = state["pending"]
    row = plan["source"]
    ref = dict(Bucket=args.replica_bucket, Key=row["key"])
    conditions = destination_condition(target, ref, previous)
    if not state.get("upload"):
        check_idle(target, ref)
        result = target.create_multipart_upload(
            **ref, **put_options(options), ServerSideEncryption="AES256", ChecksumAlgorithm="SHA256"
        )
        require(result.get("UploadId"), "missing upload id")
        state["upload"] = dict(id=result["UploadId"], receipts=[])
        save(fd, state)
    upload = state["upload"]
    session = staged(target, ref, upload, plan)
    receipts = upload["receipts"]
    stats["reused_parts"] += len(receipts)
    for index in range(len(receipts), len(plan["checksums"])):
        if stats["sent_parts"] == args.part_limit:
            return None
        expected = plan["checksums"][index]
        body = segment(source, args.bucket, row, index, expected)
        result = target.upload_part(**session, PartNumber=index + 1, Body=body, ChecksumSHA256=expected)
        del body
        require(result.get("ChecksumSHA256") == expected, "part acknowledgment mismatch")
        receipts.append(dict(PartNumber=index + 1, ETag=result["ETag"], ChecksumSHA256=expected))
        save(fd, state)
        stats["sent_parts"] += 1
    compare(source, args.bucket, row, state["scope"]["source_lock"], plan["source_hash"])
    staged(target, ref, upload, plan)
    require(
        destination_condition(target, ref, previous) == conditions, "destination changed before completion"
    )
    expected = plan["composite_sha256"]
    result = target.complete_multipart_upload(
        **session, **conditions, ChecksumSHA256=expected, MultipartUpload={"Parts": receipts}
    )
    require(result.get("ChecksumSHA256") == expected, "unexpected composite checksum")
    return confirmed(target, ref, row, result)


def destination_condition(client, ref, previous):
    current, _ = page(client, ref["Bucket"], ref["Key"], {})
    if current and current["key"] != ref["Key"]:
        current = None
    require(current == previous, "destination tip changed")
    if current and not current["marker"]:
        return dict(IfMatch=current["etag"])
    return dict(IfNoneMatch="*")


def put_options(options):
    params = options.copy()
    if "ObjectLockMode" in params:
        params["ObjectLockRetainUntilDate"] = datetime.fromisoformat(params["ObjectLockRetainUntilDate"])
    return params


def append(client, bucket, row, previous, body, options):
    ref = dict(Bucket=bucket, Key=row["key"])
    conditions = destination_condition(client, ref, previous)
    if row["marker"]:
        conditions.pop("IfNoneMatch", None)
        result = client.delete_object(**ref, **conditions)
        require(result.get("DeleteMarker") is True, "missing marker")
    else:
        result = client.put_object(
            **ref,
            **conditions,
            **put_options(options),
            Body=body,
            ServerSideEncryption="AES256",
            ChecksumSHA256=checksum(body),
        )
    return confirmed(client, ref, row, result)


def confirmed(client, ref, row, result):
    key = ref["Key"]
    bucket = ref["Bucket"]
    tip, _ = page(client, bucket, key, {})
    require(
        tip
        and tip["key"] == key
        and tip["version"] == result["VersionId"]
        and tip["marker"] == row["marker"],
        "destination changed during append",
    )
    return tip


def compare(client, bucket, row, has_lock, expected, composite=None):
    require(
        fingerprint(*read(client, bucket, row, has_lock, composite=composite)) == expected,
        "body, metadata or protection changed",
    )


def history_digest(scope, entries):
    # Keys can be appended in different batches. Preserve only the ordering
    # that S3 exposes: per-key version order, including consecutive markers.
    groups = {}
    for entry in entries:
        row = entry["source"]
        groups.setdefault(row["key"], []).append([row, entry["source_hash"]])
    return sha(wire(["cutie-source-history-v1", scope["source"], scope["bucket"], scope["prefix"], groups]))


def pending_metrics(rows, modified, started):
    observed = datetime.now(UTC)
    times = [modified[row["key"], row["version"]] for row in rows]
    skew = observed < started or any(t > observed for t in times)
    oldest = min(times, default=None)
    return dict(
        pending_bytes=sum(row["size"] for row in rows),
        pending_markers=sum(row["marker"] for row in rows),
        started_at=started.isoformat(),
        observed_at=observed.isoformat(),
        oldest_pending_at=oldest.isoformat() if oldest else None,
        clock_skew_detected=skew,
        oldest_pending_seconds=None if skew or not oldest else int((observed - oldest).total_seconds()),
    )


def backlog(state, plans, modified, started):
    confirmed = state["rows"]
    ready = bool(state.get("complete") and not plans)
    return dict(
        scope="backlog",
        verified=len(confirmed),
        markers=sum(item["source"]["marker"] for item in confirmed),
        remaining=len(plans),
        advanced=0,
        requires_reconciliation=not ready,
        **pending_metrics([p["source"] for p in plans], modified, started),
        confirmed_history_sha256=history_digest(state["scope"], confirmed),
        source_history_sha256=history_digest(state["scope"], confirmed + plans),
        checkpoint_sha256=sha(wire(state)) if ready else None,
    )


def verify_replica(args, fd, target):
    started = datetime.now(UTC)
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
    require(receiver_history(args, target) == rows, "restored inventory differs")
    for entry in state["rows"]:
        compare(
            target,
            args.replica_bucket,
            entry["target"],
            True,
            entry["target_hash"],
            entry.get("composite_sha256"),
        )
    require(receiver_history(args, target) == rows, "restored inventory changed")
    return dict(
        scope="replica",
        started_at=started.isoformat(),
        observed_at=datetime.now(UTC).isoformat(),
        confirmed_history_sha256=history_digest(scope, state["rows"]),
        verified=len(state["rows"]),
        remaining=0,
        advanced=0,
        markers=sum(entry["target"]["marker"] for entry in state["rows"]),
        checkpoint_sha256=args.checkpoint_sha256,
    )


def source_rule(args, source):
    # Never derive an endpoint, credentials or a broader prefix from the server.
    config = source.get_bucket_replication(Bucket=args.bucket)["ReplicationConfiguration"]
    require(
        set(config) == {"Role", "Rules"}
        and config["Role"] == args.replication_role
        and len(config["Rules"]) == 1,
        "unapproved replication route",
    )
    rule = config["Rules"][0]
    require(
        rule.get("Status") == "Enabled"
        and rule.get("Destination") == {"Bucket": "arn:aws:s3:::" + args.replica_bucket},
        "inactive or unapproved receiver",
    )
    options = set(rule) - {"ID", "Status", "Destination"}
    if options == {"Prefix"}:
        require(rule["Prefix"] == args.prefix, "wrong replication prefix")
    else:
        require(
            options == {"Filter", "Priority", "DeleteMarkerReplication"}
            and rule["Filter"] == {"Prefix": args.prefix}
            and type(rule["Priority"]) is int
            and rule["Priority"] >= 0
            and rule["DeleteMarkerReplication"] == {"Status": "Enabled"},
            "unsupported replication filter or marker policy",
        )
    return sha(wire(config))


def reconcile(args, fd, source, target):
    if args.replication_role is None:
        return replay(args, fd, source, target, None)
    route = source_rule(args, source)

    def guard(request, **_):
        if request.method not in ("HEAD", "GET"):
            require(source_rule(args, source) == route, "replication rule changed before write")

    # A worker owns both clients for one pass. Check even individual parts,
    # then confirm once more before issuing a point or signing the result.
    target.meta.events.register("before-send.s3", guard)
    result = replay(args, fd, source, target, route)
    require(source_rule(args, source) == route, "replication rule changed during replay")
    result["replication_rule_sha256"] = route
    return result


def replay(args, fd, source, target, route):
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
    if route is not None:
        scope["replication_role_sha256"] = sha(args.replication_role.encode())
    state = load(fd, scope, args.verify_only or args.check_backlog)
    if args.check_backlog and args.resume_from is not None:
        with exclusive(args.points_dir) as points:
            validate_points(fd, points)
            compare_anchor(state, point_state(points, args.resume_from))
    require(not state.get("aborting"), "finish approved abort before replay")
    started = datetime.now(UTC)
    modified = {} if args.check_backlog else None
    src = source_history(args, source, modified)
    dst = receiver_history(args, target)
    processed, prior = {}, {}
    for entry in state["rows"]:
        row = entry["source"]
        key = row["key"]
        pos = processed.get(key, 0)
        require(pos < len(src.get(key, ())) and pos < len(dst.get(key, ())), "recorded version missing")
        require(src[key][pos] == row and dst[key][pos] == entry["target"], "history diverged")
        compare(source, args.bucket, row, has_lock, entry["source_hash"])
        compare(
            target,
            args.replica_bucket,
            entry["target"],
            True,
            entry["target_hash"],
            entry.get("composite_sha256"),
        )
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
    require(
        all(row["size"] <= max(args.multipart_mib, args.put_mib) * 1024**2 for row in todo),
        "destination PUT limit exceeded",
    )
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
        checksums = [] if row["size"] > args.put_mib * 1024**2 else None
        body, options = read(source, args.bucket, row, has_lock, hashes=checksums)
        body_bytes += row["size"]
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
        if checksums:
            # Backlog monitoring uses read-only identities and never inspects
            # another principal's staging area. Pending rows remain unconfirmed.
            if not args.check_backlog and not (
                pending and pending["source"]["key"] == row["key"] and state.get("upload")
            ):
                check_idle(target, dict(Bucket=args.replica_bucket, Key=row["key"]))
            plans[-1]["checksums"] = checksums
            digest = checksum(b"".join(base64.b64decode(v, validate=True) for v in checksums))
            plans[-1]["composite_sha256"] = f"{digest}-{len(checksums)}"
        del body
    require(not state.get("upload") or (pending and "checksums" in pending), "unbound upload")
    require(not pending or plans[0] == pending, "pending metadata changed")
    if pending:
        key = pending["source"]["key"]
        if len(dst.get(key, [])) > processed.get(key, 0):
            if "checksums" in pending:
                if not args.check_backlog:
                    check_idle(target, dict(Bucket=args.replica_bucket, Key=key))
                require(
                    len(state.get("upload", {}).get("receipts", [])) == len(pending["checksums"]),
                    "unexpected completed upload",
                )
            tip = dst[key][-1]
            require(tip["marker"] == pending["source"]["marker"], "conflicting marker")
            compare(
                target,
                args.replica_bucket,
                tip,
                True,
                pending["target_hash"],
                pending.get("composite_sha256"),
            )
        elif state.get("upload") and not args.check_backlog:
            staged(target, dict(Bucket=args.replica_bucket, Key=key), state["upload"], pending)
    if args.check_backlog:
        require(
            source_history(args, source) == src and receiver_history(args, target) == dst,
            "inventory changed during backlog check",
        )
        result = backlog(state, plans, modified, started)
        if args.resume_from is not None:
            result["anchor_sha256"] = args.resume_from
        return result
    if args.plan or args.plan_sha256:
        # Bind the approved changes to both sites, the journal and the limit.
        plan_hash = sha(
            wire(
                dict(
                    state=state,
                    source=src,
                    target=dst,
                    plans=plans,
                    limit=args.limit,
                    put_mib=args.put_mib,
                    multipart_mib=args.multipart_mib,
                    part_limit=args.part_limit,
                    **({"replication_rule_sha256": route} if route is not None else {}),
                    **({"history_limit": args.history_limit} if args.history_limit != MAX_ROWS else {}),
                )
            )
        )
        require(
            source_history(args, source) == src and receiver_history(args, target) == dst,
            "inventory changed before approval",
        )
        # Budget the full selected batch through completion even if part-limit
        # pauses it. Only durable part receipts reduce the new staging cost.
        reconciled = bool(
            pending
            and len(dst.get(pending["source"]["key"], [])) > processed.get(pending["source"]["key"], 0)
        )
        selected = plans[int(reconciled) : args.limit]
        active = None if reconciled else state.get("upload")
        active_sha256 = sha(active["id"].encode()) if active else None
        saved = len(active["receipts"]) if active else 0
        sizes = [None if p["source"]["marker"] else p["source"]["size"] for p in selected]
        capacity = dict(
            bucket=args.replica_bucket,
            put_mib=args.put_mib,
            sizes=sizes,
            active_sha256=active_sha256,
            reconciled=reconciled,
        )
        if args.plan:
            return dict(
                capacity=capacity,
                scope="plan",
                plan_sha256=plan_hash,
                existing=len(state["rows"]),
                pending=len(plans),
                body_bytes=body_bytes,
                markers=sum(row["marker"] for row in todo),
                held=held,
                batch=min(len(plans), args.limit),
                multipart_parts=sum(len(p.get("checksums", [])) for p in plans),
                saved_parts=saved,
            )
        require(args.plan_sha256 == plan_hash, "approved plan changed")
        if args.capacity_sha256 is not None:
            digest = sha(
                wire(
                    [
                        "cutie-replay-space-v1",
                        args.replica_bucket,
                        plan_hash,
                        args.put_mib,
                        saved,
                        sizes,
                        active_sha256,
                        reconciled,
                    ]
                )
            )
            require(args.capacity_sha256 == digest, "receiver capacity plan changed")
    stats = dict(sent_parts=0, reused_parts=0)
    changed = 0
    for plan in plans[: args.limit]:
        row = plan["source"]
        key = row["key"]
        body, options = read(source, args.bucket, row, has_lock, retain="checksums" not in plan)
        require(fingerprint(body, options) == plan["source_hash"], "source changed before append")
        if "checksums" in plan and stats["sent_parts"] == args.part_limit:
            break
        if not state["pending"]:
            state["complete"] = False
            state["pending"] = plan
            save(fd, state)
        if len(dst.get(key, [])) > processed.get(key, 0):
            tip = dst[key][-1]
            require(tip["marker"] == row["marker"], "conflicting marker")
        elif "checksums" in plan:
            tip = transfer(
                args, fd, state, source, target, prior.get(key), destination_options(options), stats
            )
            if not tip:
                break
            dst.setdefault(key, []).append(tip)
        else:
            tip = append(target, args.replica_bucket, row, prior.get(key), body, destination_options(options))
            dst.setdefault(key, []).append(tip)
        del body
        compare(target, args.replica_bucket, tip, True, plan["target_hash"], plan.get("composite_sha256"))
        compare(source, args.bucket, row, has_lock, plan["source_hash"])
        state.pop("upload", None)
        plan.pop("checksums", None)
        state["rows"].append(dict(plan, target=tip))
        state["pending"] = None
        save(fd, state)
        processed[key] = processed.get(key, 0) + 1
        prior[key] = tip
        changed += 1
    observed = {} if args.follow_seconds is not None else None
    latest = source_history(args, source, observed)
    require(receiver_history(args, target) == dst, "destination inventory changed")
    added = 0
    if args.follow_seconds is None:
        require(latest == src, "inventory changed")
    else:
        added = appended(src, latest)
        if changed == len(todo) and not added:
            # Listing alone cannot reveal tag, hold or retention changes.
            for entry in state["rows"]:
                compare(source, args.bucket, entry["source"], has_lock, entry["source_hash"])
                compare(
                    target,
                    args.replica_bucket,
                    entry["target"],
                    True,
                    entry["target_hash"],
                    entry.get("composite_sha256"),
                )
            require(locked(source, args.bucket) == has_lock, "source lock changed")
            locked(target, args.replica_bucket, target=True)
            latest = source_history(args, source, observed)
            added = appended(src, latest)
            require(receiver_history(args, target) == dst, "destination inventory changed")
        remaining = [row for key, rows in latest.items() for row in rows[processed.get(key, 0) :]]
        require(len(remaining) == len(todo) - changed + added, "inconsistent pending history")
        stats.update(pending_metrics(remaining, observed, started))
    if route is not None:
        require(source_rule(args, source) == route, "replication rule changed before confirmation")
    complete = changed == len(todo) and not added
    if not args.verify_only and state.get("complete") != complete:
        state["complete"] = complete
        save(fd, state)
    require(not args.verify_only or state.get("complete"), "unconfirmed checkpoint")
    return dict(
        scope="both",
        confirmed_history_sha256=history_digest(scope, state["rows"]),
        **stats,
        verified=len(state["rows"]),
        advanced=changed,
        remaining=len(todo) - changed + added,
        markers=sum(item["source"]["marker"] for item in state["rows"]),
        checkpoint_sha256=sha(wire(state)),
    )


def appended(previous, current):
    # S3 orders versions per key. A new key may sort before our last cursor.
    for key, rows in previous.items():
        require(current.get(key, [])[: len(rows)] == rows, "source is not append-only")
    return sum(map(len, current.values())) - sum(map(len, previous.values()))


def point_state(points, pin):
    require(len(pin) == 64 and all(c in "0123456789abcdef" for c in pin), "invalid recovery point")
    directory = os.open(pin, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=points)
    try:
        state = load(directory, None, True)
        require(
            sha(wire(state)) == pin
            and state.get("complete")
            and not state["pending"]
            and not state.get("upload"),
            "damaged recovery point",
        )
        return state
    finally:
        os.close(directory)


def publish_point(points, state):
    # Each directory has the same format as a standalone --replica-only
    # checkpoint. Publish only a synced, complete directory on this filesystem.
    pin = sha(wire(state))
    try:
        os.stat(pin, dir_fd=points, follow_symlinks=False)
    except FileNotFoundError:
        tmp = ".stage-" + secrets.token_hex(16)
        os.mkdir(tmp, 0o700, dir_fd=points)
        directory = os.open(tmp, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=points)
        try:
            save(directory, state)
        finally:
            os.close(directory)
        os.rename(tmp, pin, src_dir_fd=points, dst_dir_fd=points)
    os.fsync(points)
    require(point_state(points, pin) == state, "recovery point mismatch")
    return pin


def check_anchor(fd, points, pin):
    anchor = point_state(points, pin)
    compare_anchor(load(fd, anchor["scope"], True), anchor)


def compare_anchor(current, anchor):
    require(current["scope"] == anchor["scope"], "checkpoint scope changed")
    n = len(anchor["rows"])
    require(current["rows"][:n] == anchor["rows"], "journal predates recovery point")


def transient(error):
    if isinstance(error, ClientError):
        response = error.response
        return response["ResponseMetadata"]["HTTPStatusCode"] in (502, 504) or response["Error"]["Code"] in (
            "SlowDown",
            "RequestTimeout",
        )
    return isinstance(
        error, (ConnectionClosedError, EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError)
    )


def session_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate credential field")
    return fields


def credentials(directory, fd, points):
    if directory is None:
        return None
    output = {}
    root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root)
        require(
            not info.st_mode & 0o077
            and info.st_uid == os.geteuid()
            and all(not os.path.samestat(info, os.fstat(other)) for other in (fd, points)),
            "expected private session directory",
        )
        for name, prefix in (("source.json", "AWS_"), ("replica.json", "CUTIE_REPLICA_")):
            with private_file(name, dir_fd=root) as stream:
                meta = os.fstat(stream.fileno())
                require(
                    meta.st_nlink == 1 and meta.st_uid == os.geteuid() and 1 <= meta.st_size <= 16384,
                    "invalid credential file",
                )
                raw = stream.read(16385)
                require(len(raw) == meta.st_size, "credential file changed")
            session = json.loads(raw, object_pairs_hook=session_fields)
            require(
                set(session) == {"Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"}
                and type(session["Version"]) is int
                and session["Version"] == 1,
                "invalid credential structure",
            )
            expires = datetime.fromisoformat(session["Expiration"])
            require(expires.utcoffset() is not None and expires > datetime.now(UTC), "expired session")
            for field, env in (
                ("AccessKeyId", "ACCESS_KEY_ID"),
                ("SecretAccessKey", "SECRET_ACCESS_KEY"),
                ("SessionToken", "SESSION_TOKEN"),
            ):
                value = session[field]
                require(
                    isinstance(value, str)
                    and value.isascii()
                    and value.isprintable()
                    and value.strip() == value
                    and value,
                    "invalid session credential",
                )
                output[prefix + env] = value
        require(
            output["AWS_SECRET_ACCESS_KEY"] != output["CUTIE_REPLICA_SECRET_ACCESS_KEY"],
            "distinct keys required",
        )
        return output
    finally:
        os.close(root)


def validate_points(fd, points):
    require(
        not os.fstat(points).st_mode & 0o077 and not os.path.samestat(os.fstat(fd), os.fstat(points)),
        "expected separate private recovery directory",
    )


def follow(args, fd, points, replica):
    validate_points(fd, points)
    anchor = args.resume_from
    iteration = 0
    while True:
        iteration += 1
        started = datetime.now(UTC)
        for attempt in range(4):
            if anchor is not None:
                check_anchor(fd, points, anchor)
            try:
                identity = credentials(args.session_dir, fd, points)
                with (
                    closing(connect(args, credentials=identity)) as source,
                    closing(
                        connect(
                            replica,
                            prefix="CUTIE_REPLICA_",
                            read_timeout=120 if args.multipart_mib else 30,
                            credentials=identity,
                        )
                    ) as target,
                ):
                    result = reconcile(args, fd, source, target)
                break
            except (ClientError, BotoCoreError) as error:
                if attempt == 3 or not transient(error):
                    raise
                # Do not repeat the failed request in isolation. Reload the
                # durable intent and compare both inventories before writing.
                time.sleep(2**attempt)
        if result["remaining"]:
            result["checkpoint_sha256"] = None
        else:
            state = load(fd, None, True)
            require(
                state.get("complete")
                and not state["pending"]
                and not state.get("upload")
                and sha(wire(state)) == result["checkpoint_sha256"],
                "unconfirmed recovery point",
            )
            anchor = publish_point(points, state)
        result.update(
            scope="follow",
            iteration=iteration,
            retries=attempt,
            attempt_started_at=started.isoformat(),
        )
        print(output_report(args, result), flush=True)
        if iteration == args.passes:
            return 3 if result["remaining"] else 0
        time.sleep(args.follow_seconds)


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
    parser.add_argument(
        "--multipart-mib",
        type=int,
        default=0,
        help="opt into 8 MiB parts up to this receiver object limit (max 768 MiB)",
    )
    parser.add_argument("--part-limit", type=int, help="pause after this many sent parts")
    parser.add_argument("--limit", type=int, default=MAX_ROWS)
    parser.add_argument(
        "--history-limit",
        type=int,
        default=MAX_ROWS,
        help="opt in to a larger inventory (1024 to 2048 rows), up to 1024 writes per pass",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--follow-seconds", type=int, help="explicitly follow append-only source versions at this interval"
    )
    parser.add_argument(
        "--session-dir", help="reload private source.json and replica.json STS credentials before every pass"
    )
    parser.add_argument("--passes", type=int, help="stop following after this many passes")
    parser.add_argument("--points-dir", help="private directory for verified follow checkpoints")
    parser.add_argument(
        "--resume-from", help="require the local journal to extend this independently pinned point"
    )
    modes.add_argument("--abort-plan", action="store_true", help="inspect a recorded incomplete session")
    modes.add_argument("--abort-sha256", help="cancel only the approved recorded incomplete session")
    modes.add_argument("--plan", action="store_true", help="read the proposed batch without writing")
    parser.add_argument(
        "--capacity-sha256", help="match the receiver --check-replay result to the approved plan"
    )
    parser.add_argument("--plan-sha256", help="only apply the previously approved plan")
    modes.add_argument(
        "--check-backlog",
        action="store_true",
        help="verify both inventories without writes and exit 3 if reconciliation is needed",
    )
    modes.add_argument("--verify-only", action="store_true", help="compare both sites without writes")
    modes.add_argument(
        "--replica-only", action="store_true", help="verify a restored copy against a trusted checkpoint"
    )
    parser.add_argument(
        "--replication-role", help="require an enabled, locally pinned S3 replication rule before each write"
    )
    parser.add_argument("--checkpoint-sha256", help="required only with --replica-only")
    parser.add_argument(
        "--report-key", dest="signing_key", help="private Ed25519 key for one signed observation"
    )
    parser.add_argument("--report-challenge", help="fresh 32-byte verifier challenge in lowercase hex")
    parser.add_argument("--openssl", help="absolute OpenSSL path for report signing")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        args.report_public = prepare_signer(args)
        require(32 <= args.put_mib <= 64, "invalid receiver limit")
        require(
            args.multipart_mib == 0 or args.put_mib < args.multipart_mib <= 768,
            "invalid multipart size limit",
        )
        require(args.part_limit is None or (args.multipart_mib and args.part_limit > 0), "invalid part limit")
        require(1 <= args.limit <= MAX_ROWS, "invalid limit")
        require(MAX_ROWS <= args.history_limit <= MAX_HISTORY, "invalid history limit")
        if args.follow_seconds is not None:
            require(
                1 <= args.follow_seconds <= 86400
                and args.points_dir
                and (args.passes is None or args.passes >= 1)
                and args.plan_sha256 is None
                and args.capacity_sha256 is None
                and args.checkpoint_sha256 is None,
                "invalid follow options",
            )
        else:
            require(
                args.passes is None
                and (
                    (args.points_dir is None and args.resume_from is None)
                    or (args.check_backlog and args.points_dir and args.resume_from)
                )
                and args.session_dir is None,
                "expected follow mode or anchored backlog check",
            )
        cancelling = args.abort_plan or args.abort_sha256 is not None
        if args.replication_role is not None:
            require(
                args.replication_role and not cancelling and not args.replica_only,
                "invalid replication role options",
            )
        if cancelling:
            require(args.plan_sha256 is None and args.checkpoint_sha256 is None, "conflicting approvals")
        if args.capacity_sha256 is not None:
            require(
                args.plan_sha256 is not None and len(args.capacity_sha256) == 64,
                "expected plan and capacity approval",
            )
        if args.plan_sha256 is not None:
            require(
                len(args.plan_sha256) == 64
                and not (args.plan or args.verify_only or args.replica_only or args.check_backlog),
                "invalid plan approval",
            )
        if args.replica_only:
            require(args.checkpoint_sha256, "expected trusted checkpoint")
        elif not cancelling:
            require(
                args.endpoint and args.bucket and args.ca and not args.checkpoint_sha256, "expected source"
            )
            origins = [urlsplit(url) for url in (args.endpoint, args.replica_endpoint)]
            require(
                len({(url.hostname, url.port or 443) for url in origins}) == 2, "distinct endpoints required"
            )
            if args.session_dir is None:
                require(
                    os.getenv("AWS_SECRET_ACCESS_KEY") != os.getenv("CUTIE_REPLICA_SECRET_ACCESS_KEY"),
                    "distinct keys required",
                )
            else:
                require(
                    not any(
                        prefix + field in os.environ
                        for prefix in ("AWS_", "CUTIE_REPLICA_")
                        for field in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN")
                    ),
                    "ambiguous session credentials",
                )
        args.region = "us-east-1"
        replica = argparse.Namespace(
            endpoint=args.replica_endpoint, ca=args.replica_ca, bucket=args.replica_bucket, region=args.region
        )
        if args.follow_seconds is not None:
            with exclusive(args.state_dir) as fd, exclusive(args.points_dir) as points:
                return follow(args, fd, points, replica)
        with (
            exclusive(args.state_dir) as fd,
            # Large encrypted completions can take longer than a normal read.
            # Keep one attempt and reconcile the journal on a lost response.
            closing(
                connect(replica, prefix="CUTIE_REPLICA_", read_timeout=120 if args.multipart_mib else 30)
            ) as target,
        ):
            if cancelling:
                report = cancel(args, fd, target)
            elif args.replica_only:
                report = verify_replica(args, fd, target)
            else:
                with closing(connect(args)) as source:
                    report = reconcile(args, fd, source, target)
        print(output_report(args, report))
        return 3 if report.get("remaining") or report.get("requires_reconciliation") else 0
    except ClientError as error:
        status = int(error.response["ResponseMetadata"]["HTTPStatusCode"])
        code = error.response["Error"]["Code"]
        if code not in {
            "AccessDenied",
            "InvalidRequest",
            "InvalidArgument",
            "InvalidBucketState",
            "ReplicationConfigurationNotFoundError",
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
    except KeyboardInterrupt:
        print(
            "Version replay interrupted. Reconcile the journal before trusting the receiver.", file=sys.stderr
        )
        return 130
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
