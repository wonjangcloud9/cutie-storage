"""Bind a native snapshot, an actual encrypted restore and a fresh standby receipt."""

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import standby
from audit_log import private_file
from standby import require

SECOND = 1_000_000_000
MAX_RECORD = 4096


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def tag(key, record):
    return hmac.digest(key, b"CUTIE-DRILL-1\0" + canonical(record), "sha256").hex()


def emit(key, stream, kind, **fields):
    record = dict(format=kind, stream_sha256=stream.hex(), **fields)
    record["mac"] = tag(key, record)
    sys.stdout.buffer.write(canonical(record) + b"\n")


def read(path, key, stream, kind):
    with private_file(path) as f:
        raw = f.read(MAX_RECORD + 1)
    require(len(raw) <= MAX_RECORD, "oversized evidence")
    record = json.loads(raw)
    require(isinstance(record, dict) and canonical(record) + b"\n" == raw, "noncanonical evidence")
    signature = record.pop("mac", None)
    require(
        isinstance(signature, str)
        and signature.isascii()
        and hmac.compare_digest(signature, tag(key, record)),
        "invalid evidence MAC",
    )
    require(
        record["format"] == kind and record["stream_sha256"] == stream.hex(), "wrong evidence type or stream"
    )
    return record, hashlib.sha256(raw).hexdigest()


def verify_file(path, size, sha):
    with private_file(path) as f:
        require(
            os.fstat(f.fileno()).st_size == size and hashlib.file_digest(f, "sha256").hexdigest() == sha,
            "native result differs from stored database",
        )


def capture(args, key, stream):
    require(os.environ.get("CUTIE_SECURITY_FILE"), "recovery profile required")
    require(not os.path.lexists(args.dest), "new snapshot directory required")
    require(
        (args.previous is None) == (args.generation == 1), "expected previous digest after first generation"
    )
    if args.previous is not None:
        require(standby.digest(args.previous) != standby.ZERO, "empty previous digest")
    command = [args.binary.resolve(strict=True), "--snapshot", args.source, args.source_profile]
    if args.base:
        require(args.previous, "base requires previous digest")
        command.extend([args.base, args.previous])
    env = dict(os.environ, CUTIE_DATA=str(args.dest))
    for name in ("CUTIE_ACCESS_KEY", "CUTIE_SECRET_KEY"):
        env.pop(name, None)
    # Conservative lower bound on the SQLite read point. Never derive it
    # from the file mtime or the time a previously made copy arrived.
    started = time.time_ns()
    result = subprocess.check_output(command, env=env, stdin=subprocess.DEVNULL, timeout=args.timeout)
    lines = result.splitlines()
    require(len(lines) == 2 and json.loads(lines[0])["verified"] is True, "missing native verification")
    native = json.loads(lines[1])
    size, sha = native["bytes"], native["snapshot_sha256"]
    require(
        type(size) is int and size >= 4096 and standby.digest(sha) != standby.ZERO, "invalid native result"
    )
    verify_file(args.dest / "cutie.db", size, sha)
    finished = time.time_ns()
    require(0 < started <= finished, "source clock moved backwards")
    idle = sha == args.previous
    emit(
        key,
        stream,
        "capture-v1",
        generation=args.generation - int(idle),
        snapshot_sha256=sha,
        bytes=size,
        started_ns=started,
        finished_ns=finished,
        previous=args.previous,
        idle=idle,
    )


def pinned(args, key, stream):
    record, identity = read(args.capture_file, key, stream, "capture-v1")
    require(
        record["generation"] == args.generation and record["snapshot_sha256"] == args.sha256,
        "capture differs from external checkpoint",
    )
    require(0 < record["started_ns"] <= record["finished_ns"] <= time.time_ns(), "capture clock mismatch")
    return record, identity


def drill(args, key, stream):
    point, identity = pinned(args, key, stream)
    root = standby.archive_root(args.root)
    began = time.time_ns()
    start = time.monotonic_ns()
    with private_file(root / ".lock") as lock:
        require(not os.path.lexists(root / standby.PARTIAL), "pending transfer blocks drill")
        count, latest, seen, _ = standby.check_chain(root, key, stream, scrub=True)
        require(
            count == args.generation and latest.hex() == args.sha256,
            "archive differs from external checkpoint",
        )
        if point["previous"] is not None:
            require(
                seen.get(standby.digest(point["previous"])) == count - int(not point["idle"]),
                "wrong capture lineage",
            )
        size = standby.restore_verified(args, root, count, latest, lock)
        require(size == point["bytes"], "wrong restored length")
        verify_file(args.dest / "cutie.db", size, args.sha256)
        elapsed = time.monotonic_ns() - start
        end = time.time_ns()
        require(point["finished_ns"] <= began <= end, "restore clock mismatch")
        emit(
            key,
            stream,
            "restore-v1",
            capture_sha256=identity,
            generation=count,
            snapshot_sha256=args.sha256,
            bytes=size,
            started_ns=began,
            finished_ns=end,
            elapsed_ns=elapsed,
        )


def evaluate(args, key, stream):
    require(
        min(args.max_point_age, args.max_drill_age, args.max_restore) > 0, "expected positive time limits"
    )
    point, identity = pinned(args, key, stream)
    proof, _ = read(args.drill_file, key, stream, "restore-v1")
    require(
        proof["capture_sha256"] == identity
        and all(proof[k] == point[k] for k in ("generation", "snapshot_sha256", "bytes")),
        "restore and capture do not match",
    )
    now = time.time_ns()
    require(
        point["finished_ns"] <= proof["started_ns"] <= proof["finished_ns"] <= now
        and proof["elapsed_ns"] >= 0,
        "restore clock mismatch",
    )
    measurements = dict(
        point_age=now - point["started_ns"], drill_age=now - proof["finished_ns"], restore=proof["elapsed_ns"]
    )
    alarms = []
    for name, value in measurements.items():
        if value > getattr(args, "max_" + name) * SECOND:
            alarms.append(name)
    return dict(
        alarms=alarms,
        checked_ns=now,
        point_started_ns=point["started_ns"],
        drill_finished_ns=proof["finished_ns"],
        **{name + "_seconds": v / SECOND for name, v in measurements.items()},
    )


def check(args, key, stream):
    receipt = standby.read_receipt(args, key, stream)
    report = evaluate(args, key, stream)
    alarms = report["alarms"]
    if receipt["status"] != "current":
        alarms.append("archive_" + receipt["status"])
    if receipt["pending"] and "archive_pending" not in alarms:
        alarms.append("archive_pending")
    report.update(healthy=not alarms, archive=receipt)
    if args.prometheus:
        print("cutie_recovery_healthy", int(report["healthy"]))
        print("cutie_recovery_checked_timestamp_seconds", report["checked_ns"] // SECOND)
        print("cutie_recovery_point_timestamp_seconds", report["point_started_ns"] // SECOND)
        print("cutie_recovery_drill_timestamp_seconds", report["drill_finished_ns"] // SECOND)
        print("cutie_recovery_generation_gap", receipt["generation_gap"])
        print("cutie_recovery_pending", int(receipt["pending"]))
        for name in ("point_age", "drill_age", "restore"):
            print("cutie_recovery_" + name + "_seconds", report[name + "_seconds"])
    else:
        print(json.dumps(report))
    if alarms:
        raise SystemExit(3)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--stream", required=True)
    commands = parser.add_subparsers(dest="mode", required=True)
    create = commands.add_parser("capture", help="run --snapshot and emit authenticated timing evidence")
    create.add_argument("--source", type=Path, required=True)
    create.add_argument("--source-profile", type=Path, required=True)
    create.add_argument("--previous")
    create.add_argument("--base", type=Path)
    restore = commands.add_parser(
        "drill", help="restore a verified tip into a new directory and emit evidence"
    )
    restore.add_argument("--root", type=Path, required=True)
    restore.set_defaults(reserve_mib=None)
    compare = commands.add_parser("check", help="verify evidence and a fresh binary receipt on stdin")
    compare.add_argument("--challenge", required=True)
    compare.add_argument("--prometheus", action="store_true")
    for name in ("point-age", "drill-age", "restore"):
        compare.add_argument("--max-" + name, type=int, required=True, help="maximum seconds")
    for cmd in (create, restore, compare):
        cmd.add_argument("--generation", type=int, required=True)
    for cmd in (create, restore):
        cmd.add_argument("--dest", type=Path, required=True)
        cmd.add_argument("--binary", type=Path, required=True)
        cmd.add_argument("--timeout", type=int, default=3600)
    for cmd in (restore, compare):
        cmd.add_argument("--capture-file", type=Path, required=True)
        cmd.add_argument("--sha256", required=True)
    compare.add_argument("--drill-file", type=Path, required=True)
    args = parser.parse_args()
    require(args.stream and 0 < args.generation < 10**16, "invalid stream or generation")
    if args.mode != "check":
        require(0 < args.timeout <= 86400, "invalid native timeout")
    if args.mode != "capture":
        standby.digest(args.sha256)
    key = standby.transfer_key(args.key_file)
    stream = hashlib.sha256(args.stream.encode()).digest()
    {"capture": capture, "drill": drill, "check": check}[args.mode](args, key, stream)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        sys.exit(f"recovery evidence failed: {exc}")
