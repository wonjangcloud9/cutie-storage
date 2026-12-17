"""Check replication lag and compare signed follow, read-only and restore reports."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from datetime import UTC, datetime

from promotion_authority import public_key, sign, verify_receipt, wire
from replica_archive import advance, fields, read_file, read_sites

DOMAIN = "cutie-replica-report-v1"


def require(condition):
    if not condition:
        raise ValueError()


def prepare_signer(args):
    if args.signing_key is None and args.report_challenge is None and args.openssl is None:
        return None
    require(args.replica_only or args.check_backlog or (args.follow_seconds is not None and args.passes == 1))
    require(re.fullmatch("[0-9a-f]{64}", args.report_challenge or ""))
    require(args.signing_key and args.openssl)
    public = public_key(args)
    # Check the signing provider before permitting a mutating follow pass.
    sign(args, public, wire([DOMAIN, "preflight", args.report_challenge]))
    return public


def scope_digest(sites, scope):
    # Bind the site without exporting endpoint URLs or the customer prefix.
    if scope != "replica":
        identity = [sites["endpoint"], sites["bucket"], sites["replica_endpoint"]]
        if sites.get("replication_role") is not None:
            identity.append(sites["replication_role"])
    else:
        identity = [sites["restore_endpoint"]]
    return hashlib.sha256(wire([scope, *identity, sites["replica_bucket"], sites["prefix"]])).hexdigest()


def output_report(args, report):
    if args.report_public is None:
        return json.dumps(report, sort_keys=True)
    require(public_key(args) == args.report_public)
    sites = dict(vars(args), restore_endpoint=args.replica_endpoint)
    payload = dict(
        domain=DOMAIN,
        challenge=args.report_challenge,
        report=report,
        scope_sha256=scope_digest(sites, report["scope"]),
    )
    signature = sign(args, args.report_public, wire(payload))
    return json.dumps(dict(payload=payload, signature=signature.hex()), sort_keys=True)


def consume(directory, challenge):
    # The verifier owns this directory. Competing processes can accept the
    # same challenge at most once, even for different signed reports.
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        marker = os.open(challenge, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            os.fsync(marker)
        finally:
            os.close(marker)
        os.fsync(fd)
    finally:
        os.close(fd)


def read_report(raw, scope, now, args):
    require(0 < len(raw) <= 16384)
    report = json.loads(raw, object_pairs_hook=fields)
    require(type(report) is dict)
    if args.source_public is not None:
        require(set(report) == {"payload", "signature"})
        payload = report["payload"]
        require(type(payload) is dict and set(payload) == {"domain", "challenge", "report", "scope_sha256"})
        require(payload["scope_sha256"] == scope_digest(args.expected_sites, scope))
        require(payload["domain"] == DOMAIN and payload["challenge"] == args.report_challenge)
        require(re.fullmatch("[0-9a-f]{128}", report["signature"]))
        key = {
            "replica": args.replica_public,
            "follow": args.follow_public,
            "backlog": args.backlog_public or args.observer_public,
        }[scope]
        verify_receipt(args.openssl, key, wire(payload), bytes.fromhex(report["signature"]))
        report = payload["report"]
    require(report["scope"] == scope)
    for key in ("verified", "markers", "remaining"):
        require(type(report[key]) is int and report[key] >= 0)
    require(report["markers"] <= report["verified"])
    require(re.fullmatch("[0-9a-f]{64}", report["confirmed_history_sha256"]))
    started = datetime.fromisoformat(report["started_at"])
    observed = datetime.fromisoformat(report["observed_at"])
    require(started <= observed <= now)
    return report, started, observed


def validate_scan(report, scope, started, observed, args):
    require(report["clock_skew_detected"] is False)
    if scope == "follow":
        require(datetime.fromisoformat(report["attempt_started_at"]) <= started)
    else:
        if args.require_anchor is not None:
            require(report["anchor_sha256"] == args.require_anchor)
        require(type(report["requires_reconciliation"]) is bool)
        require(report["requires_reconciliation"] is (report["checkpoint_sha256"] is None))
        require(re.fullmatch("[0-9a-f]{64}", report["source_history_sha256"]))
    pin = report["checkpoint_sha256"]
    oldest = None
    for key in ("pending_markers", "pending_bytes"):
        require(type(report[key]) is int and report[key] >= 0)
    require(report["pending_markers"] <= report["remaining"])
    if report["remaining"]:
        require(pin is None and args.replica_report is None and args.observer_report is None)
        oldest = datetime.fromisoformat(report["oldest_pending_at"])
        require(oldest <= observed and type(report["oldest_pending_seconds"]) is int)
        require(report["oldest_pending_seconds"] == int((observed - oldest).total_seconds()))
    else:
        if scope == "backlog":
            require(report["source_history_sha256"] == report["confirmed_history_sha256"])
        if scope != "backlog" or not report["requires_reconciliation"]:
            require(re.fullmatch("[0-9a-f]{64}", pin))
        require(report["oldest_pending_at"] is None and report["oldest_pending_seconds"] is None)
        require(report["pending_bytes"] == 0)
    if args.source_public is not None and "replication_role" in args.expected_sites:
        require(re.fullmatch("[0-9a-f]{64}", report["replication_rule_sha256"]))
    return oldest


def compare_point(report, other, checked, observed):
    require(checked >= observed and report["remaining"] == 0 and report["checkpoint_sha256"] is not None)
    for key in ("checkpoint_sha256", "confirmed_history_sha256", "verified", "markers", "remaining"):
        require(other[key] == report[key])


def metrics(route, status, started, oldest, finished):
    # Export event times so a dead collector cannot freeze a low lag value.
    gauges = {
        "within_limits": int(status["within_limits"]),
        "scan_started_timestamp_seconds": int(started.timestamp()),
        "checked_timestamp_seconds": int(finished.timestamp()),
        "oldest_pending_timestamp_seconds": int(oldest.timestamp()) if oldest else 0,
        "pending_rows": status["remaining"],
        "pending_bytes": status["pending_bytes"],
        "pending_markers": status["pending_markers"],
        "observer_compared": int(status["observer_compared"]),
        "anchor_compared": int(status["anchor_compared"]),
        "restore_compared": int(status["restore_compared"]),
    }
    help_text = {
        "within_limits": "Whether all configured bounds passed at verification time.",
        "scan_started_timestamp_seconds": "Unix time when the signed source scan began.",
        "checked_timestamp_seconds": "Unix time when the verifier checked the reports.",
        "oldest_pending_timestamp_seconds": "Unix time of the oldest pending version, or zero if none.",
        "pending_rows": "Unconfirmed versions including delete markers.",
        "pending_bytes": "Full body sizes of unconfirmed versions in bytes.",
        "pending_markers": "Unconfirmed delete markers.",
        "observer_compared": "Whether a separate reader confirmed the follow report.",
        "anchor_compared": "Whether the reader checked a required earlier recovery point.",
        "restore_compared": "Whether a restored copy matched the pinned checkpoint.",
    }
    lines = []
    for suffix, value in gauges.items():
        name = "cutie_replication_" + suffix
        lines.append(f"# HELP {name} {help_text[suffix]}")
        lines.extend((f"# TYPE {name} gauge", f'{name}{{route="{route}"}} {value}'))
    return "\n".join(lines)


def publish(directory, route, started, text):
    # Lock the containing directory across the ordering check and rename.
    # The exporter only sees complete .prom files, even if we die mid-write.
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o027)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        target = "cutie_replication_" + route + ".prom"
        prefix = ("# cutie-replication-v1 " + route + " ").encode()
        try:
            old = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            pass
        else:
            with os.fdopen(old, "rb") as stream:
                meta = os.fstat(stream.fileno())
                require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid())
                header = stream.readline(160)
                require(header.startswith(prefix) and header.endswith(b"\n"))
                require(datetime.fromisoformat(header[len(prefix) : -1].decode("ascii")) < started)
        tmp = ".metrics-" + secrets.token_hex(16)
        handle = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(prefix + started.isoformat().encode("ascii") + b"\n")
                stream.write(text.encode("ascii") + b"\n")
                stream.flush()
                os.fchmod(handle, 0o640)
                os.fsync(handle)
            os.replace(tmp, target, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prometheus", metavar="ROUTE", help="emit signed evidence results as textfile gauges"
    )
    parser.add_argument("--textfile-dir", help="publish gauges atomically to this node exporter directory")
    parser.add_argument(
        "--archive-reserve-mib", type=int, default=0, help="minimum space to leave on the archive volume"
    )
    parser.add_argument(
        "--archive-max-points", type=int, help="stop before adding a point past this local limit"
    )
    parser.add_argument("--archive-dir", help="private directory for independently verified checkpoints")
    parser.add_argument("--archive-point", help="candidate versions.json from the completed follow point")
    parser.add_argument(
        "--initialize-archive", action="store_true", help="seed an empty archive at the trusted anchor"
    )
    parser.add_argument("--require-anchor", help="trusted earlier point required in signed backlog evidence")
    parser.add_argument("--max-age-seconds", type=int, required=True, help="maximum age from scan start")
    parser.add_argument("--max-lag-seconds", type=int, default=0, help="zero rejects any pending row")
    parser.add_argument("--max-pending-bytes", type=int, help="limit total unconfirmed body bytes")
    parser.add_argument("--max-pending-rows", type=int, help="limit unconfirmed versions including markers")
    parser.add_argument("--max-pending-markers", type=int, help="limit unconfirmed delete markers")
    parser.add_argument("--observer-report", help="independent signed --check-backlog after a final follow")
    parser.add_argument("--observer-public", help="dedicated Ed25519 public key for that observer")
    parser.add_argument("--replica-report", help="JSON from a fresh --replica-only run")
    parser.add_argument("--checkpoint-sha256", help="independently trusted checkpoint for restore comparison")
    parser.add_argument("--openssl", help="absolute OpenSSL path for signed reports")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--backlog-public", help="trusted Ed25519 key for read-only backlog checks")
    mode.add_argument("--follow-public", help="trusted raw Ed25519 key in lowercase hex")
    parser.add_argument("--replica-public", help="separate Ed25519 key for restored receiver")
    parser.add_argument("--report-challenge", help="fresh 32-byte verifier challenge in lowercase hex")
    parser.add_argument("--sites", help="locally pinned endpoint, bucket and prefix JSON")
    parser.add_argument("--challenge-dir", help="private durable directory of consumed challenges")
    args = parser.parse_args()
    try:
        limits = dict(
            remaining=args.max_pending_rows,
            pending_bytes=args.max_pending_bytes,
            pending_markers=args.max_pending_markers,
        )
        require(all(v is None or v >= 0 for v in limits.values()))
        require((args.observer_public is None) == (args.observer_report is None))
        require(args.observer_report is None or args.follow_public is not None)
        require(args.max_age_seconds > 0 and args.max_lag_seconds >= 0)
        require((args.replica_report is None) == (args.checkpoint_sha256 is None))
        options = (args.openssl, args.report_challenge, args.challenge_dir, args.replica_public, args.sites)
        args.source_public = args.follow_public if args.backlog_public is None else args.backlog_public
        require((args.archive_dir is None) == (args.archive_point is None))
        require(
            args.archive_reserve_mib >= 0 and (args.archive_max_points is None or args.archive_max_points > 0)
        )
        require(
            args.archive_dir is not None
            or (
                not args.initialize_archive
                and args.archive_max_points is None
                and not args.archive_reserve_mib
            )
        )
        if args.archive_dir is not None:
            require(args.observer_report and args.require_anchor and args.prometheus is None)
        if args.require_anchor is not None:
            require(
                (args.backlog_public or args.observer_public)
                and re.fullmatch("[0-9a-f]{64}", args.require_anchor)
            )
        require(args.textfile_dir is None or args.prometheus is not None)
        if args.prometheus is not None:
            require(args.source_public and re.fullmatch("[a-z][a-z0-9_-]{0,47}", args.prometheus))
        if args.source_public is None:
            require(all(value is None for value in options))
        else:
            require(
                args.openssl
                and args.challenge_dir
                and re.fullmatch("[0-9a-f]{64}", args.report_challenge or "")
            )
            require((args.replica_public is None) == (args.replica_report is None))
            keys = [
                k for k in (args.source_public, args.observer_public, args.replica_public) if k is not None
            ]
            require(args.sites and len(set(keys)) == len(keys))
            require(all(re.fullmatch("[0-9a-f]{64}", key) for key in keys))
            args.expected_sites = read_sites(args.sites, args.replica_report is not None)
        raw = sys.stdin.buffer.read(16385)
        now = datetime.now(UTC)
        scope = "backlog" if args.backlog_public is not None else "follow"
        report, started, observed = read_report(raw, scope, now, args)
        oldest = validate_scan(report, scope, started, observed, args)
        pin = report["checkpoint_sha256"]
        passed = bool(pin) or bool(report["remaining"])
        for key, limit in limits.items():
            passed = passed and (limit is None or report[key] <= limit)
        if args.observer_report is not None:
            observer, checked, end = read_report(read_file(args.observer_report), "backlog", now, args)
            validate_scan(observer, "backlog", checked, end, args)
            compare_point(report, observer, checked, observed)
            require(observer.get("replication_rule_sha256") == report.get("replication_rule_sha256"))
            observed = end
        if args.replica_report is not None:
            require(pin == args.checkpoint_sha256)
            replica, checked, _ = read_report(read_file(args.replica_report), "replica", now, args)
            compare_point(report, replica, checked, observed)
        if args.source_public is not None:
            consume(args.challenge_dir, args.report_challenge)
        # Include signature verification and the durable replay check in the age budget.
        finished = datetime.now(UTC)
        require(finished >= now)
        age = (finished - started).total_seconds()
        passed = passed and age <= args.max_age_seconds
        lag = None
        if oldest is not None:
            lag = (finished - oldest).total_seconds()
            passed = passed and args.max_lag_seconds > 0 and lag <= args.max_lag_seconds
        status = dict(
            within_limits=passed,
            signatures_verified=args.source_public is not None,
            scope=scope,
            remaining=report["remaining"],
            pending_bytes=report["pending_bytes"],
            pending_markers=report["pending_markers"],
            observer_compared=args.observer_report is not None,
            anchor_compared=args.require_anchor is not None,
            scan_age_seconds=int(age),
            lag_seconds=None if lag is None else int(lag),
            restore_compared=args.replica_report is not None,
        )
        if args.archive_dir is not None:
            if passed:
                advance(args, report, started)
            status["archived_checkpoint_sha256"] = pin if passed else None
        if args.prometheus is None:
            print(json.dumps(status))
        else:
            text = metrics(args.prometheus, status, started, oldest, finished)
            if args.textfile_dir is None:
                print(text)
            else:
                publish(args.textfile_dir, args.prometheus, started, text)
        return 0 if passed else 3
    except (
        subprocess.SubprocessError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        OverflowError,
    ):
        print("Invalid, inconsistent or missing replication evidence.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
