"""Check a trusted follow report on stdin, optionally against a restored receiver report."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from datetime import UTC, datetime

from promotion_authority import public_key, sign, verify_receipt, wire

DOMAIN = "cutie-replica-report-v1"


def require(condition):
    if not condition:
        raise ValueError()


def fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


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


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 16384)
        raw = stream.read(16385)
        require(len(raw) == info.st_size)
        return raw


def read_sites(args):
    raw = read_file(args.sites)
    sites = json.loads(raw, object_pairs_hook=fields)
    keys = {"endpoint", "bucket", "replica_endpoint", "replica_bucket", "prefix"}
    if "replication_role" in sites:
        keys.add("replication_role")
    if args.replica_report is not None:
        keys.add("restore_endpoint")
    require(type(sites) is dict and set(sites) == keys)
    require(all(type(v) is str and (v or k == "prefix") for k, v in sites.items()))
    return sites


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
        key = args.replica_public if scope == "replica" else args.source_public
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-age-seconds", type=int, required=True, help="maximum age from scan start")
    parser.add_argument("--max-lag-seconds", type=int, default=0, help="zero rejects any pending row")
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
        require(args.max_age_seconds > 0 and args.max_lag_seconds >= 0)
        require((args.replica_report is None) == (args.checkpoint_sha256 is None))
        options = (args.openssl, args.report_challenge, args.challenge_dir, args.replica_public, args.sites)
        args.source_public = args.follow_public if args.backlog_public is None else args.backlog_public
        if args.source_public is None:
            require(all(value is None for value in options))
        else:
            require(
                args.openssl
                and args.challenge_dir
                and re.fullmatch("[0-9a-f]{64}", args.report_challenge or "")
            )
            require((args.replica_public is None) == (args.replica_report is None))
            require(args.source_public != args.replica_public and args.sites)
            require(args.backlog_public is None or args.replica_report is None)
            args.expected_sites = read_sites(args)
        raw = sys.stdin.buffer.read(16385)
        now = datetime.now(UTC)
        scope = "backlog" if args.backlog_public is not None else "follow"
        report, started, observed = read_report(raw, scope, now, args)
        require(report["clock_skew_detected"] is False)
        if scope == "follow":
            require(datetime.fromisoformat(report["attempt_started_at"]) <= started)
        else:
            require(type(report["requires_reconciliation"]) is bool)
            require(report["requires_reconciliation"] is (report["checkpoint_sha256"] is None))
            require(re.fullmatch("[0-9a-f]{64}", report["source_history_sha256"]))
        passed = True
        pin = report["checkpoint_sha256"]
        oldest = None
        for key in ("pending_markers", "pending_bytes"):
            require(type(report[key]) is int and report[key] >= 0)
        require(report["pending_markers"] <= report["remaining"])
        if report["remaining"]:
            require(pin is None and args.replica_report is None)
            oldest = datetime.fromisoformat(report["oldest_pending_at"])
            require(oldest <= observed)
            require(report["oldest_pending_seconds"] == int((observed - oldest).total_seconds()))
        else:
            if scope == "backlog":
                require(report["source_history_sha256"] == report["confirmed_history_sha256"])
            if scope == "backlog" and report["requires_reconciliation"]:
                passed = False
            else:
                require(re.fullmatch("[0-9a-f]{64}", pin))
            require(report["oldest_pending_at"] is None and report["oldest_pending_seconds"] is None)
            require(report["pending_bytes"] == 0)
        if args.replica_report is not None:
            require(pin == args.checkpoint_sha256)
            replica, checked, _ = read_report(read_file(args.replica_report), "replica", now, args)
            require(checked >= observed)
            for key in ("checkpoint_sha256", "confirmed_history_sha256", "verified", "markers", "remaining"):
                require(replica[key] == report[key])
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
        print(
            json.dumps(
                dict(
                    within_limits=passed,
                    signatures_verified=args.source_public is not None,
                    scope=scope,
                    remaining=report["remaining"],
                    scan_age_seconds=int(age),
                    lag_seconds=None if lag is None else int(lag),
                    restore_compared=args.replica_report is not None,
                )
            )
        )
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
