"""Check a trusted follow report on stdin, optionally against a restored receiver report."""

import argparse
import json
import re
import sys
from datetime import UTC, datetime


def require(condition):
    if not condition:
        raise ValueError()


def fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_report(raw, scope, now):
    require(0 < len(raw) <= 16384)
    report = json.loads(raw, object_pairs_hook=fields)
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
    args = parser.parse_args()
    try:
        require(args.max_age_seconds > 0 and args.max_lag_seconds >= 0)
        require((args.replica_report is None) == (args.checkpoint_sha256 is None))
        raw = sys.stdin.buffer.read(16385)
        now = datetime.now(UTC)
        report, started, observed = read_report(raw, "follow", now)
        require(report["clock_skew_detected"] is False)
        require(datetime.fromisoformat(report["attempt_started_at"]) <= started)
        age = (now - started).total_seconds()
        passed = age <= args.max_age_seconds
        pin = report["checkpoint_sha256"]
        lag = None
        for key in ("pending_markers", "pending_bytes"):
            require(type(report[key]) is int and report[key] >= 0)
        require(report["pending_markers"] <= report["remaining"])
        if report["remaining"]:
            require(pin is None and args.replica_report is None)
            oldest = datetime.fromisoformat(report["oldest_pending_at"])
            require(oldest <= observed)
            require(report["oldest_pending_seconds"] == int((observed - oldest).total_seconds()))
            lag = (now - oldest).total_seconds()
            passed = passed and args.max_lag_seconds > 0 and lag <= args.max_lag_seconds
        else:
            require(re.fullmatch("[0-9a-f]{64}", pin))
            require(report["oldest_pending_at"] is None and report["oldest_pending_seconds"] is None)
            require(report["pending_bytes"] == 0)
        if args.replica_report is not None:
            require(pin == args.checkpoint_sha256)
            with open(args.replica_report, "rb") as stream:
                replica, checked, _ = read_report(stream.read(16385), "replica", now)
            require(checked >= observed)
            for key in ("checkpoint_sha256", "confirmed_history_sha256", "verified", "markers", "remaining"):
                require(replica[key] == report[key])
        print(
            json.dumps(
                dict(
                    within_limits=passed,
                    remaining=report["remaining"],
                    scan_age_seconds=int(age),
                    lag_seconds=None if lag is None else int(lag),
                    restore_compared=args.replica_report is not None,
                )
            )
        )
        return 0 if passed else 3
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        print("Invalid, inconsistent or missing replication evidence.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
