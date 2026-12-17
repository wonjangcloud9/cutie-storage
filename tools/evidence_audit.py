"""Read back an approved set of pinned evidence versions without publishing or deleting."""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from contextlib import ExitStack, closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from audit_log import private_file
from evidence_vault import (
    MODES,
    SET_PROTOCOL,
    connect,
    covers,
    fetch,
    retention,
    verify,
)
from standby import digest, require

MAX_BYTES = 1024 * 1024


def fields(value, expected):
    require(
        isinstance(value, dict) and value.keys() == set(expected),
        "invalid manifest fields",
    )


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field")
    return obj


def minimum(value):
    if value is None:
        return None
    fields(value, ("mode", "until"))
    until = datetime.fromisoformat(value["until"])
    require(
        until.tzinfo and until.astimezone(UTC).isoformat().replace("+00:00", "Z") == value["until"],
        "noncanonical deadline",
    )
    require(value["mode"] in MODES, "invalid retention mode")
    return value["mode"], until


def load(args):
    digest(args.manifest_sha256)
    with private_file(args.manifest) as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(
        len(raw) <= MAX_BYTES and hashlib.sha256(raw).hexdigest() == args.manifest_sha256,
        "wrong manifest",
    )
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    fields(doc, ("protocol", "source", "replica", "entries"))
    require(doc["protocol"] == SET_PROTOCOL, "unknown protocol")
    origins = set()
    for site in ("source", "replica"):
        spec = doc[site]
        fields(spec, ("endpoint", "bucket", "region"))
        parsed = urlsplit(spec["endpoint"])
        require(
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and parsed.port != 0,
            "invalid origin",
        )
        origins.add((parsed.hostname, parsed.port or 443))
        for name in ("bucket", "region"):
            require(isinstance(spec[name], str) and spec[name], "missing location")
    require(len(origins) == 2, "same origin")
    entries = doc["entries"]
    require(isinstance(entries, list) and 1 <= len(entries) <= 128, "invalid set size")
    seen = set()
    for entry in entries:
        fields(
            entry,
            (
                "sha256",
                "ledger_sha256",
                "inventory_sha256",
                "version_id",
                "replica_version_id",
                "retention",
            ),
        )
        for field in ("sha256", "ledger_sha256", "inventory_sha256"):
            digest(entry[field])
        for field in ("version_id", "replica_version_id"):
            version = entry[field]
            require(
                isinstance(version, str)
                and version != "null"
                and 1 <= len(version) <= 1024
                and version.isascii()
                and version.isprintable()
                and not any(c.isspace() for c in version),
                "invalid version",
            )
            identity = (field, entry["sha256"], version)
            require(identity not in seen, "duplicate version")
            seen.add(identity)
        minimum(entry["retention"])
    return doc


def inspect(args, clients, doc, entry, check):
    pins = argparse.Namespace(
        **vars(args),
        ledger_sha256=entry["ledger_sha256"],
        inventory_sha256=entry["inventory_sha256"],
    )
    sha = entry["sha256"]
    policy = minimum(entry["retention"])
    observed = {}
    warnings = []
    for site, client in clients.items():
        version = entry["version_id" if site == "source" else "replica_version_id"]
        ref = dict(Bucket=doc[site]["bucket"], Key=f"cutie-evidence/v1/{sha}.json")
        target = dict(ref, VersionId=version)
        check.update(site=site, stage="retention")
        lock = retention(client, target)
        covers(lock, policy)
        if site == "replica":
            covers(lock, observed.get("source"))
        check.update(stage="body_and_hold")
        body = fetch(client, ref, version, sha)
        with tempfile.TemporaryDirectory() as scratch:
            check.update(stage="signatures_and_inventory")
            if verify(pins, body, Path(scratch)):
                warnings.append(site + "_inventory")
        observed[site] = lock
    # Re-read controls after the slower body and signature checks. Do not
    # certify a moving target even when a retention change looks stronger.
    for site, client in clients.items():
        version = entry["version_id" if site == "source" else "replica_version_id"]
        target = dict(
            Bucket=doc[site]["bucket"],
            Key=f"cutie-evidence/v1/{sha}.json",
            VersionId=version,
        )
        check.update(site=site, stage="recheck")
        require(retention(client, target) == observed[site], "retention changed")
        require(
            client.get_object_legal_hold(**target)["LegalHold"]["Status"] == "ON",
            "hold changed",
        )
    threshold = datetime.now(UTC) + timedelta(days=args.warn_days)
    for site, lock in observed.items():
        if lock and lock[1] <= threshold:
            warnings.append(site + "_retention_due")
    del check["site"], check["stage"]
    if warnings:
        check["warnings"] = warnings
    return "review" if warnings else "verified"


def run(args):
    require(0 <= args.warn_days <= 65535, "invalid warning horizon")
    doc = load(args)
    checks = []
    with ExitStack() as stack:
        clients = {}
        if not args.replica_only:
            require(
                os.environ.get("AWS_SECRET_ACCESS_KEY") != os.environ.get("CUTIE_REPLICA_SECRET_ACCESS_KEY"),
                "separate credentials required",
            )
            clients["source"] = stack.enter_context(
                closing(connect(argparse.Namespace(**doc["source"], ca=args.ca)))
            )
        clients["replica"] = stack.enter_context(
            closing(
                connect(
                    argparse.Namespace(**doc["replica"], ca=args.replica_ca),
                    prefix="CUTIE_REPLICA_",
                )
            )
        )
        for index, entry in enumerate(doc["entries"], start=1):
            check = {"entry": index}
            try:
                result = inspect(args, clients, doc, entry, check)
            except Exception:  # noqa: BLE001 - continue other pins without exposing SDK exception text.
                result = "failed"
            checks.append(dict(check, result=result))
    counts = {state: sum(c["result"] == state for c in checks) for state in ("failed", "review", "verified")}
    print(
        json.dumps(
            dict(
                manifest_sha256=args.manifest_sha256,
                warn_days=args.warn_days,
                scope="replica" if args.replica_only else "both",
                finished_at=datetime.now(UTC).isoformat(),
                checks=checks,
                **counts,
            ),
            sort_keys=True,
        )
    )
    return 1 if counts["failed"] else 3 if counts["review"] else 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--public-key-hex", required=True)
    parser.add_argument("--inspector-public-hex", required=True)
    parser.add_argument("--from-writer-generation", type=int, required=True)
    parser.add_argument("--rotate-inspector", nargs=2, action="append", default=[])
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--ca")
    parser.add_argument("--replica-ca")
    parser.add_argument("--warn-days", type=int, default=0, help="Review deadlines within this many days")
    parser.add_argument("--replica-only", action="store_true")
    args = parser.parse_args()
    try:
        return run(args)
    except Exception:  # noqa: BLE001 - never expose secrets or endpoints.
        sys.exit("Cannot start evidence audit")


if __name__ == "__main__":
    sys.exit(main())
