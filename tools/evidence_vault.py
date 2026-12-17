"""Archive and recover signed promotion evidence in a separate Object Lock bucket."""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path
from urllib.parse import urlsplit

from audit_log import private_file
from promotion_authority import inventory, read_state, wire, write_once
from standby import archive_root, check_space, digest, require, sync_dir
from writer_guard import exclusive

LIMIT = 8 * 1024 * 1024
GROUPS = ("ledger", "mirror", "receipts")
PROTOCOL = "cutie-handoff-evidence-v1"


def filename(value):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", value), "unsafe evidence name")
    return value


def collect(paths):
    # Verify the captured bytes separately. Never hold a witness lock across network I/O.
    files = {}
    size = 0
    with ExitStack() as stack:
        for group in GROUPS:
            path = paths[group]
            require(path.is_absolute(), "absolute source path required")
            fd = stack.enter_context(exclusive(archive_root(path)))
            records = files[group] = {}
            for name in sorted(os.listdir(fd)):
                with private_file(filename(name), dir_fd=fd) as handle:
                    require(os.fstat(handle.fileno()).st_nlink == 1, "linked evidence")
                    raw = handle.read(2049)
                size += len(raw) + len(name)
                require(0 < len(raw) <= 2048 and size <= LIMIT, "oversized evidence")
                records[name] = base64.b64encode(raw).decode("ascii")
    return wire({"protocol": PROTOCOL, "files": files})


def materialize(root, files):
    for group in GROUPS:
        directory = root / group
        directory.mkdir(mode=0o700)
        with exclusive(directory) as fd:
            for name, value in files[group].items():
                raw = base64.b64decode(value, validate=True)
                require(0 < len(raw) <= 2048, "invalid evidence size")
                write_once(fd, filename(name), raw)
    sync_dir(root)


def verify(args, body, root):
    require(0 < len(body) <= LIMIT, "invalid evidence length")
    document = json.loads(body)
    files = document["files"]
    require(
        isinstance(files, dict)
        and set(files) == set(GROUPS)
        and all(isinstance(group, dict) for group in files.values())
        and wire({"protocol": PROTOCOL, "files": files}) == body,
        "invalid evidence",
    )
    materialize(root, files)
    grants = {}
    with exclusive(root / "ledger") as primary, exclusive(root / "mirror") as mirror:
        state, head = read_state(primary, args.openssl, grants=grants)
        require(head == args.ledger_sha256 and state["public"] == args.public_key_hex, "wrong authority")
        require(read_state(mirror, args.openssl) == (state, head), "ledger disagreement")
    with exclusive(root / "receipts") as receipts:
        report, _ = inventory(args, receipts, grants, state)
    require(report["inventory_sha256"] == args.inventory_sha256, "wrong receipt inventory")
    require(collect({k: root / k for k in GROUPS}) == body, "evidence readback failed")
    return not grants or any(report[k] for k in ("missing", "multiple", "unpaired_receipt_sha256"))


def connect(args):
    import boto3
    from botocore.config import Config

    endpoint = urlsplit(args.endpoint)
    require(
        endpoint.scheme == "https"
        and endpoint.hostname
        and not endpoint.username
        and not endpoint.password
        and not endpoint.query
        and not endpoint.fragment
        and endpoint.path in ("", "/"),
        "expected HTTPS origin",
    )
    require(re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", args.bucket), "invalid bucket")
    config = Config(
        signature_version="s3v4",
        proxies={},
        retries={"total_max_attempts": 1},
        s3={"addressing_style": "path"},
        connect_timeout=5,
        read_timeout=30,
    )
    client = boto3.client(
        "s3",
        endpoint_url=args.endpoint,
        verify=args.ca or True,
        region_name=args.region,
        aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
        aws_session_token=os.getenv("AWS_SESSION_TOKEN"),
        config=config,
    )

    def guard(request, **_):
        target = urlsplit(request.url)
        require((target.scheme, target.netloc) == (endpoint.scheme, endpoint.netloc), "endpoint changed")

    client.meta.events.register("before-send.s3", guard)
    return client


def existing(client, ref):
    result = client.list_object_versions(Bucket=ref["Bucket"], Prefix=ref["Key"], MaxKeys=1000)
    require(result.get("IsTruncated") is False, "ambiguous version history")
    versions = [v["VersionId"] for v in result.get("Versions", []) if v["Key"] == ref["Key"]]
    markers = any(v["Key"] == ref["Key"] for v in result.get("DeleteMarkers", []))
    require(len(versions) == 1 or (not versions and not markers), "ambiguous version history")
    return versions[0] if versions else None


def fetch(client, ref, version, expected):
    require(version and version != "null", "expected versioned evidence")
    target = dict(ref, VersionId=version)
    result = client.get_object(**target)
    with closing(result["Body"]) as stream:
        require(
            result["VersionId"] == version
            and result.get("ServerSideEncryption") == "AES256"
            and 0 < result["ContentLength"] <= LIMIT,
            "unexpected stored object",
        )
        body = stream.read(LIMIT + 1)
        require(
            len(body) == result["ContentLength"] and hashlib.sha256(body).hexdigest() == expected,
            "stored evidence changed",
        )
    require(client.get_object_legal_hold(**target)["LegalHold"]["Status"] == "ON", "missing hold")
    return body


def publish(client, ref, body, sha):
    from botocore.exceptions import ClientError

    lock = client.get_object_lock_configuration(Bucket=ref["Bucket"])
    require(lock["ObjectLockConfiguration"]["ObjectLockEnabled"] == "Enabled", "object lock required")
    version = existing(client, ref)
    if version is None:
        try:
            result = client.put_object(
                **ref,
                Body=body,
                IfNoneMatch="*",
                ObjectLockLegalHoldStatus="ON",
                ServerSideEncryption="AES256",
                ChecksumSHA256=base64.b64encode(digest(sha)).decode("ascii"),
            )
            version = result["VersionId"]
        except ClientError as exc:
            # A concurrent publisher may have won between listing and PUT.
            # Never issue a second write or assume the winning body is ours.
            if (
                exc.response["Error"]["Code"] != "PreconditionFailed"
                or exc.response["ResponseMetadata"]["HTTPStatusCode"] != 412
            ):
                raise
            version = existing(client, ref)
    require(fetch(client, ref, version, sha) == body, "archive mismatch")
    require(existing(client, ref) == version, "version changed during verification")
    return version


def run(args):
    restoring = args.action in ("check", "restore")
    if not restoring:
        body = collect({k: getattr(args, k) for k in GROUPS})
        sha = hashlib.sha256(body).hexdigest()
    if args.action != "plan":
        digest(args.sha256)
        if not restoring:
            require(sha == args.sha256, "changed plan")
        sha = args.sha256
    key = f"cutie-evidence/v1/{sha}.json"
    report = {"sha256": sha, "key": key}
    if args.action == "restore":
        require(
            args.destination.is_absolute() and not os.path.lexists(args.destination), "new path required"
        )
    if restoring:
        ref = {"Bucket": args.bucket, "Key": key}
        with closing(connect(args)) as client:
            version = existing(client, ref) if args.discover_version else args.version_id
            body = fetch(client, ref, version, sha)
            if args.discover_version:
                require(existing(client, ref) == version, "history changed during discovery")
        report["version_id"] = version
    report["bytes"] = len(body)
    with tempfile.TemporaryDirectory() as scratch:
        review = verify(args, body, Path(scratch))
    if args.action == "restore":
        require(args.reserve_mib >= 0, "negative reserve")
        count = sum(len(group) for group in json.loads(body)["files"].values())
        check_space(args.destination.parent, len(body), count, args.reserve_mib)
        args.destination.mkdir(mode=0o700)
        sync_dir(args.destination.parent)
        require(verify(args, body, args.destination) == review, "restore mismatch")
    elif args.action == "publish":
        with closing(connect(args)) as client:
            report["version_id"] = publish(client, {"Bucket": args.bucket, "Key": key}, body, sha)
    print(json.dumps(dict(report, review_required=review), sort_keys=True))
    return 3 if review else 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True, dest="action")
    for action in ("plan", "publish", "check", "restore"):
        cmd = modes.add_parser(action)
        for option in ("public-key-hex", "inspector-public-hex", "ledger-sha256", "inventory-sha256"):
            cmd.add_argument("--" + option, required=True)
        cmd.add_argument("--from-writer-generation", type=int, required=True)
        cmd.add_argument("--openssl", type=Path, required=True)
        cmd.add_argument("--rotate-inspector", nargs=2, action="append", default=[])
        if action in ("plan", "publish"):
            for group in GROUPS:
                cmd.add_argument("--" + group, type=Path, required=True)
        else:
            if action == "restore":
                cmd.add_argument("--destination", type=Path, required=True)
                cmd.add_argument("--reserve-mib", type=int, required=True)
            version = cmd.add_mutually_exclusive_group(required=True)
            version.add_argument("--version-id")
            version.add_argument("--discover-version", action="store_true")
        if action != "plan":
            cmd.add_argument("--sha256", required=True)
            cmd.add_argument("--endpoint", required=True)
            cmd.add_argument("--bucket", required=True)
            cmd.add_argument("--region", default="us-east-1")
            cmd.add_argument("--ca")
    args = parser.parse_args()
    try:
        return run(args)
    except Exception as exc:  # noqa: BLE001 - redact third-party exception details at the CLI boundary
        # SDK errors can contain signed URLs, credentials, and user-controlled response text.
        sys.exit(f"Evidence operation failed ({type(exc).__name__})")


if __name__ == "__main__":
    sys.exit(main())
