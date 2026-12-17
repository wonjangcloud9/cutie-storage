"""Keep independently verified replay checkpoints on the monitor's private volume."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from datetime import UTC, datetime

from promotion_authority import wire

LIMIT = 16 * 1024 * 1024
DIRECTORY = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW


def require(ok):
    if not ok:
        raise ValueError("invalid recovery archive")


def fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 16384)
        raw = stream.read(16385)
        require(len(raw) == info.st_size)
        return raw


def read_sites(path, restore=False):
    raw = read_file(path)
    sites = json.loads(raw, object_pairs_hook=fields)
    keys = {"endpoint", "bucket", "replica_endpoint", "replica_bucket", "prefix"}
    if "replication_role" in sites:
        keys.add("replication_role")
    if restore:
        keys.add("restore_endpoint")
    require(type(sites) is dict and set(sites) == keys)
    require(all(type(v) is str and (v or k == "prefix") for k, v in sites.items()))
    return sites


def private(fd):
    info = os.fstat(fd)
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    return info


def read(path, root=None, limit=LIMIT):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    with os.fdopen(fd, "rb") as stream:
        info = private(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        raw = stream.read(limit + 1)
        require(len(raw) == info.st_size)
        return raw


def history_digest(scope, entries):
    # Keys can be appended in different batches. Preserve only the ordering
    # that S3 exposes: per-key version order, including consecutive markers.
    groups = {}
    for entry in entries:
        row = entry["source"]
        groups.setdefault(row["key"], []).append([row, entry["source_hash"]])
    return hashlib.sha256(
        wire(["cutie-source-history-v1", scope["source"], scope["bucket"], scope["prefix"], groups])
    ).hexdigest()


def checkpoint(raw, pin, sites):
    require(re.fullmatch("[0-9a-f]{64}", pin))
    state = json.loads(raw)["state"]
    require(hashlib.sha256(wire(state)).hexdigest() == pin)
    require(wire({"sha256": pin, "state": state}) == raw)
    require(state["complete"] is True and state["pending"] is None)
    require(not state.get("upload") and not state.get("aborting"))
    require(type(state["rows"]) is list and len(state["rows"]) <= 2048)
    for entry in state["rows"]:
        require(type(entry["source"]["marker"]) is bool)
        require(entry["target"]["marker"] is entry["source"]["marker"])
        require(entry["target"]["key"] == entry["source"]["key"])
        require(type(entry["source"]["key"]) is str and entry["source"]["key"].startswith(sites["prefix"]))
    scope = state["scope"]
    expected = {
        "protocol": "cutie-version-replay-v1",
        "source": sites["endpoint"],
        "bucket": sites["bucket"],
        "replica": sites["replica_endpoint"],
        "replica_bucket": sites["replica_bucket"],
        "prefix": sites["prefix"],
        "source_lock": scope["source_lock"],
    }
    if "replication_role" in sites:
        expected["replication_role_sha256"] = hashlib.sha256(sites["replication_role"].encode()).hexdigest()
    require(type(scope["source_lock"]) is bool and scope == expected)
    return state


def write_new(directory, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        identity = os.fstat(fd)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        except OSError:
            discard_new(directory, name, identity)
            raise
        return identity


def discard_new(directory, name, identity):
    if os.path.samestat(identity, os.stat(name, dir_fd=directory, follow_symlinks=False)):
        os.unlink(name, dir_fd=directory)


def archived(root, pin):
    require(re.fullmatch("[0-9a-f]{64}", pin))
    fd = os.open(pin, DIRECTORY, dir_fd=root)
    try:
        private(fd)
        require(os.listdir(fd) == ["versions.json"])
        return read("versions.json", fd)
    finally:
        os.close(fd)


def publish(root, pin, raw, reserve_mib=0, max_points=None):
    require(reserve_mib >= 0 and (max_points is None or max_points > 0))
    # Never replace a point. A retry after a crash can reuse an identical copy.
    try:
        os.stat(pin, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        if max_points is not None:
            with os.scandir(root) as entries:
                count = sum(
                    entry.name.startswith(".stage-") or bool(re.fullmatch("[0-9a-f]{64}", entry.name))
                    for entry in entries
                )
            require(count < max_points)
        space = os.fstatvfs(root)
        # Estimate room for the new journal, temporary HEAD and directory entries.
        block = space.f_frsize
        require(block > 0 and space.f_bavail * block >= len(raw) + 4 * block + reserve_mib * 1024**2)
        stage = ".stage-" + secrets.token_hex(16)
        os.mkdir(stage, 0o700, dir_fd=root)
        fd = os.open(stage, DIRECTORY, dir_fd=root)
        created = None
        try:
            created = write_new(fd, "versions.json", raw)
            os.fsync(fd)
            os.rename(stage, pin, src_dir_fd=root, dst_dir_fd=root)
        except OSError:
            if os.path.samestat(os.fstat(fd), os.stat(stage, dir_fd=root, follow_symlinks=False)):
                if created is not None:
                    discard_new(fd, "versions.json", created)
                os.rmdir(stage, dir_fd=root)
            raise
        finally:
            os.close(fd)
    os.fsync(root)
    require(archived(root, pin) == raw)


def extends(state, previous):
    require(previous["scope"] == state["scope"])
    require(state["rows"][: len(previous["rows"])] == previous["rows"])


def advance(args, report, started):
    """Called only after fresh, independent follow and observer signatures and nonce consumption."""
    pin = report["checkpoint_sha256"]
    anchor = args.require_anchor
    raw = read(args.archive_point)
    state = checkpoint(raw, pin, args.expected_sites)
    rows = state["rows"]
    require(history_digest(state["scope"], rows) == report["confirmed_history_sha256"])
    require(len(rows) == report["verified"])
    require(sum(row["source"]["marker"] for row in rows) == report["markers"])
    root = os.open(args.archive_dir, DIRECTORY)
    try:
        private(root)
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.initialize_archive:
            require(pin == anchor)
            # A crash can leave the first synced point without a HEAD.
            for name in os.listdir(root):
                require(name == pin or re.fullmatch(r"\.(stage|head)-[0-9a-f]{32}", name))
        else:
            require(read("HEAD", root, 65) == (anchor + "\n").encode())
            previous = checkpoint(archived(root, anchor), anchor, args.expected_sites)
            extends(state, previous)
            require(pin == anchor or len(rows) > len(previous["rows"]))
        publish(root, pin, raw, args.archive_reserve_mib, args.archive_max_points)
        # On retry the point may already exist but HEAD may still be missing.
        space = os.fstatvfs(root)
        require(
            space.f_frsize > 0 and (space.f_bavail - 2) * space.f_frsize >= args.archive_reserve_mib * 1024**2
        )
        name = ".head-" + secrets.token_hex(16)
        write_new(root, name, (pin + "\n").encode())
        require(0 <= (datetime.now(UTC) - started).total_seconds() <= args.max_age_seconds)
        os.replace(name, "HEAD", src_dir_fd=root, dst_dir_fd=root)
        os.fsync(root)
    finally:
        os.close(root)


def inspect(args):
    require(args.reserve_mib >= 0 and (not args.reserve_mib or args.export_dir))
    sites = read_sites(args.sites)
    pin = args.checkpoint_sha256
    selected = pin if args.historical_sha256 is None else args.historical_sha256
    root = os.open(args.archive_dir, DIRECTORY)
    try:
        private(root)
        fcntl.flock(root, fcntl.LOCK_SH | fcntl.LOCK_NB)
        require(read("HEAD", root, 65) == (pin + "\n").encode())
        raw = archived(root, pin)
        tip = checkpoint(raw, pin, sites)
        state = tip
        if selected != pin:
            raw = archived(root, selected)
            state = checkpoint(raw, selected, sites)
            extends(tip, state)
            require(len(tip["rows"]) > len(state["rows"]))
        history = history_digest(state["scope"], state["rows"])
        if args.export_dir is not None:
            target = os.open(args.export_dir, DIRECTORY)
            try:
                private(target)
                require(not os.path.samestat(os.fstat(root), os.fstat(target)))
                fcntl.flock(target, fcntl.LOCK_EX | fcntl.LOCK_NB)
                require(all(name == selected for name in os.listdir(target)))
                publish(target, selected, raw, args.reserve_mib)
            finally:
                os.close(target)
        return {
            "checkpoint_sha256": selected,
            "confirmed_history_sha256": history,
            "rows": len(state["rows"]),
            "markers": sum(row["source"]["marker"] for row in state["rows"]),
            "later_rows": len(tip["rows"]) - len(state["rows"]),
            "exported": args.export_dir is not None,
        }
    finally:
        os.close(root)


def main():
    parser = argparse.ArgumentParser(
        description="Inspect or export one pinned journal without S3 credentials"
    )
    parser.add_argument("--archive-dir", required=True, help="private monitor archive")
    parser.add_argument("--sites", required=True, help="pinned source and receiver profile")
    parser.add_argument("--checkpoint-sha256", required=True, help="independently trusted current HEAD")
    parser.add_argument("--historical-sha256", help="select a proven earlier journal prefix")
    parser.add_argument(
        "--reserve-mib", type=int, default=0, help="keep space available on the export volume"
    )
    parser.add_argument("--export-dir", help="private empty destination for this checkpoint")
    try:
        print(json.dumps(inspect(parser.parse_args())))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        print("Invalid or unavailable recovery archive.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
