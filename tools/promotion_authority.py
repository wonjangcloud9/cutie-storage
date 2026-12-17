"""Independent cold promotion witness. Only accept operator-pinned arguments."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from audit_log import private_file
from standby import PARTIAL, archive_root, check_chain, digest, require, sync_dir, transfer_key
from writer_guard import encode, exclusive, name

ED25519_DER = bytes.fromhex("302a300506032b6570032100")


def execute(command, data=b""):
    require(Path(command[0]).is_absolute(), "absolute executable required")
    return subprocess.run(
        command,
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
        timeout=15,
        check=True,
    ).stdout


def public_key(args):
    with private_file(args.signing_key) as key:
        meta = os.fstat(key.fileno())
        require(meta.st_uid == os.geteuid() and meta.st_nlink == 1, "private signing key required")
        der = execute(
            [args.openssl, "pkey", "-in", args.signing_key, "-passin", "pass:", "-pubout", "-outform", "DER"]
        )
    require(len(der) == 44 and der[:-32] == ED25519_DER, "expected Ed25519")
    return der[-32:].hex()


def state(stream, writer, generation, public, snapshot_generation=0, snapshot_sha256=None):
    require(type(generation) is int and 0 < generation < 2**64, "invalid epoch")
    require(type(snapshot_generation) is int and 0 <= snapshot_generation < 2**64, "invalid generation")
    digest(public)
    if snapshot_generation:
        digest(snapshot_sha256)
    else:
        require(snapshot_sha256 is None, "unexpected snapshot")
    return dict(
        stream=name(stream),
        writer=name(writer),
        generation=generation,
        public=public,
        snapshot_generation=snapshot_generation,
        snapshot_sha256=snapshot_sha256,
    )


def append(fd, current, previous=None, challenge=None, proof=None):
    # Never replace an existing grant. A torn final record blocks new grants.
    record = dict(state=current, prior_sha256=previous, challenge=challenge, proof=proof)
    filename = f"{current['generation']:020d}.json"
    raw = encode(record)
    write_once(fd, filename, raw)
    return hashlib.sha256(raw).hexdigest()


def write_once(fd, filename, raw):
    with private_file(filename, dir_fd=fd, append=True, exclusive=True) as handle:
        require(handle.write(raw) == len(raw), "short receipt write")
        handle.flush()
        os.fsync(handle.fileno())
    os.fsync(fd)


def wire(fields):
    return (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode()


def verify_receipt(openssl, public, raw, signature):
    with tempfile.TemporaryDirectory() as folder:
        key, message, proof = [Path(folder) / name for name in ("key", "message", "proof")]
        key.write_bytes(ED25519_DER + digest(public))
        message.write_bytes(raw)
        proof.write_bytes(signature)
        execute(
            [
                openssl,
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                key,
                "-keyform",
                "DER",
                "-in",
                message,
                "-sigfile",
                proof,
            ]
        )


def read_state(fd, openssl):
    old = head = None
    for filename in sorted(os.listdir(fd)):
        with private_file(filename, dir_fd=fd) as handle:
            require(os.fstat(handle.fileno()).st_nlink == 1, "linked ledger")
            raw = handle.read(2049)
        record = json.loads(raw)
        current = state(**record["state"])
        require(
            len(raw) <= 2048
            and raw == encode(record)
            and set(record) == {"state", "prior_sha256", "challenge", "proof"}
            and record["prior_sha256"] == head
            and filename == f"{current['generation']:020d}.json",
            "invalid ledger",
        )
        if old is None:
            require(
                current["snapshot_generation"] == 0
                and record["challenge"] is None
                and record["proof"] is None,
                "missing initial ledger",
            )
        else:
            transition(old, current)
            proof = record["proof"]
            require(len(proof) == 128 and bytes.fromhex(proof).hex() == proof, "invalid receipt")
            expected = challenge(old, current, record["challenge"]["nonce"])
            require(wire(record["challenge"]) == wire(expected), "unexpected receipt")
            if openssl:
                verify_receipt(openssl, current["public"], wire(expected), bytes.fromhex(proof))
        head = hashlib.sha256(raw).hexdigest()
        old = current
    require(old is not None, "empty ledger")
    return old, head


def transition(old, new):
    require(
        new["public"] == old["public"]
        and old["stream"] == new["stream"]
        and old["writer"] != new["writer"]
        and old["generation"] + 1 == new["generation"]
        and old["snapshot_generation"] < new["snapshot_generation"],
        "stale or unexpected handoff",
    )


def challenge(old, new, nonce):
    digest(nonce)
    return dict(
        protocol="cutie-promotion-v1",
        nonce=nonce,
        stream=new["stream"],
        previous_writer=old["writer"],
        writer=new["writer"],
        writer_generation=new["generation"],
        snapshot_generation=new["snapshot_generation"],
        snapshot_sha256=new["snapshot_sha256"],
    )


def publish_pair(fd, mirror, current, previous=None, challenge=None, proof=None):
    # Never roll back the first append on error. A mismatch blocks the next grant.
    head = append(fd, current, previous, challenge, proof)
    require(append(mirror, current, previous, challenge, proof) == head, "receipt mismatch")
    # Read back the exact bytes durably written before exposing a signature.
    filename = f"{current['generation']:020d}.json"
    for directory in (fd, mirror):
        with private_file(filename, dir_fd=directory) as handle:
            require(hashlib.sha256(handle.read(2049)).hexdigest() == head, "unreadable receipt")


def check_drill(args, key, stream):
    if args.require_drill is None:
        return
    from recovery_drill import evaluate

    capture, proof, age, tested, elapsed = args.require_drill
    limits = argparse.Namespace(
        generation=args.generation,
        sha256=args.sha256,
        capture_file=Path(capture),
        drill_file=Path(proof),
        max_point_age=int(age),
        max_drill_age=int(tested),
        max_restore=int(elapsed),
    )
    require(
        limits.capture_file.is_absolute() and limits.drill_file.is_absolute(),
        "absolute evidence paths required",
    )
    require(not evaluate(limits, key, stream)["alarms"], "restore evidence outside limits")


def authorize(args, fd, mirror, old, head):
    require(head == args.prior_sha256, "unexpected ledger head")
    raw = sys.stdin.buffer.read(1025)
    new = state(
        args.stream, args.writer, args.writer_generation, public_key(args), args.generation, args.sha256
    )
    transition(old, new)
    expected = challenge(old, new, json.loads(raw)["nonce"])
    require(raw == wire(expected), "unexpected challenge")
    root = archive_root(args.root)
    with private_file(root / ".lock"):
        require(not os.path.lexists(root / PARTIAL), "pending transfer blocks promotion")
        key = transfer_key(args.key_file)
        stream = hashlib.sha256(args.stream.encode()).digest()
        count, latest, seen, _ = check_chain(root, key, stream, scrub=True)
        check_drill(args, key, stream)
        require(count == args.generation and latest.hex() == args.sha256, "not the verified tip")
        if old["snapshot_generation"]:
            require(seen.get(digest(old["snapshot_sha256"])) == old["snapshot_generation"], "fork")
        require(
            args.fence_check
            and execute(args.fence_check, raw)
            == b"FENCED " + hashlib.sha256(raw).hexdigest().encode() + b"\n",
            "fencing unconfirmed",
        )
        # Ed25519 needs a seekable input. No private material goes into this file.
        with tempfile.TemporaryDirectory() as folder:
            request = Path(folder) / "challenge"
            request.write_bytes(raw)
            proof = execute(
                [
                    args.openssl,
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    args.signing_key,
                    "-passin",
                    "pass:",
                    "-in",
                    request,
                ]
            )
        require(len(proof) == 64, "invalid signature length")
        verify_receipt(args.openssl, new["public"], raw, proof)
        # Fencing may have taken the evidence beyond its allowed age.
        check_drill(args, key, stream)
        # Lost replies consume the epoch too. Never automatically reissue a proof.
        publish_pair(fd, mirror, new, head, expected, proof.hex())
        sys.stdout.buffer.write(proof)
        sys.stdout.buffer.flush()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    init = modes.add_parser("init")
    issue = modes.add_parser("authorize")
    status = modes.add_parser("status")
    verify = modes.add_parser("verify")
    copy = modes.add_parser("copy-ledger", help="verify a pinned ledger and copy to a new private directory")
    for mode in (verify, copy):
        mode.add_argument("--public-key-hex", required=True)
        mode.add_argument("--ledger-sha256", required=True)
        mode.add_argument("--openssl", type=Path, required=True)
    for mode in (init, issue, verify, copy):
        mode.add_argument("--mirror", type=Path, required=mode is not verify)
    for mode in (init, issue, status, verify, copy):
        mode.add_argument("--ledger", type=Path, required=True)
    for mode in (init, issue):
        mode.add_argument("--stream", type=name, required=True)
        mode.add_argument("--writer", type=name, required=True)
        mode.add_argument("--writer-generation", type=int, required=True)
        mode.add_argument("--signing-key", type=Path, required=True)
        mode.add_argument("--openssl", type=Path, required=True)
    issue.add_argument("--prior-sha256", required=True)
    issue.add_argument("--root", type=Path, required=True)
    issue.add_argument("--key-file", type=Path, required=True)
    issue.add_argument("--generation", type=int, required=True)
    issue.add_argument("--sha256", required=True)
    issue.add_argument(
        "--require-drill", nargs=5, metavar=("CAPTURE", "RESTORE", "POINT_S", "DRILL_S", "RESTORE_S")
    )
    issue.add_argument("--fence-check", nargs=argparse.REMAINDER, required=True)
    args = parser.parse_args()
    require(args.ledger.is_absolute(), "absolute ledger required")
    mirror_path = getattr(args, "mirror", None)
    if mirror_path is not None:
        require(mirror_path.is_absolute(), "absolute mirror path required")
        left, right = args.ledger.resolve(), mirror_path.resolve()
        require(not left.is_relative_to(right) and not right.is_relative_to(left), "overlapping ledgers")
    if args.action == "init":
        initial = state(args.stream, args.writer, args.writer_generation, public_key(args))
        for path in (args.ledger, mirror_path):
            path.mkdir(mode=0o700)
            sync_dir(path.parent)
    with ExitStack() as stack:
        fd = stack.enter_context(exclusive(archive_root(args.ledger)))
        if args.action == "init":
            mirror = stack.enter_context(exclusive(archive_root(mirror_path)))
            publish_pair(fd, mirror, initial)
        old, head = read_state(fd, getattr(args, "openssl", None))
        if args.action in ("verify", "copy-ledger"):
            require(old["public"] == args.public_key_hex and head == args.ledger_sha256, "wrong receipt")
        if args.action == "copy-ledger":
            mirror_path.mkdir(mode=0o700)
            sync_dir(mirror_path.parent)
        if mirror_path is not None and args.action != "init":
            mirror = stack.enter_context(exclusive(archive_root(mirror_path)))
            require(not os.path.samestat(os.fstat(fd), os.fstat(mirror)), "same ledger")
            if args.action == "copy-ledger":
                for filename in sorted(os.listdir(fd)):
                    with private_file(filename, dir_fd=fd) as handle:
                        write_once(mirror, filename, handle.read(2049))
            require(read_state(mirror, args.openssl) == (old, head), "ledger disagreement")
        if args.action == "authorize":
            authorize(args, fd, mirror, old, head)
        else:
            print(json.dumps(dict(old, ledger_sha256=head), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit("promotion refused")
