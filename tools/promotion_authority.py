"""Independent cold promotion witness. Only accept operator-pinned arguments."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from audit_log import private_file
from standby import archive_root, check_chain, digest, require, sync_dir, transfer_key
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
    with private_file(filename, dir_fd=fd, append=True, exclusive=True) as handle:
        handle.write(encode(record))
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


def authorize(args, fd, old, head):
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
        count, latest, seen, _ = check_chain(
            root, transfer_key(args.key_file), hashlib.sha256(args.stream.encode()).digest(), scrub=True
        )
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
        # Lost replies consume the epoch too. Never automatically reissue a proof.
        append(fd, new, head, expected, proof.hex())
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
    verify.add_argument("--public-key-hex", required=True)
    verify.add_argument("--ledger-sha256", required=True)
    verify.add_argument("--openssl", type=Path, required=True)
    for mode in (init, issue, status, verify):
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
    issue.add_argument("--fence-check", nargs=argparse.REMAINDER, required=True)
    args = parser.parse_args()
    require(args.ledger.is_absolute(), "absolute ledger required")
    if args.action == "init":
        initial = state(args.stream, args.writer, args.writer_generation, public_key(args))
        args.ledger.mkdir(mode=0o700)
        sync_dir(args.ledger.parent)
    with exclusive(archive_root(args.ledger)) as fd:
        if args.action == "init":
            append(fd, initial)
        old, head = read_state(fd, getattr(args, "openssl", None))
        if args.action == "verify":
            require(old["public"] == args.public_key_hex and head == args.ledger_sha256, "wrong receipt")
        if args.action == "authorize":
            authorize(args, fd, old, head)
        else:
            print(json.dumps(dict(old, ledger_sha256=head), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit("promotion refused")
