"""Collect or verify a local Cutie audit journal. Save checkpoints off-host."""
import argparse
import fcntl
import hmac
import json
import os
from pathlib import Path
import signal
import socket
import stat
import sys

LIMIT = 65536
GENESIS = bytes(32)


def mac(key, previous, sequence, payload):
    return hmac.digest(key, b"cutie-audit-v1\0" + previous + sequence.to_bytes(8, "big") + payload, "sha256")


def checkpoint(sequence, digest):
    return f"{sequence}:{digest.hex()}"


def verify(stream, key, anchor):
    sequence, previous = 0, GENESIS
    matched = anchor is None
    while line := stream.readline(LIMIT + 66):
        sequence += 1
        tag, sep, payload = line.partition(b" ")
        if not sep or not line.endswith(b"\n") or len(payload) > LIMIT + 1:
            raise ValueError(f"invalid record {sequence}")
        previous = mac(key, previous, sequence, payload[:-1])
        if not hmac.compare_digest(tag, previous.hex().encode()):
            raise ValueError(f"authentication failed at record {sequence}")
        matched |= anchor == checkpoint(sequence, previous)
    if not matched:
        raise ValueError("trusted checkpoint missing or mismatched")
    return sequence, previous


def collect(path, stream, key, sequence, previous):
    if not path.is_absolute():
        raise ValueError("absolute socket path required")
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.bind(str(path))
        try:
            path.chmod(0o660)
            sock.settimeout(0.25)
            print("ready", flush=True)
            while not stopping:
                try:
                    payload = sock.recv(LIMIT + 1)
                except socket.timeout:
                    continue
                if len(payload) > LIMIT or b"\n" in payload or b"\r" in payload:
                    raise ValueError("invalid datagram")
                event = json.loads(payload)
                if not isinstance(event, dict) or event.get("event") not in (
                        "audit_start", "s3_authenticated", "s3", "console"):
                    raise ValueError("invalid event")
                sequence += 1
                previous = mac(key, previous, sequence, payload)
                line = previous.hex().encode() + b" " + payload + b"\n"
                if stream.write(line) != len(line):
                    raise OSError("incomplete record")
                stream.flush()
                os.fsync(stream.fileno())
                print(checkpoint(sequence, previous), flush=True)
        finally:
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--anchor", help="previous trusted sequence:tag")
    parser.add_argument("--socket", type=Path, help="collect after verification (default: verify only)")
    args = parser.parse_args()
    os.umask(0o077)
    info = args.key_file.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size != 32:
        raise ValueError("expected private regular 32-byte key file")
    key = args.key_file.read_bytes()
    if len(key) != 32 or not any(key):
        raise ValueError("invalid audit key")
    flags = os.O_RDWR | os.O_APPEND if args.socket else os.O_RDONLY
    if args.socket and not args.anchor:
        flags |= os.O_CREAT
    fd = os.open(args.journal, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a+b" if args.socket else "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("journal must be a private regular file")
        fcntl.flock(fd, (fcntl.LOCK_EX if args.socket else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        stream.seek(0)
        sequence, previous = verify(stream, key, args.anchor)
        if args.socket:
            collect(args.socket, stream, key, sequence, previous)
        elif sequence:
            print(checkpoint(sequence, previous))
        else:
            raise ValueError("empty journal")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
