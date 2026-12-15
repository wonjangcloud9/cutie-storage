"""Collect or verify a local Cutie audit journal. Save checkpoints off-host."""
import argparse
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import stat
import sys
import time

LIMIT = 65536
MAX_STREAMS = 16
GENESIS = bytes(32)


def mac(key, previous, sequence, payload):
    return hmac.digest(key, b"cutie-audit-v1\0" + previous + sequence.to_bytes(8, "big") + payload, "sha256")


def checkpoint(sequence, digest):
    return f"{sequence}:{digest.hex()}"


class Pairs:
    """Compare authenticated requests with their responses in a complete journal."""
    def __init__(self):
        self.pending = {}
        self.matched = self.unexpected = self.duplicates = self.changed = 0

    def observe(self, payload):
        event = json.loads(payload)
        kind = event["event"]
        if kind == "s3_authenticated":
            if event["id"] in self.pending:
                self.duplicates += 1
            self.pending[event["id"]] = event["request"]
        elif kind == "s3" and event.get("request") is not None:
            original = self.pending.pop(event["id"], None)
            if original is None:
                self.unexpected += 1
            elif original != event["request"]:
                self.changed += 1
            else:
                self.matched += 1

    def summary(self):
        return dict(matched=self.matched, missing_responses=len(self.pending),
                    missing_requests=self.unexpected, duplicate_requests=self.duplicates,
                    mismatched_requests=self.changed)


def verify(stream, key, anchor, pairs=None):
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
        if pairs is not None:
            pairs.observe(payload[:-1])
        matched |= anchor == checkpoint(sequence, previous)
    if not matched:
        raise ValueError("trusted checkpoint missing or mismatched")
    return sequence, previous


def messages(sock, acknowledge, stopped):
    if not acknowledge:
        while not stopped():
            try:
                payload = sock.recv(LIMIT + 1)
            except socket.timeout:
                continue
            yield payload, None
        return

    # Multiplex incomplete frames, but keep a single ordered writer for the HMAC chain.
    sock.setblocking(False)
    pending = {}
    with selectors.DefaultSelector() as selector:
        selector.register(sock, selectors.EVENT_READ)
        try:
            while not stopped():
                for key, _ in selector.select(0.1):
                    conn = key.fileobj
                    if conn is sock:
                        try:
                            peer, _ = sock.accept()
                        except (BlockingIOError, ConnectionAbortedError):
                            continue
                        if len(pending) >= MAX_STREAMS:
                            peer.close()
                            continue
                        peer.setblocking(False)
                        pending[peer] = (time.monotonic() + 1, bytearray())
                        selector.register(peer, selectors.EVENT_READ)
                        continue
                    deadline, data = pending[conn]
                    try:
                        chunk = conn.recv(LIMIT + 1 - len(data))
                    except BlockingIOError:
                        continue
                    except ConnectionError:
                        data.clear()
                        chunk = b""
                    data.extend(chunk)
                    if chunk and len(data) <= LIMIT:
                        continue
                    selector.unregister(conn)
                    del pending[conn]
                    with conn:
                        if not chunk and data and time.monotonic() < deadline:
                            yield bytes(data), conn
                now = time.monotonic()
                for conn, (deadline, _) in list(pending.items()):
                    if now >= deadline:
                        selector.unregister(conn)
                        del pending[conn]
                        conn.close()
        finally:
            for conn in pending:
                conn.close()


def valid_event(payload):
    if len(payload) > LIMIT or b"\n" in payload or b"\r" in payload:
        return False
    try:
        event = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(event, dict):
        return False
    kind = event.get("event")
    if kind == "audit_start":
        return True
    return kind in ("s3_authenticated", "s3", "console") and isinstance(event.get("id"), str)


def collect(path, stream, key, sequence, previous, acknowledge):
    if not path.is_absolute():
        raise ValueError("absolute socket path required")
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    protocol = socket.SOCK_STREAM if acknowledge else socket.SOCK_DGRAM
    with socket.socket(socket.AF_UNIX, protocol) as sock:
        sock.bind(str(path))
        try:
            path.chmod(0o660)
            if acknowledge:
                sock.listen(MAX_STREAMS)
            sock.settimeout(0.25)
            print("ready", flush=True)
            for payload, conn in messages(sock, acknowledge, lambda: stopping):
                if not valid_event(payload):
                    print("invalid audit event discarded", file=sys.stderr)
                    continue
                sequence += 1
                previous = mac(key, previous, sequence, payload)
                line = previous.hex().encode() + b" " + payload + b"\n"
                if stream.write(line) != len(line):
                    raise OSError("incomplete record")
                stream.flush()
                os.fsync(stream.fileno())
                if conn is not None:
                    try:
                        conn.sendall(hashlib.sha256(payload).digest())
                    except OSError:
                        print(f"receipt delivery failed at record {sequence}", file=sys.stderr)
                print(checkpoint(sequence, previous), flush=True)
        finally:
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--anchor", help="previous trusted sequence:tag")
    parser.add_argument("--socket", type=Path, help="collect after verification (default: verify only)")
    parser.add_argument("--ack", action="store_true", help="use stream receipts after fsync")
    parser.add_argument("--reconcile", action="store_true", help="verify request and response pairs")
    args = parser.parse_args()
    if args.ack and not args.socket:
        parser.error("--ack requires --socket")
    if args.reconcile and args.socket:
        parser.error("--reconcile requires a stopped journal or copy")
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
        pairs = Pairs() if args.reconcile else None
        sequence, previous = verify(stream, key, args.anchor, pairs)
        if args.socket:
            if args.ack:
                directory = os.open(args.journal.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            collect(args.socket, stream, key, sequence, previous, args.ack)
        elif sequence:
            if pairs is None:
                print(checkpoint(sequence, previous))
            else:
                summary = pairs.summary()
                print(json.dumps(dict(checkpoint=checkpoint(sequence, previous), **summary)))
                if any(value for key, value in summary.items() if key != "matched"):
                    raise ValueError("unpaired or inconsistent audit records")
        else:
            raise ValueError("empty journal")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
