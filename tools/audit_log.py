"""Collect or verify a local Cutie audit journal. Save checkpoints off-host."""
import argparse
from contextlib import ExitStack, closing, contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import sqlite3
import stat
import sys
import time
import tempfile

LIMIT = 65536
MAX_STREAMS = 16
MANIFEST_LIMIT = 1024 * 1024
GENESIS = bytes(32)
HYBRID = "X25519MLKEM768"
TLS_GROUPS = (HYBRID, "X25519", "secp256r1", "secp384r1")


def mac(key, previous, sequence, payload):
    return hmac.digest(key, b"cutie-audit-v1\0" + previous + sequence.to_bytes(8, "big") + payload, "sha256")


def checkpoint(sequence, digest):
    return f"{sequence}:{digest.hex()}"


def unique_fields(fields):
    result = dict(fields)
    if len(result) != len(fields):
        raise ValueError("repeated JSON field")
    return result


def fingerprint(value):
    encoded = json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).digest()


def request_id(event):
    ident = event.get("id")
    if not isinstance(ident, str) or not re.fullmatch(r"[0-9]{1,20}-[0-9]{1,10}-[0-9]{1,20}", ident):
        raise ValueError("invalid audit request ID")
    return ident


def scratch_index(stack, directory, limit_mib):
    # Only the disposable comparison index lives here. Never attach the storage DB.
    location = ""
    if directory is not None:
        private = stack.enter_context(tempfile.TemporaryDirectory(dir=directory, prefix="cutie-check-"))
        location = str(Path(private) / "index.db")
    db = stack.enter_context(closing(sqlite3.connect(location)))
    db.execute("PRAGMA cache_size=-2048")
    db.execute("PRAGMA mmap_size=0")
    # All changes are discarded together on error or close. Avoid a second copy.
    db.execute("PRAGMA journal_mode=OFF")
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    if limit_mib is not None:
        pages = limit_mib * 1024 * 1024 // page_size
        if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] != pages:
            raise ValueError("cannot apply index size limit")
    db.execute("BEGIN")
    return db, page_size


class Responses:
    """Index only request IDs and digests. Stream both input sources in any order."""
    def __init__(self, db):
        self.db = db
        self.duplicates = {"journal": 0, "server": 0}
        db.execute("""CREATE TABLE responses(
            id TEXT PRIMARY KEY, journal BLOB, server BLOB) WITHOUT ROWID""")

    def add(self, event, source):
        ident = request_id(event)
        if not isinstance(event.get("status"), int) or "request" not in event:
            raise ValueError("invalid response fields")
        digest = fingerprint(event)
        # The column names are internal constants, never taken from record data.
        cur = self.db.execute(f"""INSERT INTO responses(id, {source}) VALUES(?, ?)
            ON CONFLICT(id) DO UPDATE SET {source}=excluded.{source}
            WHERE responses.{source} IS NULL""", (ident, digest))
        if not cur.rowcount:
            self.duplicates[source] += 1

    def load_server(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("expected regular server log")
            while line := stream.readline(LIMIT + 2):
                if len(line) > LIMIT + 1 or not line.endswith(b"\n"):
                    raise ValueError("oversized or truncated server log line")
                if not line.lstrip().startswith(b"{"):
                    continue  # Plain-text service diagnostics share stderr.
                event = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
                if event.get("event") not in ("s3", "console"):
                    raise ValueError("unexpected server log event")
                self.add(event, "server")

    def summary(self):
        counts = self.db.execute("""SELECT count(*) FILTER (WHERE journal=server),
            count(*) FILTER (WHERE journal IS NULL), count(*) FILTER (WHERE server IS NULL),
            count(*) FILTER (WHERE journal<>server) FROM responses""").fetchone()
        examples = [row[0] for row in self.db.execute(
            "SELECT id FROM responses WHERE journal IS NOT server ORDER BY id LIMIT 10")]
        return dict(identical=counts[0], missing_from_journal=counts[1], missing_from_server=counts[2],
                    different=counts[3], duplicate_server=self.duplicates["server"],
                    duplicate_journal=self.duplicates["journal"], sample_ids=examples)


class Pairs:
    """Compare authenticated requests with their responses in a complete journal."""
    def __init__(self, db, responses):
        self.responses = responses
        self.db = db
        self.db.execute("CREATE TABLE pending(id TEXT PRIMARY KEY, digest BLOB NOT NULL) WITHOUT ROWID")
        self.tls_groups = dict.fromkeys((*TLS_GROUPS, "missing", "other"), 0)
        self.matched_successes = self.lifecycle_responses = self.inventory_responses = 0
        self.matched = self.unexpected = self.duplicates = self.changed = 0

    def observe(self, payload):
        event = json.loads(payload, object_pairs_hook=unique_fields)
        if not isinstance(event, dict) or event.get("event") not in ("s3_authenticated", "s3", "console", "audit_start"):
            raise ValueError("unexpected journal event")
        kind = event["event"]
        request = event.get("request")
        # Only known local jobs with both transport fields explicitly null
        # are exempt. Their request/response pairs still need to reconcile.
        internal = None
        if kind in ("s3_authenticated", "s3") and isinstance(request, dict):
            operation = request.get("operation")
            if operation in ("LifecycleAbortMultipartUpload", "InventoryDelivery"):
                actor = "inventory" if operation == "InventoryDelivery" else "lifecycle"
                if (request.get("actor") == actor and event.get("peer", False) is None
                        and event.get("tls_group", False) is None):
                    internal = actor
                else:
                    # An internal operation cannot prove an external TLS session,
                    # even if both records report the same transport metadata.
                    internal = "invalid"
        if kind in ("s3", "console"):
            if self.responses is not None:
                self.responses.add(event, "journal")
            # Do not turn arbitrary journal strings into output or unbounded labels.
            group = event.get("tls_group")
            if group not in TLS_GROUPS:
                group = "missing" if group is None else "other"
            if internal == "lifecycle":
                self.lifecycle_responses += 1
            elif internal == "inventory":
                self.inventory_responses += 1
            else:
                self.tls_groups[group] += 1
        if kind == "s3_authenticated":
            if not isinstance(event.get("request"), dict):
                raise ValueError("missing authenticated request details")
            params = (request_id(event), fingerprint((event["request"], event.get("tls_group"), internal)))
            if not self.db.execute("INSERT OR IGNORE INTO pending VALUES(?,?)", params).rowcount:
                self.duplicates += 1
                self.db.execute("UPDATE pending SET digest=?2 WHERE id=?1", params)
        elif kind == "s3" and event.get("request") is not None:
            ident = (request_id(event),)
            original = self.db.execute("SELECT digest FROM pending WHERE id=?", ident).fetchone()
            if original is None:
                self.unexpected += 1
                return
            self.db.execute("DELETE FROM pending WHERE id=?", ident)
            if internal == "invalid" or original[0] != fingerprint((event["request"], event.get("tls_group"), internal)):
                self.changed += 1
            else:
                self.matched += 1
                status = event.get("status")
                if not internal and isinstance(status, int) and 200 <= status < 300:
                    self.matched_successes += 1

    def summary(self):
        remaining = self.db.execute("SELECT count(*) FROM pending").fetchone()[0]
        return dict(matched=self.matched, missing_responses=remaining,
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


class Segments:
    """One writer, fresh segment names, no automatic removal or truncation."""

    def __init__(self, stack, prefix, limit_mib):
        self.prefix = prefix
        self.limit = limit_mib * 1024 * 1024
        self.number = 0
        self.directory = os.open(prefix.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, self.directory)
        self.active = stack.enter_context(ExitStack())

    def open_next(self):
        self.active.close()
        self.number += 1
        self.path = self.prefix.with_name(f"{self.prefix.name}.{self.number:08d}")
        stream = self.active.enter_context(private_file(
            self.path.name, append=True, exclusive=True, dir_fd=self.directory))
        # The directory entry must be durable before any receipt for this file.
        os.fsync(self.directory)
        return stream


def collect(path, stream, key, sequence, previous, acknowledge, segments=None):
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
                # 64 hex characters, separator and final newline. Never split an event.
                if segments and stream.tell() + len(payload) + 66 > segments.limit:
                    stream = segments.open_next()
                    sequence, previous = 0, GENESIS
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
                tip = checkpoint(sequence, previous)
                if segments:
                    tip = json.dumps(dict(journal=str(segments.path), checkpoint=tip))
                print(tip, flush=True)
        finally:
            path.unlink(missing_ok=True)


@contextmanager
def private_file(path, *, append=False, create=False, exclusive=False, dir_fd=None):
    flags = os.O_RDWR | os.O_APPEND if append else os.O_RDONLY
    if exclusive:
        flags |= os.O_CREAT | os.O_EXCL
    elif create:
        flags |= os.O_CREAT
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dir_fd)
    with os.fdopen(fd, "a+b" if append else "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("expected a private regular file")
        fcntl.flock(fd, (fcntl.LOCK_EX if append else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        stream.seek(0)
        yield stream


def read_key(path):
    with private_file(path) as stream:
        key = stream.read(33)
    if len(key) != 32 or not any(key):
        raise ValueError("invalid audit key")
    return key


def verify_manifest(path, expected, pairs):
    # Authenticate the operator's ordered inventory before opening any listed path.
    with private_file(path) as stream:
        data = stream.read(MANIFEST_LIMIT + 1)
    if (len(data) > MANIFEST_LIMIT or not re.fullmatch(r"[0-9a-f]{64}", expected)
            or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected)):
        raise ValueError("oversized manifest or untrusted manifest digest")
    entries = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    return verify_entries(entries, expected, pairs)


def verify_entries(entries, expected, pairs=None):
    if not isinstance(entries, list) or not entries:
        raise ValueError("expected a nonempty journal list")
    seen = set()
    total = 0
    for number, entry in enumerate(entries, 1):
        if (not isinstance(entry, dict) or set(entry) != {"journal", "key_file", "checkpoint"}
                or not all(isinstance(value, str) for value in entry.values())
                or not all(Path(entry[field]).is_absolute() for field in ("journal", "key_file"))):
            raise ValueError(f"invalid manifest entry {number}")
        tip = entry["checkpoint"]
        if not re.fullmatch(r"[1-9][0-9]{0,19}:[0-9a-f]{64}", tip) or tip in seen:
            raise ValueError(f"invalid or repeated checkpoint at entry {number}")
        seen.add(tip)
        key = read_key(entry["key_file"])
        with private_file(entry["journal"]) as stream:
            count, digest = verify(stream, key, None, pairs)
        if checkpoint(count, digest) != tip:
            raise ValueError(f"final checkpoint mismatch at entry {number}")
        total += count
    return dict(manifest_sha256=expected, journals=len(entries), records=total)


def resume_manifest(directory, name, expected):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    # Never take paths or checkpoints from an unconfirmed output.
    with private_file(name, dir_fd=directory) as stream:
        if stream.read(len(expected) + 1) != expected:
            raise ValueError("existing manifest does not match the independently verified segments")
        os.fsync(stream.fileno())
        os.fsync(directory)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not os.path.samestat(current, os.fstat(stream.fileno())):
            raise ValueError("manifest changed during recovery")
    return True


def rotation_segments(prefix, key_file, receipt_file, expected):
    """Use only caller-selected paths and an independently saved, ordered transcript."""
    digest = hashlib.sha256()
    segments = []
    size = 0
    sequence = 0
    with private_file(receipt_file) as stream:
        if stream.readline(7) != b"ready\n":
            raise ValueError("missing rotation readiness line")
        digest.update(b"ready\n")
        while line := stream.readline(LIMIT + 1):
            if len(line) > LIMIT or not line.endswith(b"\n"):
                raise ValueError("oversized or incomplete rotation receipt")
            digest.update(line)
            item = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
            if (not isinstance(item, dict) or set(item) != {"journal", "checkpoint"}
                    or not isinstance(item["checkpoint"], str)
                    or not re.fullmatch(r"[1-9][0-9]{0,19}:[0-9a-f]{64}", item["checkpoint"])):
                raise ValueError("invalid rotation receipt")
            if not segments or item["journal"] != segments[-1][0]:
                name = str(prefix.with_name(f"{prefix.name}.{len(segments) + 1:08d}"))
                if item["journal"] != name:
                    raise ValueError("unexpected journal name or order")
                size += len(name) + len(str(key_file)) + 66
                if size > MANIFEST_LIMIT:
                    raise ValueError("manifest exceeds 1 MiB")
                segments.append([name, str(key_file), None])
                sequence = 0
            sequence += 1
            if not item["checkpoint"].startswith(f"{sequence}:"):
                raise ValueError("rotation receipt out of sequence")
            segments[-1][2] = item["checkpoint"]
    if (not segments or not re.fullmatch(r"[0-9a-f]{64}", expected)
            or not hmac.compare_digest(digest.hexdigest(), expected)):
        raise ValueError("empty or untrusted rotation transcript")
    return segments


def create_manifest(path, segments, resume):
    entries = [dict(journal=journal, key_file=key, checkpoint=tip)
               for journal, key, tip in segments]
    data = (json.dumps(entries, indent=2) + "\n").encode()
    if len(data) > MANIFEST_LIMIT:
        raise ValueError("manifest exceeds 1 MiB")
    # Never derive trusted checkpoints from the files being inventoried.
    summary = verify_entries(entries, hashlib.sha256(data).hexdigest())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        restored = resume and resume_manifest(directory, path.name, data)
        if not restored:
            # Publish the complete file once, without replacing an existing name.
            with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".cutie-manifest-") as temp:
                temp.write(data)
                temp.flush()
                os.fsync(temp.fileno())
                os.link(temp.name, path.name, dst_dir_fd=directory)
            os.fsync(directory)
        if resume:
            summary["reused_existing"] = restored
    finally:
        os.close(directory)
    print(json.dumps(summary))


def reconcile(args):
    with ExitStack() as stack:
        db, page_size = scratch_index(stack, args.work_dir, args.max_index_mib)
        responses = Responses(db) if args.server_log or args.manifest or args.require_hybrid else None
        pairs = Pairs(db, responses)
        if args.manifest:
            source = verify_manifest(args.manifest, args.manifest_sha256, pairs)
        else:
            key = read_key(args.key_file)
            with private_file(args.journal) as stream:
                sequence, previous = verify(stream, key, args.anchor, pairs)
            if not sequence:
                raise ValueError("empty journal")
            source = dict(checkpoint=checkpoint(sequence, previous))
            if args.require_hybrid and source["checkpoint"] != args.anchor:
                raise ValueError("hybrid check requires the final checkpoint")
        summary = pairs.summary()
        if args.manifest or args.require_hybrid:
            summary["duplicate_responses"] = responses.duplicates["journal"]
        failed = any(value for field, value in summary.items() if field != "matched")
        if args.server_log:
            for path in args.server_log:
                responses.load_server(path)
            comparison = responses.summary()
            summary["responses"] = comparison
            failed |= any(value for field, value in comparison.items() if field != "identical")
        summary["lifecycle_responses"] = pairs.lifecycle_responses
        summary["inventory_responses"] = pairs.inventory_responses
        summary["tls_groups"] = pairs.tls_groups
        summary["matched_successes"] = pairs.matched_successes
        if args.require_hybrid:
            summary["hybrid_passed"] = (not failed and pairs.matched_successes > 0
                                        and sum(pairs.tls_groups.values()) == pairs.tls_groups[HYBRID])
        summary["index_bytes"] = db.execute("PRAGMA page_count").fetchone()[0] * page_size
        print(json.dumps(dict(**source, **summary)))
        if failed:
            raise ValueError("unpaired or inconsistent audit records")
        if args.require_hybrid and not summary["hybrid_passed"]:
            raise ValueError("expected a matched S3 success and only X25519MLKEM768 responses")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path, nargs="?")
    parser.add_argument("--create-manifest", type=Path, help="write a new inventory of closed journals")
    parser.add_argument("--resume", action="store_true",
                        help="retry manifest creation, accepting only an exact verified existing file")
    parser.add_argument("--segment", nargs=3, action="append", metavar=("JOURNAL", "KEY_FILE", "CHECKPOINT"),
                        help="repeat in collection order with independently saved final checkpoints")
    parser.add_argument("--manifest", type=Path, help="ordered list of closed journals for reconciliation")
    parser.add_argument("--manifest-sha256", help="trusted SHA-256 of the exact manifest bytes")
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--anchor", help="previous trusted sequence:tag")
    parser.add_argument("--socket", type=Path, help="collect after verification (default: verify only)")
    parser.add_argument("--rotation-log", type=Path, help="externally saved output of a stopped rotating collector")
    parser.add_argument("--rotation-sha256", help="trusted SHA-256 of that exact rotation log")
    parser.add_argument("--rotate-mib", type=int,
                        help="collect into new numbered journal files under an absolute prefix, never prune")
    parser.add_argument("--ack", action="store_true", help="use stream receipts after fsync")
    parser.add_argument("--reconcile", action="store_true", help="verify request and response pairs")
    parser.add_argument("--require-hybrid", action="store_true",
                        help="require a matched S3 success and X25519MLKEM768 on all journal responses")
    parser.add_argument("--server-log", type=Path, action="append",
                        help="compare against raw service stderr, repeat for rotated files")
    parser.add_argument("--work-dir", type=Path, help="parent directory for a private reconciliation index")
    parser.add_argument("--max-index-mib", type=int, help="limit the SQLite comparison index in MiB")
    args = parser.parse_args()
    os.umask(0o077)
    if args.rotate_mib is not None:
        if (not args.socket or not args.socket.is_absolute() or not args.ack or args.anchor is not None
                or not args.journal or not args.journal.is_absolute() or not args.journal.name
                or not 1 <= args.rotate_mib <= 1048576):
            parser.error("--rotate-mib needs 1..1048576, absolute prefix and socket, --ack and no --anchor")
    if args.require_hybrid and (not args.reconcile or not (args.manifest or args.anchor)):
        parser.error("--require-hybrid needs --reconcile and a final --anchor or trusted manifest")
    if args.rotation_log is not None or args.rotation_sha256 is not None:
        if (not args.create_manifest or not args.rotation_log or not args.rotation_sha256 or args.segment
                or not args.journal or not args.journal.is_absolute() or not args.journal.name
                or not args.key_file or not args.key_file.is_absolute() or args.anchor is not None
                or args.socket or args.ack or args.manifest or args.manifest_sha256 is not None
                or args.reconcile or args.server_log or args.work_dir or args.max_index_mib is not None):
            parser.error("rotation manifest needs an absolute prefix, absolute key file and trusted rotation log")
        segments = rotation_segments(args.journal, args.key_file, args.rotation_log, args.rotation_sha256)
        return create_manifest(args.create_manifest, segments, args.resume)
    if args.create_manifest or args.segment or args.resume:
        if not args.create_manifest or not args.segment:
            parser.error("--create-manifest and --segment must be used together")
        if (args.journal or args.key_file or args.anchor is not None or args.socket or args.ack
                or args.manifest or args.manifest_sha256 is not None or args.reconcile
                or args.server_log or args.work_dir or args.max_index_mib is not None):
            parser.error("manifest creation cannot be combined with collection or reconciliation")
        return create_manifest(args.create_manifest, args.segment, args.resume)
    if args.manifest:
        if not args.reconcile or not args.manifest_sha256 or args.journal or args.key_file or args.anchor is not None:
            parser.error("--manifest requires --manifest-sha256 and --reconcile without single journal arguments")
    elif args.manifest_sha256 is not None or not args.journal or not args.key_file:
        parser.error("supply a journal and --key-file or use --manifest with --manifest-sha256")
    if (args.work_dir is not None or args.max_index_mib is not None) and not args.reconcile:
        parser.error("work directory and index limit require --reconcile")
    if args.max_index_mib is not None and not 1 <= args.max_index_mib <= 1048576:
        parser.error("--max-index-mib must be between 1 and 1048576")
    if args.server_log and not args.reconcile:
        parser.error("--server-log requires --reconcile")
    if args.ack and not args.socket:
        parser.error("--ack requires --socket")
    if args.reconcile and args.socket:
        parser.error("--reconcile requires a stopped journal or copy")
    if args.reconcile:
        return reconcile(args)
    key = read_key(args.key_file)
    if args.rotate_mib is not None:
        with ExitStack() as stack:
            segments = Segments(stack, args.journal, args.rotate_mib)
            return collect(args.socket, segments.open_next(), key, 0, GENESIS, True, segments)
    with private_file(args.journal, append=bool(args.socket), create=args.socket and not args.anchor) as stream:
        sequence, previous = verify(stream, key, args.anchor)
        if args.socket:
            if args.ack:
                directory = os.open(args.journal.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            collect(args.socket, stream, key, sequence, previous, args.ack)
        elif sequence:
            print(checkpoint(sequence, previous))
        else:
            raise ValueError("empty journal")


if __name__ == "__main__":
    try:
        main()
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", None) == getattr(sqlite3, "SQLITE_FULL", 13) or "database or disk is full" in str(exc):
            sys.exit("audit index full: check --max-index-mib and temporary disk space")
        sys.exit(str(exc))
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(str(exc))
