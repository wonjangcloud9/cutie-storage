"""Transfer, verify and restore encrypted snapshot generations. Never start a server."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile

from audit_log import private_file


# Format, stream hash, generation, byte length, previous DB hash, this DB hash.
HEADER = struct.Struct(">8s32sQQ32s32s")
MAGIC = b"CUTIEDR1"
DELTA = b"CUTIEDD1"
RESUME = b"CUTIERS1"
RECORD_SIZE = HEADER.size + 32
CHECKPOINT = struct.Struct(f">8s{RECORD_SIZE}sQQ32s")
PARTIAL = ".incoming-resume"
RECEIPT_MAGIC = b"CUTIERP1"
RECEIPT = struct.Struct(">8s32s32sQ32sB")
DELTA_BLOCK = 64 * 1024
ZERO = bytes(32)
BLOCK = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    require(re.fullmatch("[0-9a-f]{64}", value), "expected lowercase SHA256")
    return bytes.fromhex(value)


def check_remaining(directory, reserve_mib):
    if reserve_mib:
        require(available_bytes(directory) >= reserve_mib * BLOCK, "recovery reserve exhausted")


def copy(source, target, size, expected, *, reserve_mib=None, actual=None):
    if actual is None:
        actual = hashlib.sha256()
    while size:
        chunk = source.read(min(size, BLOCK))
        require(chunk, "short snapshot")
        actual.update(chunk)
        target.write(chunk)
        if reserve_mib:
            check_remaining(target.name, reserve_mib)
        size -= len(chunk)
    require(not source.read(1), "unexpected trailing data")
    require(actual.digest() == expected, "snapshot digest mismatch")


def delta(source, target, base, size, previous, expected, *, encode, reserve_mib=None, offset=0, actual=None):
    """One tag per aligned block. A reuse tag never names a path or offset."""
    require(hashlib.file_digest(base, "sha256").digest() == previous, "base digest mismatch")
    base.seek(offset)
    if actual is None:
        actual = hashlib.sha256()
    while size:
        length = min(size, DELTA_BLOCK)
        old = base.read(length)
        if encode:
            block = source.read(length)
            require(len(block) == length, "short snapshot")
            if block == old:
                target.write(b"\x00")
            else:
                target.write(b"\x01")
                target.write(block)
        else:
            tag = source.read(1)
            require(tag in (b"\x00", b"\x01"), "invalid delta block")
            block = old if tag == b"\x00" else source.read(length)
            require(len(block) == length, "missing base or literal block")
            require(tag == b"\x00" or block != old, "redundant literal")
            target.write(block)
        actual.update(block)
        size -= length
        if reserve_mib and size % BLOCK < DELTA_BLOCK:
            check_remaining(target.name, reserve_mib)
    require(not source.read(1), "unexpected trailing data")
    require(actual.digest() == expected, "reconstructed snapshot digest mismatch")


def prefix_hash(file, length):
    actual = hashlib.sha256()
    file.seek(0)
    while length:
        chunk = file.read(min(length, BLOCK))
        require(chunk, "short resume prefix")
        actual.update(chunk)
        length -= len(chunk)
    return actual


def unpack_checkpoint(token, key):
    require(len(token) == CHECKPOINT.size + 32, "wrong resume token length")
    payload, mac = token[:-32], token[-32:]
    require(hmac.compare_digest(mac, hmac.digest(key, payload, "sha256")), "invalid resume authentication")
    marker, record, received, offset, prefix = CHECKPOINT.unpack(payload)
    require(marker == RESUME and offset <= received and offset % DELTA_BLOCK == 0, "invalid resume checkpoint")
    return record, received, offset, prefix


def partial_manifest(folder):
    require(archive_root(folder) == folder, "invalid partial path")
    require(set(os.listdir(folder)) == {"cutie.db", "cutie.snapshot"}, "unexpected partial files")
    with private_file(folder / "cutie.snapshot") as file:
        require(os.fstat(file.fileno()).st_nlink == 1, "linked partial manifest")
        return file.read(RECORD_SIZE + 1)


def partial_size(file, size):
    info = os.fstat(file.fileno())
    require(info.st_nlink == 1 and info.st_uid == os.geteuid(), "unsafe partial snapshot")
    require(info.st_size <= size, "oversized partial snapshot")
    return info.st_size


def resume_info(args, key, stream):
    root = archive_root(args.root)
    folder = root / PARTIAL
    with private_file(root / ".lock", append=True):
        record = partial_manifest(folder)
        generation, size, previous, expected, magic = parse(record, key, stream)
        count, parent, seen, _ = check_chain(root, key, stream)
        require(generation == count + 1 and previous == parent and expected not in seen, "stale checkpoint")
        with private_file(folder / "cutie.db") as file:
            received = partial_size(file, size)
            offset = received - received % DELTA_BLOCK if args.offset is None else args.offset
            require(0 <= offset <= received and offset % DELTA_BLOCK == 0, "invalid resume offset")
            prefix = prefix_hash(file, offset).digest()
        payload = CHECKPOINT.pack(RESUME, record, received, offset, prefix)
        token = payload + hmac.digest(key, payload, "sha256")
    print(json.dumps(dict(generation=generation, snapshot_sha256=expected.hex(), delta=magic == DELTA,
                          resume_offset=offset, resume_token=token.hex())))


def receipt(args, key, stream):
    """Attest the scrubbed tip for a caller-supplied, single-use challenge."""
    nonce = digest(args.challenge)
    require(nonce != ZERO, "empty receipt challenge")
    root = archive_root(args.root)
    with private_file(root / ".lock"):
        count, latest, _, _ = check_chain(root, key, stream, scrub=True)
        pending = int(os.path.lexists(root / PARTIAL))
        payload = RECEIPT.pack(RECEIPT_MAGIC, stream, nonce, count, latest, pending)
        sys.stdout.buffer.write(payload + hmac.digest(key, payload, "sha256"))


def read_receipt(args, key, stream):
    nonce = digest(args.challenge)
    expected = digest(args.sha256)
    require(nonce != ZERO and 0 < args.generation < 10**16, "invalid receipt reference")
    wire = sys.stdin.buffer.read(RECEIPT.size + 33)
    require(len(wire) == RECEIPT.size + 32, "invalid receipt length")
    payload, mac = wire[:-32], wire[-32:]
    require(hmac.compare_digest(mac, hmac.digest(key, payload, "sha256")), "invalid receipt authentication")
    magic, identity, challenge, count, latest, pending = RECEIPT.unpack(payload)
    require(magic == RECEIPT_MAGIC and identity == stream and nonce == challenge, "wrong stream or challenge")
    require(pending in (0, 1) and count < 10**16 and (count == 0) == (latest == ZERO), "invalid receipt")
    if count < args.generation:
        status = "behind"
    elif count > args.generation:
        status = "ahead"
    elif latest != expected:
        status = "diverged"
    elif pending:
        status = "pending"
    else:
        status = "current"
    return dict(status=status, verified_generations=count, snapshot_sha256=latest.hex(),
                pending=bool(pending), generation_gap=args.generation - count)


def check_receipt(args, key, stream):
    report = read_receipt(args, key, stream)
    print(json.dumps(report))
    if report["status"] != "current":
        raise SystemExit(3)


def send(args, key, stream):
    previous = digest(args.previous) if args.previous else ZERO
    require(0 < args.generation < 10**16 and (previous == ZERO) == (args.generation == 1),
            "expected previous digest after first generation")
    expected = digest(args.sha256)
    with private_file(args.database) as source:
        size = os.fstat(source.fileno()).st_size
        require(size >= 4096 and source.read(16) != b"SQLite format 3\0", "expected encrypted snapshot")
        source.seek(0)
        require(not args.base or args.generation > 1, "first generation must be full")
        header = HEADER.pack(DELTA if args.base else MAGIC, stream, args.generation, size, previous, expected)
        out = sys.stdout.buffer
        record = header + hmac.digest(key, header, "sha256")
        offset = 0
        actual = None
        if args.resume_token is not None:
            token = bytes.fromhex(args.resume_token)
            old, received, offset, prefix = unpack_checkpoint(token, key)
            require(record == old and received <= size, "checkpoint for another snapshot")
            actual = prefix_hash(source, offset)
            require(actual.digest() == prefix, "resume prefix differs from source")
            out.write(token)
        else:
            out.write(record)
        if args.base:
            with private_file(args.base) as base:
                delta(source, out, base, size - offset, previous, expected, encode=True, offset=offset, actual=actual)
        else:
            copy(source, out, size - offset, expected, actual=actual)
        out.flush()


def parse(record, key, stream):
    header, mac = record[:HEADER.size], record[HEADER.size:]
    require(hmac.compare_digest(hmac.digest(key, header, "sha256"), mac), "invalid manifest authentication")
    magic, identity, generation, size, previous, expected = HEADER.unpack(header)
    require(magic in (MAGIC, DELTA) and identity == stream, "wrong format or stream")
    require(magic != DELTA or generation > 1, "missing initial generation")
    return generation, size, previous, expected, magic


def check_chain(root, key, stream, *, scrub=False, staging=False):
    previous = ZERO
    seen = {}
    count = 0
    total = 0
    for path in sorted(root.iterdir()):
        if staging and path.name == ".rotating":
            continue
        if path.name.startswith(".incoming-") or path.name == ".lock":
            continue
        count += 1
        require(path.name == f"{count:016d}" and stat.S_ISDIR(path.lstat().st_mode), "unexpected generation")
        if scrub:
            require(set(os.listdir(path)) == {"cutie.snapshot", "cutie.db"}, "unexpected archive sidecar")
        with private_file(path / "cutie.snapshot") as f:
            generation, size, parent, current, _ = parse(f.read(HEADER.size+33), key, stream)
        info = (path / "cutie.db").lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size == size and not info.st_mode & 0o077,
                "missing or resized generation")
        require(generation == count and parent == previous, "broken manifest chain")
        require(current not in seen, "repeated snapshot")
        if scrub:
            with private_file(path / "cutie.db") as db:
                require(hashlib.file_digest(db, "sha256").digest() == current, "damaged archive")
        total += size
        seen[current] = generation
        previous = current
    return count, previous, seen, total


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def archive_root(path):
    root = path.resolve(strict=True)
    require(not path.is_symlink() and root.is_dir() and not root.stat().st_mode & 0o077
            and root.stat().st_uid == os.geteuid(), "expected own private recovery directory")
    return root


def transfer_key(path):
    with private_file(path) as f:
        key = f.read(33)
    require(len(key) == 32 and key != ZERO, "invalid transfer key")
    return key


def fresh_path(path, root):
    dest = path.parent.resolve(strict=True) / path.name
    require(path.name not in ("", ".", "..") and not dest.is_relative_to(root),
            "expected a new directory outside the archive")
    require(not os.path.lexists(dest), "destination already exists")
    return dest


def available_bytes(directory):
    space = os.statvfs(directory)
    require(space.f_frsize > 0 and space.f_bavail >= 0, "cannot measure destination space")
    return space.f_frsize * space.f_bavail


def estimate(free, size, count, reserve_mib):
    # Each generation is materialized in full, even on a delta transfer.
    # Keep 4 MiB for the staging directory and 64 KiB per generation for
    # the manifest and filesystem metadata. Reflinks cannot be assumed.
    required = size + (4 + reserve_mib) * BLOCK + count * DELTA_BLOCK
    return dict(payload_bytes=size, estimated_required_bytes=required,
                sufficient=free >= required, shortfall_bytes=max(0, required - free))


def check_space(directory, size, count, reserve_mib):
    if reserve_mib is None:
        return
    result = estimate(available_bytes(directory), size, count, reserve_mib)
    require(result["sufficient"], f"insufficient destination space, short by {result['shortfall_bytes']} bytes")


def rotate_transport(args, root, key, stream, chain):
    # A planned MAC key change only. Keep the source intact, including every
    # older generation. No SQLCipher keys or S3 credentials are needed here.
    require(not os.path.lexists(root / PARTIAL), "pending transfer blocks key rotation")
    new = transfer_key(args.new_key_file)
    require(not hmac.compare_digest(new, key), "expected a different transfer key")
    dest = fresh_path(args.dest, root)
    check_space(dest.parent, chain[3], chain[0], args.reserve_mib)
    dest.mkdir(mode=0o700)
    sync_dir(dest.parent)
    with private_file(dest / ".lock", append=True, create=True):
        require(set(os.listdir(dest)) == {".lock"}, "destination is not empty")
        marker = dest / ".rotating"
        marker.touch(exist_ok=False)
        sync_dir(dest)
        for number in range(1, chain[0] + 1):
            source = root / f"{number:016d}"
            folder = dest / source.name
            folder.mkdir(mode=0o700)
            with private_file(source / "cutie.snapshot") as manifest:
                record = manifest.read(HEADER.size + 33)
            generation, size, _, expected, _ = parse(record, key, stream)
            require(generation == number, "unexpected source generation")
            with private_file(source / "cutie.db") as db, (folder / "cutie.db").open("xb") as out:
                copy(db, out, size, expected, reserve_mib=args.reserve_mib)
                out.flush()
                os.fsync(out.fileno())
            header = record[:HEADER.size]
            with (folder / "cutie.snapshot").open("xb") as out:
                out.write(header + hmac.digest(new, header, "sha256"))
                out.flush()
                os.fsync(out.fileno())
            sync_dir(folder)
        sync_dir(dest)
        require(check_chain(dest, new, stream, scrub=True, staging=True) == chain,
                "rotated archive mismatch")
        # Until all independent copies have been verified and synced, this
        # marker makes ordinary verify, restore and receive reject the archive.
        check_remaining(dest, args.reserve_mib)
        marker.unlink()
        sync_dir(dest)


def restore_verified(args, root, number, selected, lock):
    # The archive and requested point have both been pinned under this lock.
    # The native restore creates a fresh directory and verifies the copied bytes
    # and logical data under the recovery key before publishing cutie.db.
    require(os.environ.get("CUTIE_SECURITY_FILE"), "standby security profile required")
    require(0 < args.timeout <= 86400, "invalid restore timeout")
    dest = fresh_path(args.dest, root)
    source = root / f"{number:016d}" / "cutie.db"
    check_space(dest.parent, source.stat().st_size, 1, args.reserve_mib)
    env = dict(os.environ, CUTIE_DATA=str(dest))
    env.pop("CUTIE_ACCESS_KEY", None)
    env.pop("CUTIE_SECRET_KEY", None)
    if args.reserve_mib is not None:
        env["CUTIE_RECOVERY_RESERVE_MIB"] = str(args.reserve_mib)
    result = subprocess.check_output(
        [args.binary.resolve(strict=True), "--restore-snapshot", source, selected.hex()],
        env=env, stdin=subprocess.DEVNULL, pass_fds=(lock.fileno(),), timeout=args.timeout)
    lines = result.splitlines()
    require(len(lines) == 2 and json.loads(lines[0])["verified"] is True, "missing data verification")
    receipt = json.loads(lines[1])
    require(receipt == dict(snapshot_sha256=selected.hex(), bytes=source.stat().st_size),
            "restore receipt mismatch")
    return receipt["bytes"]


def verify(args, key, stream):
    root = archive_root(args.root)
    with private_file(root / ".lock") as lock:
        chain = check_chain(root, key, stream, scrub=True)
        count, latest, generations, total = chain
        require(count > 0 and count == args.generation and latest == digest(args.sha256),
                "archive differs from external checkpoint")
        report = dict(verified_generations=count, snapshot_sha256=latest.hex())
        if args.mode == "plan":
            dest = fresh_path(args.dest, root)
            free = available_bytes(dest.parent)
            reserve = args.reserve_mib or 0
            size = (root / f"{count:016d}" / "cutie.db").stat().st_size
            report.update(available_bytes=free, reserve_bytes=reserve * BLOCK,
                          restore=estimate(free, size, 1, reserve),
                          rotate_transport=estimate(free, total, count, reserve))
        elif args.mode in ("restore", "restore-point"):
            # Keep the shared archive lock through publication. Receivers use
            # the same lock exclusively when installing a new generation.
            number, selected = count, latest
            if args.mode == "restore-point":
                number, selected = args.point_generation, digest(args.point_sha256)
                require(0 < number < count and generations.get(selected) == number,
                        "expected an earlier generation matching its independent checkpoint")
                report["restored_generation"] = number
                report["restored_sha256"] = selected.hex()
            report["restored_bytes"] = restore_verified(args, root, number, selected, lock)
        elif args.mode == "rotate-transport":
            rotate_transport(args, root, key, stream, chain)
            report["rotated_generations"] = count
    print(json.dumps(report))


def receive(args, key, stream):
    root = archive_root(args.root)
    require(os.environ.get("CUTIE_SECURITY_FILE"), "standby security profile required")
    def timed_out(*_):
        raise TimeoutError("transfer time exceeded")
    require(0 < args.timeout <= 86400, "invalid timeout")
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(args.timeout)
    incoming = sys.stdin.buffer
    marker = incoming.read(8)
    resuming = marker == RESUME
    offset = 0
    if resuming:
        require(args.resumable, "resume requires --resumable")
        record, received, offset, prefix = unpack_checkpoint(marker + incoming.read(CHECKPOINT.size + 24), key)
    else:
        record = marker + incoming.read(RECORD_SIZE - 8)
    generation, size, previous, expected, magic = parse(record, key, stream)
    require(4096 <= size <= args.max_bytes, "snapshot size outside local limit")
    with private_file(root / ".lock", append=True, create=True):
        count, parent, seen, _ = check_chain(root, key, stream, scrub=args.resumable)
        require(generation == count + 1 and previous == parent, "out of sequence or wrong parent")
        require(expected not in seen, "repeated snapshot")
        require(not resuming or received <= size, "resume outside snapshot")
        check_space(root, size - offset, 1, args.reserve_mib)
        final = root / f"{generation:016d}"
        pending = root / PARTIAL
        with tempfile.TemporaryDirectory(prefix=".incoming-", dir=root) as staging:
            folder = Path(staging)
            if resuming:
                require(partial_manifest(pending) == record, "wrong partial manifest")
                folder = pending
            else:
                require(not os.path.lexists(pending), "pending transfer requires resume or isolation")
                with (folder / "cutie.snapshot").open("xb") as manifest:
                    manifest.write(record)
                    manifest.flush()
                    os.fsync(manifest.fileno())
                with (folder / "cutie.db").open("xb") as empty:
                    os.fsync(empty.fileno())
                if args.resumable:
                    sync_dir(folder)
                    folder.rename(pending)
                    sync_dir(root)
                    folder = pending
            with private_file(folder / "cutie.db", append=True) as out:
                retained = partial_size(out, size)
                require(not resuming or retained == received, "stale resume token")
                actual = prefix_hash(out, offset)
                if resuming:
                    require(actual.digest() == prefix, "partial prefix changed")
                    out.truncate(offset)
                if magic == DELTA:
                    with private_file(root / f"{count:016d}" / "cutie.db") as base:
                        delta(incoming, out, base, size - offset, previous, expected,
                              encode=False, reserve_mib=args.reserve_mib, offset=offset, actual=actual)
                else:
                    copy(incoming, out, size - offset, expected, reserve_mib=args.reserve_mib, actual=actual)
                out.flush()
                os.fsync(out.fileno())
            if args.resumable:
                with private_file(folder / "cutie.db") as stored:
                    require(hashlib.file_digest(stored, "sha256").digest() == expected, "stored digest mismatch")
            signal.alarm(0)
            env = dict(os.environ, CUTIE_DATA=str(folder))
            env.pop("CUTIE_ACCESS_KEY", None)
            env.pop("CUTIE_SECRET_KEY", None)
            report = subprocess.check_output([args.binary.resolve(strict=True), "--check-all"],
                                             env=env, timeout=args.timeout)
            require(json.loads(report)["verified"] is True, "standby verification failed")
            require(set(os.listdir(folder)) == {"cutie.snapshot","cutie.db"}, "unexpected database sidecar")
            sync_dir(folder)
            check_remaining(folder, args.reserve_mib)
            folder.rename(final)
            sync_dir(root)
    print(json.dumps(dict(generation=generation, snapshot_sha256=expected.hex(), bytes=size)))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-file", required=True, type=Path)
    parser.add_argument("--stream", required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    issue = modes.add_parser("receipt", help="emit an authenticated binary receipt for a verified archive")
    issue.add_argument("--root", type=Path, required=True)
    compare = modes.add_parser("check-receipt", help="compare a receipt on stdin with an external checkpoint")
    compare.add_argument("--generation", type=int, required=True)
    compare.add_argument("--sha256", required=True)
    for command in (issue, compare):
        command.add_argument("--challenge", required=True, help="fresh 32-byte challenge in lowercase hex")
    sender = modes.add_parser("send")
    sender.add_argument("database", type=Path)
    sender.add_argument("--sha256", required=True)
    sender.add_argument("--generation", required=True, type=int)
    sender.add_argument("--previous")
    sender.add_argument("--base", type=Path, help="send changed blocks against this previous generation")
    sender.add_argument("--resume-token", help="authenticated checkpoint from resume-info")
    info = modes.add_parser("resume-info", help="measure a partial snapshot without publishing it")
    info.add_argument("--root", type=Path, required=True)
    info.add_argument("--offset", type=int, help="rewind to an earlier 64 KiB boundary")
    receiver = modes.add_parser("receive")
    receiver.add_argument("--resumable", action="store_true", help="retain one incomplete generation for resume")
    receiver.add_argument("--root", type=Path, required=True)
    receiver.add_argument("--binary", type=Path, required=True)
    receiver.add_argument("--max-bytes", type=int, required=True)
    receiver.add_argument("--timeout", type=int, default=3600, help="timeout in seconds for transfer and separately for verification")
    restore = modes.add_parser("restore", help="verify the complete archive and restore its pinned tip")
    point = modes.add_parser("restore-point", help="restore a pinned earlier point after checking the full latest chain")
    point.add_argument("--point-generation", type=int, required=True)
    point.add_argument("--point-sha256", required=True)
    for cmd in (restore, point):
        cmd.add_argument("--dest", type=Path, required=True)
        cmd.add_argument("--binary", type=Path, required=True)
        cmd.add_argument("--timeout", type=int, default=3600, help="seconds for the native restore after verification")
    rotation = modes.add_parser("rotate-transport", help="copy the entire verified chain with a new transfer MAC key")
    rotation.add_argument("--new-key-file", type=Path, required=True)
    rotation.add_argument("--dest", type=Path, required=True)
    plan = modes.add_parser("plan", help="verify the archive and estimate restore and rotation space without writing")
    plan.add_argument("--dest", type=Path, required=True)
    for command in (receiver, restore, point, rotation, plan):
        command.add_argument("--reserve-mib", type=int, help="check destination bytes plus this much free space")
    for command in (modes.add_parser("verify"), restore, point, rotation, plan):
        command.add_argument("--root", type=Path, required=True)
        command.add_argument("--generation", type=int, required=True)
        command.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if hasattr(args, "reserve_mib"):
        if args.reserve_mib is not None:
            require(0 <= args.reserve_mib < 2**44, "invalid destination reserve")
        configured = os.environ.get("CUTIE_RECOVERY_RESERVE_MIB")
        if configured is not None:
            require(re.fullmatch("[0-9]+", configured) and int(configured) < 2**44,
                    "invalid CUTIE_RECOVERY_RESERVE_MIB")
            args.reserve_mib = max(args.reserve_mib or 0, int(configured))
    key = transfer_key(args.key_file)
    require(args.stream, "invalid stream")
    stream = hashlib.sha256(args.stream.encode()).digest()
    handlers = {"send": send, "receive": receive, "resume-info": resume_info,
                "receipt": receipt, "check-receipt": check_receipt}
    handlers.get(args.mode, verify)(args, key, stream)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, struct.error, KeyError) as exc:
        sys.exit(f"standby transfer failed: {exc}")
