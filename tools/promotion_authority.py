"""Independent cold promotion witness. Only accept operator-pinned arguments."""

import argparse
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from audit_log import private_file
from standby import (
    BLOCK,
    PARTIAL,
    archive_root,
    available_bytes,
    check_chain,
    check_remaining,
    check_space,
    digest,
    estimate,
    require,
    sync_dir,
    transfer_key,
)
from writer_guard import encode, exclusive, name

ED25519_DER = bytes.fromhex("302a300506032b6570032100")


def execute(command, data=b"", *, timeout=15):
    require(Path(command[0]).is_absolute(), "absolute executable required")
    return subprocess.run(
        command,
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
        timeout=timeout,
        check=True,
    ).stdout


def public_key(args):
    with private_file(args.signing_key) as key:
        meta = os.fstat(key.fileno())
        require(meta.st_uid == os.geteuid() and meta.st_nlink == 1, "private signing key required")
        der = execute(
            [
                args.openssl,
                "pkey",
                "-in",
                args.signing_key,
                "-passin",
                "pass:",
                "-pubout",
                "-outform",
                "DER",
            ]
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


def read_state(fd, openssl, source=None, grants=None):
    matched = False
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
            if source and hashlib.sha256(wire(record["challenge"])).hexdigest() == source["grant_sha256"]:
                require(
                    source["stream"] == current["stream"]
                    and source["snapshot_generation"] == current["snapshot_generation"]
                    and source["snapshot_sha256"] == current["snapshot_sha256"],
                    "source receipt mismatch",
                )
                matched = True
            if openssl:
                verify_receipt(openssl, current["public"], wire(expected), bytes.fromhex(proof))
            if grants is not None:
                grants[hashlib.sha256(wire(expected)).hexdigest()] = current
        head = hashlib.sha256(raw).hexdigest()
        old = current
    require(old is not None, "empty ledger")
    require(source is None or matched, "no matching grant in ledger")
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


def scratch_plan(source, scratch, reserve):
    """Estimate before shutdown. WAL frames can grow the DB during the last checkpoint."""
    require(source.is_absolute() and scratch.is_absolute(), "absolute directories required")
    source, scratch = archive_root(source), archive_root(scratch)
    require(not source.is_relative_to(scratch) and not scratch.is_relative_to(source), "overlapping paths")
    require(reserve > 0, "positive scratch reserve required")
    db = (source / "cutie.db").lstat()
    require(stat.S_ISREG(db.st_mode) and db.st_nlink == 1 and db.st_size >= 4096, "invalid source")
    try:
        wal = (source / "cutie.db-wal").lstat()
    except FileNotFoundError:
        pending = 0
    else:
        require(stat.S_ISREG(wal.st_mode) and wal.st_nlink == 1, "invalid source WAL")
        pending = wal.st_size
    free = available_bytes(scratch)
    return {
        **estimate(free, db.st_size + pending, 0, reserve),
        "source_bytes": db.st_size,
        "wal_bytes": pending,
        "free_bytes": free,
        "reserve_bytes": reserve * BLOCK,
    }


def stopped_state(directory, fd):
    require(os.path.samestat(os.fstat(fd), directory.lstat()), "source directory changed")
    for suffix in ("db-journal", "snapshot", "encrypting"):
        require(not os.path.lexists(directory / ("cutie." + suffix)), "expected a clean stopped writer")
    # A read-only snapshot of a previously checkpointed writer may leave
    # an empty WAL plus a shared-memory index. Never ignore any WAL frames.
    wal, shm = (directory / suffix for suffix in ("cutie.db-wal", "cutie.db-shm"))
    sidecars = []
    if os.path.lexists(wal) or os.path.lexists(shm):
        for path in (wal, shm):
            meta = path.lstat()
            require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "invalid source sidecar")
            require(meta.st_size == 0 if path == wal else meta.st_size > 0, "uncheckpointed source")
            sidecars.append((meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns))
    info = (directory / "cutie.db").lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size >= 4096,
        "expected an independent source database",
    )
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, sidecars


def compare_stopped(args, root, stack):
    """Keep the former writer locked through ledger publication, including the fence callback."""
    if args.require_stopped_source is None:
        return None
    require(args.require_drill, "planned handoff needs restore evidence")
    *paths, reserve = args.require_stopped_source
    source, profile, recovery, binary, scratch = map(Path, paths)
    require(all(Path(p).is_absolute() for p in paths), "absolute source verification paths required")
    source, scratch = archive_root(source), archive_root(scratch)
    reserve = int(reserve)
    for a, b in ((source, root), (scratch, root)):
        require(not a.is_relative_to(b) and not b.is_relative_to(a), "overlapping verification paths")
    fd = stack.enter_context(exclusive(source))
    before = stopped_state(source, fd)
    require(scratch_plan(source, scratch, reserve)["sufficient"], "insufficient scratch space")
    # Opening a stopped WAL database read-only can create -shm and -wal.
    # Only open a private encrypted copy with SQLite, never the former writer.
    with tempfile.TemporaryDirectory(dir=scratch, prefix="planned-") as temp:
        staged = Path(temp) / "cutie.db"
        raw = os.open("cutie.db", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(raw, "rb") as db, staged.open("xb") as target:
            require(os.path.samestat(os.fstat(raw), (source / "cutie.db").lstat()), "source changed")
            remaining = before[2]
            while remaining:
                chunk = db.read(min(remaining, BLOCK))
                require(
                    chunk and not (remaining == before[2] and chunk.startswith(b"SQLite format 3")),
                    "expected encrypted source",
                )
                target.write(chunk)
                check_remaining(scratch, reserve)
                remaining -= len(chunk)
            require(not db.read(1), "source grew")
        require(stopped_state(source, fd) == before, "source changed during copy")
        result = subprocess.run(
            [binary, "--verify-copy", staged, profile],
            env={
                "PATH": "/usr/bin:/bin",
                "CUTIE_DATA": str(root / f"{args.generation:016d}"),
                "CUTIE_SECURITY_FILE": str(recovery),
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=240,
        )
        require(result.stdout == b"Logical copy verified\n", "unexpected verification result")
    require(stopped_state(source, fd) == before, "source changed during comparison")
    return source, fd, before


def verified_tip(args, root, key, stream):
    require(not os.path.lexists(root / PARTIAL), "pending transfer blocks promotion")
    count, latest, seen, _ = check_chain(root, key, stream, scrub=True)
    require(count == args.generation and latest.hex() == args.sha256, "not the verified tip")
    check_drill(args, key, stream)
    return seen


def recheck_source(stopped):
    if stopped:
        source, directory, before = stopped
        require(stopped_state(source, directory) == before, "source changed during verification")


def still_locked(path, fd):
    require(os.path.samestat(path.lstat(), os.fstat(fd)), "locked path changed")


def check_paths(args, fd, mirror, root, lock):
    still_locked(args.ledger, fd)
    still_locked(args.mirror, mirror)
    still_locked(root / ".lock", lock.fileno())


def sign(args, public, raw):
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
    verify_receipt(args.openssl, public, raw, proof)
    return proof


def source_request(args, nonce, grant):
    require(any(digest(nonce)) and any(digest(grant)), "invalid source challenge")
    return wire(
        {
            "protocol": "cutie-stopped-source-v1",
            "nonce": nonce,
            "grant_sha256": grant,
            "snapshot_generation": args.generation,
            "snapshot_sha256": args.sha256,
            "stream": args.stream,
        }
    )


def inspector_schedule(args, initial, authority):
    """Snapshot numbers are signed by the inspector and bound to approved grants."""
    schedule = [(1, initial)]
    seen = {authority}
    for number, public in args.rotate_inspector:
        start = int(number)
        require(str(start) == number and schedule[-1][0] < start < 10**16, "unordered inspector rotation")
        schedule.append((start, public))
    for _, public in schedule:
        require(any(digest(public)) and public not in seen, "expected distinct inspector keys")
        seen.add(public)
    return schedule


def inspector_at(schedule, generation):
    require(type(generation) is int and 0 < generation < 10**16, "invalid source generation")
    return next(key for first, key in reversed(schedule) if generation >= first)


def recorded_source(args):
    """Only associate a separately pinned proof with a fully verified grant chain."""
    path, public, pin = args.source_receipt
    schedule = inspector_schedule(args, public, args.public_key_hex)
    with private_file(path) as handle:
        raw = handle.read(2049)
        require(
            os.fstat(handle.fileno()).st_nlink == 1
            and len(raw) <= 2048
            and hashlib.sha256(raw).digest() == digest(pin),
            "unexpected receipt file",
        )
    return parse_source(raw, args.openssl, schedule)


def parse_source(raw, openssl, schedule):
    record = json.loads(raw)
    request, signature = record["request"], record["signature"]
    require(raw == wire({"request": request, "signature": signature}), "invalid source receipt")
    scope = argparse.Namespace(
        stream=name(request["stream"]),
        generation=request["snapshot_generation"],
        sha256=request["snapshot_sha256"],
    )
    public = inspector_at(schedule, scope.generation)
    expected = source_request(scope, request["nonce"], request["grant_sha256"])
    require(
        expected == wire(request) and len(signature) == 128 and bytes.fromhex(signature).hex() == signature,
        "invalid source signature record",
    )
    verify_receipt(openssl, public, expected, bytes.fromhex(signature))
    return request


def inventory(args, fd, grants, tip):
    public = args.inspector_public_hex
    schedule = inspector_schedule(args, public, args.public_key_hex)
    start = args.from_writer_generation
    generations = {item["generation"] for item in grants.values()}
    require(
        start in generations or (not generations and start == tip["generation"] + 1),
        "expected first covered writer generation",
    )
    matched, unpaired, retries, files, seen = set(), [], set(), {}, set()
    for filename in sorted(os.listdir(fd)):
        with private_file(filename, dir_fd=fd) as handle:
            require(os.fstat(handle.fileno()).st_nlink == 1, "linked receipt")
            raw = handle.read(2049)
        sha = hashlib.sha256(raw).hexdigest()
        require(len(raw) <= 2048 and sha not in seen, "invalid or duplicated receipt")
        seen.add(sha)
        request = parse_source(raw, args.openssl, schedule)
        require(request["stream"] == tip["stream"], "foreign receipt")
        digest(request["snapshot_sha256"])
        files[filename] = sha
        grant = grants.get(request["grant_sha256"])
        if grant is None:
            unpaired.append(sha)
            continue
        require(
            all(grant[k] == request[k] for k in ("snapshot_generation", "snapshot_sha256")),
            "source receipt mismatch",
        )
        generation = grant["generation"]
        if generation in matched:
            retries.add(generation)
        matched.add(generation)
    scope = {g for g in generations if g >= start}
    manifest = {
        "protocol": "cutie-source-inventory-v1",
        "inspector": public,
        "authority": args.public_key_hex,
        "head": args.ledger_sha256,
        "from_writer_generation": start,
        "files": files,
    }
    if args.rotate_inspector:
        manifest["protocol"] = "cutie-source-inventory-v2"
        manifest["rotations"] = schedule[1:]
    return {
        "inventory_sha256": hashlib.sha256(wire(manifest)).hexdigest(),
        "receipt_count": len(files),
        "grant_count": len(scope),
        "covered": sorted(scope & matched),
        "missing": sorted(scope - matched),
        "multiple": sorted(retries),
        "unpaired_receipt_sha256": sorted(unpaired),
    }, files


def audit_sources(args, stack, grants, tip, primary, mirror):
    require(args.receipts.is_absolute(), "absolute receipt directory required")
    directory = archive_root(args.receipts)
    protected = [args.ledger.resolve(), args.mirror.resolve()]
    target = getattr(args, "destination", None)
    for path in [directory, target] if target else [directory]:
        require(path.is_absolute() and path == path.resolve(), "expected canonical path")
        for other in protected:
            require(not path.is_relative_to(other) and not other.is_relative_to(path), "overlapping paths")
        protected.append(path)
    fd = stack.enter_context(exclusive(directory))
    report, files = inventory(args, fd, grants, tip)
    pinned = args.inventory_sha256 is not None
    if pinned:
        require(report["inventory_sha256"] == args.inventory_sha256, "unexpected inventory")
    if target:
        require(pinned and args.reserve_mib >= 0, "expected pinned inventory and reserve")
        check_space(target.parent, len(files) * 2048, len(files), args.reserve_mib)
        target.mkdir(mode=0o700)
        sync_dir(target.parent)
        out = stack.enter_context(exclusive(archive_root(target)))
        for filename, sha in files.items():
            with private_file(filename, dir_fd=fd) as handle:
                raw = handle.read(2049)
            require(hashlib.sha256(raw).hexdigest() == sha, "receipt changed")
            write_once(out, filename, raw)
            check_remaining(target, args.reserve_mib)
        require(inventory(args, out, grants, tip) == (report, files), "copy verification failed")
        still_locked(target, out)
    still_locked(directory, fd)
    for path, locked in ((args.ledger, primary), (args.mirror, mirror)):
        still_locked(path, locked)
        require(
            read_state(locked, args.openssl) == (tip, args.ledger_sha256), "ledger changed during audit"
        )
    require(inventory(args, fd, grants, tip) == (report, files), "receipt set changed during audit")
    review = (
        not grants
        or not pinned
        or any(report[k] for k in ("missing", "multiple", "unpaired_receipt_sha256"))
    )
    print(json.dumps(dict(report, pinned=pinned, copy_verified=bool(target), review_required=review)))
    if review:
        raise SystemExit(3)


def receipt_target(args, root, stack):
    if args.save_source_receipt is None:
        return None
    path = args.save_source_receipt
    require(
        args.require_source_proof and path.is_absolute() and not os.path.lexists(path),
        "expected new source receipt path",
    )
    directory = archive_root(path.parent)
    for protected in (root, args.ledger.resolve(), args.mirror.resolve()):
        require(
            not directory.is_relative_to(protected) and not protected.is_relative_to(directory),
            "overlapping receipt directory",
        )
    fd = stack.enter_context(exclusive(directory))
    return directory, fd, path.name


def verify_source(args):
    """No promotion key or ledger. Only attest-source signs a domain-separated reply."""
    request = None
    if args.action == "attest-source":
        request = sys.stdin.buffer.read(1025)
        data = json.loads(request)
        require(
            request == source_request(args, data["nonce"], data["grant_sha256"]),
            "unexpected source challenge",
        )
    root = archive_root(args.root)
    key = transfer_key(args.key_file)
    stream = hashlib.sha256(args.stream.encode()).digest()
    with private_file(root / ".lock") as lock, ExitStack() as stack:
        seen = verified_tip(args, root, key, stream)
        stopped = compare_stopped(args, root, stack)
        if request:
            proof = sign(args, public_key(args), request)
        require(verified_tip(args, root, key, stream) == seen, "archive changed during verification")
        still_locked(root / ".lock", lock.fileno())
        recheck_source(stopped)
        if request:
            sys.stdout.buffer.write(proof)
            sys.stdout.buffer.flush()
            return
        print(
            json.dumps(
                {
                    "source_matches": True,
                    "snapshot_generation": args.generation,
                    "snapshot_sha256": args.sha256,
                }
            )
        )


def authorize(args, fd, mirror, old, head):
    require(head == args.prior_sha256, "unexpected ledger head")
    raw = sys.stdin.buffer.read(1025)
    new = state(
        args.stream, args.writer, args.writer_generation, public_key(args), args.generation, args.sha256
    )
    transition(old, new)
    if args.require_source_proof:
        command, initial = args.require_source_proof
        schedule = inspector_schedule(args, initial, new["public"])
        public = inspector_at(schedule, args.generation)
        require(args.require_drill and args.require_stopped_source is None, "expected one planned check")
        require(
            Path(command).is_absolute(),
            "independent source verifier required",
        )
    expected = challenge(old, new, json.loads(raw)["nonce"])
    require(raw == wire(expected), "unexpected challenge")
    root = archive_root(args.root)
    with private_file(root / ".lock") as lock, ExitStack() as stack:
        key = transfer_key(args.key_file)
        stream = hashlib.sha256(args.stream.encode()).digest()
        seen = verified_tip(args, root, key, stream)
        if old["snapshot_generation"]:
            require(seen.get(digest(old["snapshot_sha256"])) == old["snapshot_generation"], "fork")
        target = receipt_target(args, root, stack)
        stopped = compare_stopped(args, root, stack)
        check_paths(args, fd, mirror, root, lock)
        require(
            args.fence_check
            and execute(args.fence_check, raw)
            == b"FENCED " + hashlib.sha256(raw).hexdigest().encode() + b"\n",
            "fencing unconfirmed",
        )
        if args.require_source_proof:
            # Generate this nonce only after the site confirms persistent fencing.
            # Even a replay of the identical writer request needs a fresh source check.
            request = source_request(args, secrets.token_hex(32), hashlib.sha256(raw).hexdigest())
            answer = execute([command], request, timeout=240)
            require(len(answer) == 64, "invalid source proof")
            verify_receipt(args.openssl, public, request, answer)
        proof = sign(args, new["public"], raw)
        # An external fence can take time. Do not publish on a changed chain,
        # expired recovery evidence or a source that moved during the callback.
        require(verified_tip(args, root, key, stream) == seen, "archive changed during fencing")
        for directory in (fd, mirror):
            require(read_state(directory, args.openssl) == (old, head), "ledger changed during fencing")
        check_drill(args, key, stream)
        recheck_source(stopped)
        check_paths(args, fd, mirror, root, lock)
        if target:
            directory, receipt_fd, filename = target
            still_locked(directory, receipt_fd)
            # Never store the grant signature before both ledgers are durable.
            record = wire({"request": json.loads(request), "signature": answer.hex()})
            write_once(receipt_fd, filename, record)
            with private_file(filename, dir_fd=receipt_fd) as saved:
                require(saved.read(2049) == record, "receipt readback mismatch")
            still_locked(directory, receipt_fd)
            check_drill(args, key, stream)
            check_paths(args, fd, mirror, root, lock)
        # Lost replies consume the epoch too. Never automatically reissue a proof.
        publish_pair(fd, mirror, new, head, expected, proof.hex())
        check_paths(args, fd, mirror, root, lock)
        recheck_source(stopped)
        if target:
            still_locked(directory, receipt_fd)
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
    copy = modes.add_parser(
        "copy-ledger", help="verify a pinned ledger and copy to a new private directory"
    )
    audit = modes.add_parser("audit-sources", help="compare signed source receipts with both ledgers")
    backup = modes.add_parser("copy-sources", help="copy and reverify a pinned receipt inventory")
    backup.add_argument("--destination", type=Path, required=True)
    backup.add_argument("--reserve-mib", type=int, required=True)
    for mode in (audit, backup):
        mode.add_argument("--receipts", type=Path, required=True)
        mode.add_argument("--inspector-public-hex", required=True)
        mode.add_argument("--from-writer-generation", type=int, required=True)
        mode.add_argument("--inventory-sha256", required=mode is backup)
    for mode in (verify, copy, audit, backup):
        mode.add_argument("--public-key-hex", required=True)
        mode.add_argument("--ledger-sha256", required=True)
        mode.add_argument("--openssl", type=Path, required=True)
    for mode in (init, issue, verify, copy, audit, backup):
        mode.add_argument("--mirror", type=Path, required=mode is not verify)
    for mode in (init, issue, status, verify, copy, audit, backup):
        mode.add_argument("--ledger", type=Path, required=True)
    for mode in (init, issue):
        mode.add_argument("--stream", type=name, required=True)
        mode.add_argument("--writer", type=name, required=True)
        mode.add_argument("--writer-generation", type=int, required=True)
        mode.add_argument("--signing-key", type=Path, required=True)
        mode.add_argument("--openssl", type=Path, required=True)
    issue.add_argument("--prior-sha256", required=True)
    plan = modes.add_parser("plan-source", help="estimate scratch space without keys or a writer lock")
    plan.add_argument("--source", required=True, type=Path)
    plan.add_argument("--scratch", required=True, type=Path)
    plan.add_argument("--reserve-mib", required=True, type=int)
    preflight = modes.add_parser("verify-source", help="check a planned handoff without signing or fencing")
    attest = modes.add_parser("attest-source", help="answer one pinned stopped-source challenge")
    attest.add_argument("--signing-key", type=Path, required=True)
    attest.add_argument("--openssl", type=Path, required=True)
    for mode in (preflight, attest):
        mode.add_argument("--stream", type=name, required=True)
    for mode in (issue, preflight, attest):
        mode.add_argument("--root", type=Path, required=True)
        mode.add_argument("--key-file", type=Path, required=True)
        mode.add_argument("--generation", type=int, required=True)
        mode.add_argument("--sha256", required=True)
        mode.add_argument(
            "--require-drill",
            nargs=5,
            required=mode is not issue,
            metavar=("CAPTURE", "RESTORE", "POINT_S", "DRILL_S", "RESTORE_S"),
        )
        mode.add_argument(
            "--require-stopped-source",
            nargs=6,
            required=mode is not issue,
            metavar=("SOURCE_DIR", "SOURCE_PROFILE", "ARCHIVE_PROFILE", "BINARY", "SCRATCH", "RESERVE_MIB"),
            help="planned handoff only, require a matching stopped writer and --require-drill",
        )
    issue.add_argument(
        "--require-source-proof",
        nargs=2,
        metavar=("EXECUTABLE", "SOURCE_PUBLIC_KEY_HEX"),
        help="confirm a separate stopped-source signature after fencing",
    )
    for mode in (issue, verify, audit, backup):
        mode.add_argument(
            "--rotate-inspector",
            nargs=2,
            action="append",
            default=[],
            metavar=("FIRST_SNAPSHOT", "PUBLIC_HEX"),
            help="select a new inspector from this snapshot onward, repeat in increasing order",
        )
    issue.add_argument("--save-source-receipt", type=Path, help="new file for separate source evidence")
    verify.add_argument(
        "--source-receipt", nargs=3, metavar=("FILE", "INSPECTOR_PUBLIC_HEX", "FILE_SHA256")
    )
    issue.add_argument("--fence-check", nargs=argparse.REMAINDER, required=True)
    args = parser.parse_args()
    if args.action == "authorize" and args.rotate_inspector:
        require(args.require_source_proof, "inspector rotation requires source proof")
    if args.action == "verify" and args.rotate_inspector:
        require(args.source_receipt, "inspector rotation requires source receipt")
    if args.action == "plan-source":
        result = scratch_plan(args.source, args.scratch, args.reserve_mib)
        print(json.dumps(result))
        if not result["sufficient"]:
            raise SystemExit(3)
        return
    if args.action in ("verify-source", "attest-source"):
        require(0 < args.generation < 10**16, "invalid snapshot generation")
        return verify_source(args)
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
        source = recorded_source(args) if getattr(args, "source_receipt", None) else None
        grants = {} if args.action in ("audit-sources", "copy-sources") else None
        old, head = read_state(fd, getattr(args, "openssl", None), source, grants)
        if grants is not None or args.action in ("verify", "copy-ledger"):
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
        if grants is not None:
            return audit_sources(args, stack, grants, old, fd, mirror)
        if args.action == "authorize":
            authorize(args, fd, mirror, old, head)
        else:
            report = dict(old, ledger_sha256=head)
            if source:
                report["source_grant_sha256"] = source["grant_sha256"]
            print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RecursionError):
        sys.exit("promotion refused")
