"""Offline selection, encryption, readback and key rotation of a pinned S3 version."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from botocore.exceptions import ClientError
from local_store import test_certificate

from recovery import release, server, test_binary

MIB = 1024**2
OBJ = {"Bucket": "records", "Key": "private/한글 + file"}
HIGH = str(2**40)


def profile(path):
    path.mkdir()
    key = path / "key"
    key.write_bytes(os.urandom(32))
    config = path / "key.json"
    config.write_text(json.dumps({"db_key_file": str(key)}))
    return config


def call(dest, profile_path, *args, selection=None, fail=False, reserve="1", executable=release, timeout=120):
    env = dict(
        os.environ,
        CUTIE_SECURITY_FILE=str(profile_path),
        CUTIE_RECOVERY_RESERVE_MIB=reserve,
    )
    for name in ("CUTIE_DATA", "CUTIE_SECRET_KEY", "CUTIE_ACCESS_KEY"):
        env.pop(name, None)
    if dest:
        env["CUTIE_DATA"] = str(dest)
    result = subprocess.run(
        [executable, *args],
        env=env,
        input=json.dumps(selection).encode(),
        timeout=timeout,
        check=False,
        capture_output=True,
    )
    assert (result.returncode != 0) == fail, (args, result.stderr)
    assert b"private/" not in result.stderr
    if fail:
        assert not result.stdout, result.stdout
        return
    if args[0] != "--inspect-sealed-version":
        assert b"private/" not in result.stdout
    return json.loads(result.stdout.splitlines()[-1])


def pin(folder, receipt):
    file = folder / receipt["file"]
    assert file.stat().st_mode & 0o077 == 0
    assert folder.stat().st_mode & 0o077 == 0
    assert list(folder.iterdir()) == [file]
    with file.open("rb") as src:
        assert src.read(16) != b"SQLite format 3\0"
        src.seek(0)
        h = sha256()
        while block := src.read(MIB):
            assert b"private/" not in block and b"known sensitive bytes" not in block
            h.update(block)
    assert h.hexdigest() == receipt["sealed_sha256"]
    return file, h.hexdigest()


def interrupt(dest, config, point, args):
    env = dict(
        os.environ,
        CUTIE_TEST_FAULT=point,
        CUTIE_TEST_VERSION_ARGS=json.dumps(list(map(str, args))),
        CUTIE_DATA=str(dest),
        CUTIE_SECURITY_FILE=str(config),
        CUTIE_RECOVERY_RESERVE_MIB="1",
    )
    for key in ("CUTIE_ACCESS_KEY", "CUTIE_SECRET_KEY"):
        env.pop(key, None)
    result = subprocess.run(
        [test_binary(), "--exact", "--ignored", "recovery::version_interruption"],
        capture_output=True,
        env=env,
        check=False,
        timeout=120,
    )
    assert result.returncode == 86, (result.stdout, result.stderr)


def bucket_versions(root, args, master, new, selector, size, scale):
    _, source, digest, archive = args
    dest = root / "bucket-set"
    request = {"bucket": selector["bucket"]}
    plan = ("--plan-bucket-versions", source, digest)
    seal = ("--seal-bucket-versions", source, digest, archive)
    for bad in (selector, {"bucket": "absent"}, {"bucket": "ordinary"}):
        call(dest, master, *seal, selection=bad, fail=True)
    count = 1004 if scale else 3
    size += 1001 * 4096 if scale else 0
    call(dest, archive, *seal, selection=request, fail=True)
    call(dest, master, *seal, selection=request, reserve=HIGH, fail=True)
    report = call(dest, archive, *plan, selection=request)
    assert report["versions"] == count and report["bytes"] == size + len(b"replacement")
    assert not dest.exists()
    t0 = time.monotonic()
    result = call(dest, master, *seal, selection=request)
    t1 = time.monotonic()
    assert result["versions"] == count and result["bytes"] == report["bytes"]
    folder = dest / "versions"
    check = ("--check-bucket-versions", source, digest, archive)
    pins = (folder, result["manifest_sha256"])
    old_reader = os.getenv("CUTIE_PRE_PAGED_SET_BIN")
    if old_reader:
        legacy = call(None, master, "--check-version-set", *pins, executable=old_reader, fail=scale)
        if not scale:
            assert legacy["verified"] and legacy["versions"] == count
    receipt = call(None, master, *check, *pins, selection=request)
    assert receipt["body_versions"] == count and receipt["bytes"] == report["bytes"]
    call(None, new, *check, *pins, selection=request, fail=True)
    call(None, master, *check, *pins, selection={"bucket": "another"}, fail=True)
    call(None, master, *check, folder, "0" * 64, selection=request, fail=True)
    rotated = root / "bucket-rotated"
    t2 = time.monotonic()
    swap = call(rotated, new, "--rekey-version-set", *pins, master)
    t3 = time.monotonic()
    swapped = (rotated / "versions", swap["manifest_sha256"])
    verify = ("--verify-version-set-rotation", *pins, master)
    proof = call(None, new, *verify, *swapped)
    t4 = time.monotonic()
    assert proof == dict(verified=True, versions=count, bytes=report["bytes"],
                         source_manifest_sha256=pins[1], manifest_sha256=swapped[1])
    call(None, master, *verify, *pins, fail=True)
    call(None, new, *verify, swapped[0], pins[1], fail=True)
    if not scale:
        # A valid set of the same records in a different order is not this rotation.
        index = swapped[0] / "manifest.json"
        raw = index.read_bytes()
        index.write_bytes(json.dumps(json.loads(raw)[::-1]).encode())
        reordered = (swapped[0], sha256(index.read_bytes()).hexdigest())
        assert call(None, new, *check, *reordered, selection=request)["verified"]
        call(None, new, *verify, *reordered, fail=True)
        index.write_bytes(raw)
    assert call(None, new, *check, *swapped, selection=request)["verified"]
    call(None, master, *check, *swapped, selection=request, fail=True)
    recover = ("--recover-from-set", *swapped)
    blocked = root / "set-blocked"
    call(blocked, master, *recover, selection=selector, fail=True)
    call(blocked, new, *recover, selection=dict(selector, key="absent"), fail=True)
    call(blocked, new, *recover, selection=selector, reserve=HIGH, fail=True)
    call(blocked, new, *recover, "bytes=9-1", selection=selector, fail=True)
    out = root / "from-set"
    segment = call(out, new, *recover, "bytes=0-4", selection=selector)
    assert segment["legal_hold"] and segment["retention_mode"] == "COMPLIANCE"
    assert (out / "range").read_bytes() == b"known"
    # Corrupt a different file after the requested version in manifest order.
    tail = "page-1.json" if scale else "manifest.json"
    last = json.loads((swapped[0] / tail).read_bytes())[-1]
    (swapped[0] / last["file"]).write_bytes(b"damaged")
    call(blocked, new, *recover, selection=selector, fail=True)
    assert not blocked.exists()
    # A perfectly valid, newly pinned subset is still incomplete.
    manifest = folder / "manifest.json"
    records = json.loads(manifest.read_bytes())
    if scale:
        assert len(records["pages_v1"]) == 2
        page = folder / tail
        original = page.read_bytes()
        items = json.loads(original)
        assert len(items) == 4
        first = json.loads((folder / "page-0.json").read_bytes())
        assert len(first) == 1000
        page.unlink()
        call(blocked, master, "--recover-from-set", *pins, selection=selector, fail=True)
        assert not blocked.exists()
        page.write_bytes(original + b" ")
        call(None, master, *check, *pins, selection=request, fail=True)
        # Even with a fresh index digest, repeating a file across pages is invalid.
        page.write_bytes(json.dumps(items + [first[0]]).encode())
        records["pages_v1"][1] = sha256(page.read_bytes()).hexdigest()
        manifest.write_bytes(json.dumps(records).encode())
        bad = sha256(manifest.read_bytes()).hexdigest()
        call(None, master, "--check-version-set", folder, bad, fail=True)
        (folder / items.pop()["file"]).unlink()
        page.write_bytes(json.dumps(items).encode())
        records["pages_v1"][1] = sha256(page.read_bytes()).hexdigest()
    else:
        (folder / records.pop()["file"]).unlink()
    manifest.write_bytes(json.dumps(records).encode())
    subset = (folder, sha256(manifest.read_bytes()).hexdigest())
    assert call(None, master, "--check-version-set", *subset)["verified"]
    call(None, master, *check, *subset, selection=request, fail=True)
    if scale:
        print(f"1004 body versions sealed {t1-t0:.3f}s, rotated {t3-t2:.3f}s, compared {t4-t3:.3f}s, "
              "missing, altered and duplicate pages rejected")


def batch(root, args, master, new, selection, meta):
    _, source, digest, archive = args
    plan = root / "plan"
    size = meta["bytes"]
    receipt = call(
        plan, archive, "--plan-versions", source, digest, selection=selection
    )
    assert not plan.exists() and receipt["versions"] == 2 and receipt["bytes"] == size
    assert (
        receipt["estimated_required_bytes"]
        == (size * 5 + 3) // 4 + 5 * MIB + 256 * 1024
    )
    bulk = ("--seal-versions", source, digest, archive)
    for invalid in (
        [],
        [selection[0]] * 2,
        [selection[0], dict(selection[1], version_id="missing")],
    ):
        call(plan, master, *bulk, selection=invalid, fail=True)
    call(plan, master, *bulk, selection=selection, reserve=HIGH, fail=True)
    assert not plan.exists()
    result = call(root / "out", master, *bulk, selection=selection)
    assert result["bytes"] == size and result["versions"] == 2
    folder = root / "out" / "versions"
    manifest = folder / "manifest.json"
    raw = manifest.read_bytes()
    assert (
        sha256(raw).hexdigest() == result["manifest_sha256"] and b"private/" not in raw
    )
    pins = json.loads(raw)
    check = ("--check-version-set", folder, result["manifest_sha256"])
    assert call(None, master, *check)["verified"]
    call(None, new, *check, fail=True)
    call(None, master, *check[:-1], "0" * 64, fail=True)
    for pos, pin_data in enumerate(pins):
        record = call(
            None,
            master,
            "--inspect-sealed-version",
            folder / pin_data["file"],
            pin_data["sealed_sha256"],
        )
        assert record["selection"] == selection[pos]
    rotate = ("--rekey-version-set", *check[1:], master)
    call(plan, master, *rotate, fail=True)
    call(plan, new, *rotate, fail=True, reserve=HIGH)
    extra = folder / "unexpected"
    extra.touch()
    call(None, master, *check, fail=True)
    extra.unlink()
    missing = folder / pins[1]["file"]
    missing.rename(root / "missing")
    call(plan, new, *rotate, fail=True)
    assert not plan.exists()
    (root / "missing").rename(missing)
    for altered in (
        list(reversed(pins)),
        [pins[0], pins[0]],
        [dict(pins[1], file="../outside.cv1")],
    ):
        changed = json.dumps(altered).encode()
        manifest.write_bytes(changed)
        call(None, master, *check, fail=True)
        if altered != list(reversed(pins)):
            call(None, master, *check[:-1], sha256(changed).hexdigest(), fail=True)
    manifest.write_bytes(raw)
    for point in ("version-staged", "set-staged", "set-published"):
        dest = root / point
        interrupt(dest, new, point, rotate)
        published = dest / "versions"
        assert published.exists() == (point == "set-published")
        if published.exists():
            # Only for testing the post-rename interruption. No independent
            # receipt exists yet, so this directory is not trusted in service.
            fingerprint = sha256((published / "manifest.json").read_bytes()).hexdigest()
            assert call(None, new, check[0], published, fingerprint)["verified"]
        assert call(None, master, *check)["verified"]
    next_set = root / "next"
    updated = call(next_set, new, *rotate)
    after = next_set / "versions"
    call(None, master, check[0], after, updated["manifest_sha256"], fail=True)
    assert call(None, new, check[0], after, updated["manifest_sha256"])["verified"]
    latest = json.loads((after / "manifest.json").read_bytes())
    assert {p["file"] for p in pins}.isdisjoint({p["file"] for p in latest})
    sealed = (after / latest[1]["file"], latest[1]["sealed_sha256"])
    assert call(None, new, "--inspect-sealed-version", *sealed) == meta
    dest = root / "extract-interruption"
    interrupt(dest, new, "body-staged", ["--extract-version", *sealed])
    assert (
        not (dest / "body").exists()
        and (dest / "body.partial").stat().st_mode & 0o077 == 0
    )
    assert (
        call(root / "retry", new, "--extract-version", *sealed)["sha256"]
        == meta["sha256"]
    )
    print(
        "Version set plan, order, absence, rotation and four process interruptions passed"
    )


def many_versions(root, versions, source, digest, archive, master, new):
    requested = [
        {"bucket": OBJ["Bucket"], "key": OBJ["Key"], "version_id": v} for v in versions
    ]
    export = root / "batch"
    call(
        export,
        master,
        "--seal-versions",
        source,
        digest,
        archive,
        selection=requested,
        fail=True,
    )
    assert not export.exists()
    requested.pop()
    plan = call(export, archive, "--plan-versions", source, digest, selection=requested)
    assert not export.exists() and plan["versions"] == 1000
    t0 = time.monotonic()
    receipt = call(
        export, master, "--seal-versions", source, digest, archive, selection=requested
    )
    t1 = time.monotonic()
    group = export / "versions"
    assert (
        receipt["versions"] == 1000 and receipt["bytes"] == plan["bytes"] == 1000 * 4096
    )
    assert (
        sum(f.stat().st_size for f in group.iterdir())
        < plan["estimated_required_bytes"]
    )
    assert call(None, master, "--check-version-set", group, receipt["manifest_sha256"])[
        "verified"
    ]
    t2 = time.monotonic()
    dest = root / "rotated-batch"
    result = call(
        dest, new, "--rekey-version-set", group, receipt["manifest_sha256"], master
    )
    t3 = time.monotonic()
    assert call(
        None, new, "--check-version-set", dest / "versions", result["manifest_sha256"]
    )["verified"]
    pins = json.loads((dest / "versions" / "manifest.json").read_bytes())
    assert len({p["file"] for p in pins}) == 1000
    restored = root / "scale-by-id"
    check_one = call(restored, new, "--recover-from-set", dest / "versions",
                     result["manifest_sha256"], selection=requested[499])
    assert check_one["legal_hold"] and (restored / "body").read_bytes() == (499).to_bytes(4, "big") * 1024
    for n in [0, 499, 999]:
        item = dest / "versions" / pins[n]["file"]
        body = root / f"body-{n}"
        meta = call(body, new, "--extract-version", item, pins[n]["sealed_sha256"])
        assert (
            meta["legal_hold"]
            and (body / "body").read_bytes() == n.to_bytes(4, "big") * 1024
        )
    print(
        f"1001 refused, 1000 held versions exported {t1 - t0:.3f}s, verified {t2 - t1:.3f}s, rotated {t3 - t2:.3f}s, verified and sampled"
    )


def transport(root, master, new, file, target, checked, previous):
    transfer = profile(root / "transit")
    final = profile(root / "final")
    dest = root / "split"
    split = "--split-version"
    join = "--join-version"
    check = "--check-version-parts"
    for bad in ("0", "8", "-1", "x"):
        call(dest, transfer, split, *target, new, bad, fail=True)
    call(dest, new, split, *target, new, "2", fail=True)
    call(dest, transfer, split, *target, new, "2", reserve=HIGH, fail=True)
    assert not dest.exists()
    split_args = [split, *target, new, "2"]
    interrupt(root / "interrupted-split", transfer, "set-staged", split_args)
    assert not (root / "interrupted-split" / "parts").exists()
    packet = call(dest, transfer, *split_args)
    assert packet["parts"] == 4 and packet["bytes"] == checked["bytes"]
    folder = dest / "parts"
    manifest = folder / "manifest.json"
    digest = packet["manifest_sha256"]
    args = (join, folder, digest, transfer)
    raw = manifest.read_bytes()
    pins = json.loads(raw)
    assert len(pins) == 4 and b"private/" not in raw
    assert sha256(raw).hexdigest() == digest
    assert call(None, transfer, check, folder, digest)["sha256"] == checked["sha256"]
    call(None, master, check, folder, digest, fail=True)
    call(None, transfer, "--check-version-set", folder, digest, fail=True)
    out = root / "joined"
    call(out, transfer, *args, fail=True)
    call(out, final, *args, reserve=HIGH, fail=True)
    call(out, final, join, folder, "0" * 64, transfer, fail=True)
    first = folder / pins[0]["file"]
    moved = root / first.name
    first.rename(moved)
    call(out, final, *args, fail=True)
    with moved.open("rb") as src:
        first.write_bytes(src.read(4096))
    call(out, final, *args, fail=True)
    moved.replace(first)

    def forged(items):
        body = json.dumps(items).encode()
        manifest.write_bytes(body)
        call(out, final, join, folder, sha256(body).hexdigest(), transfer, fail=True)
        manifest.write_bytes(raw)

    forged(pins[::-1])
    forged(pins + [pins[0]])
    forged([dict(pins[0], file="../file.cr1"), *pins[1:]])
    last = folder / pins[-1]["file"]
    last.rename(root / last.name)
    forged(pins[:-1])
    (root / last.name).rename(last)
    # Identical plaintext and object metadata, but a different encrypted parent.
    other = root / "other-parts"
    call(other, transfer, split, *file, master, "2")
    replace = json.loads((other / "parts" / "manifest.json").read_bytes())[0]
    first.rename(moved)
    sibling = folder / replace["file"]
    shutil.copyfile(other / "parts" / replace["file"], sibling)
    forged([replace, *pins[1:]])
    sibling.unlink()
    moved.rename(first)
    assert not out.exists()
    interrupted = root / "interrupted-join"
    interrupt(interrupted, final, "version-staged", args)
    assert not list(interrupted.glob("*.cv1"))
    united = pin(out, call(out, final, *args))
    call(out, final, *args, fail=True)
    assert call(None, final, "--inspect-sealed-version", *united) == call(
        None, new, "--inspect-sealed-version", *target
    )
    if previous != release:
        with patch.dict(call.__globals__, release=previous):
            assert call(None, final, "--check-sealed-version", *united) == checked
    print(
        "Four sealed parts, ordered reassembly, mixed parent, truncation, interruption and key change passed"
    )


def delegate(root, master, new, file, target, expected, checked):
    dest = root / "delegated"
    issue = "--seal-version-range"
    recipient = profile(root / "recipient")
    next_key = profile(root / "successor")
    bounds = list(expected)[2]
    header, data = expected[bounds]
    # Cover both full-body syntax and an overlong suffix.
    for bad in ("bytes=0-", "bytes=-999999999", "bytes=1-2,3-4"):
        call(dest, recipient, issue, *target, new, bad, fail=True)
    call(dest, new, issue, *target, new, bounds, fail=True)
    call(dest, recipient, issue, *target, new, bounds, fail=True, reserve=HIGH)
    call(dest, recipient, issue, *target, master, bounds, fail=True)
    assert not dest.exists()
    sealed = pin(dest, call(dest, recipient, issue, *target, new, bounds))
    assert sealed[0].suffix == ".cr1" and sealed[0].stat().st_size < MIB
    check = "--check-sealed-version"
    original = call(None, new, "--check-version-range", *target, bounds)
    subset = call(None, recipient, check, *sealed)
    for field in (
        "content_range",
        "object_sha256",
        "object_bytes",
        "offset",
        "legal_hold",
        "retain_until_ms",
        "bytes",
        "sha256",
    ):
        assert subset[field] == original[field], field
    assert (
        subset["parent_sealed_sha256"] == target[1]
        and subset["object_sha256"] == checked["sha256"]
    )
    assert subset["content_range"] == header and subset["bytes"] == len(data)
    call(None, recipient, check, *target, fail=True)
    call(None, recipient, check, *file, fail=True)
    call(None, new, check, *sealed, fail=True)
    invalid = root / "wrong-kind"
    call(invalid, recipient, "--extract-version", *sealed, fail=True)
    call(invalid, recipient, "--recover-version", *sealed, "bytes=1-2", fail=True)
    call(invalid, next_key, issue, *sealed, recipient, "bytes=1-2", fail=True)
    renamed = sealed[0].with_suffix(".cv1")
    shutil.copyfile(sealed[0], renamed)
    call(None, recipient, check, renamed, sealed[1], fail=True)
    renamed.unlink()
    side = sealed[0].with_suffix(".cr1-wal")
    side.touch()
    call(None, recipient, check, *sealed, fail=True)
    side.unlink()
    assert not invalid.exists()
    rotated = root / "rotate-slice"
    updated = pin(
        rotated, call(rotated, next_key, "--rekey-version", *sealed, recipient)
    )
    assert updated[0].suffix == ".cr1" and updated[1] != sealed[1]
    call(None, recipient, check, *updated, fail=True)
    result = call(root / "read-slice", next_key, "--recover-version", *updated)
    assert result["file"] == "range" and result["parent_sealed_sha256"] == target[1]
    assert (root / "read-slice" / "range").read_bytes() == data
    assert not (root / "read-slice" / "body").exists()
    print(
        "Separately keyed cross-part range, selective disclosure, isolated recovery and rotation passed"
    )


def recovery_ranges(root, master, new, file, target, empty, chunks, checked, expected):
    import fcntl

    delegate(root, master, new, file, target, expected, checked)

    recover = "--recover-version"
    probe = "--check-version-range"
    denied = root / "bad-span"
    length = checked["bytes"]
    # Reject invalid syntax, multiple ranges, empty suffixes and empty objects.
    for bounds in (
        "",
        "1-10",
        "bytes=2-1",
        "bytes=0-1,3-4",
        "bytes=-0",
        f"bytes={length}-",
        "bytes=18446744073709551616-",
    ):
        call(denied, new, recover, *target, bounds, fail=True)
    call(denied, master, recover, *empty, "bytes=0-", fail=True)
    call(denied, master, recover, *target, "bytes=0-1", fail=True)
    call(denied, new, recover, *target, "bytes=0-1", reserve=HIGH, fail=True)
    call(None, new, recover, *target, fail=True)
    call(None, new, probe, *target, fail=True)
    assert not denied.exists()
    assert call(root / "zero-resume", master, recover, *empty)["bytes"] == 0
    assert (root / "zero-resume" / "body").read_bytes() == b""
    for idx, (bounds, (content_range, data)) in enumerate(expected.items()):
        dest = root / f"range-{idx}"
        result = call(None, new, probe, *target, bounds)
        assert "file" not in result and result["content_range"] == content_range
        assert (
            result["object_sha256"] == checked["sha256"]
            and result["object_bytes"] == length
        )
        assert result["legal_hold"] and result["retention_mode"] == "COMPLIANCE"
        assert (
            result["bytes"] == len(data)
            and result["sha256"] == sha256(data).hexdigest()
        )
        restored = call(dest, new, recover, *target, bounds)
        assert restored == dict(result, file="range", reused_bytes=0)
        assert (dest / "range").read_bytes() == data and not (dest / "body").exists()
        assert not ((dest / "range").stat().st_mode & 0o077)
        call(dest, new, recover, *target, bounds, fail=True)
    args = [recover, *target, "bytes=4-1048579"]
    path = root / "resume"
    interrupt(path, new, "range-prefix", args)
    (stage,) = list(path.iterdir())
    prefix = stage.read_bytes()
    assert stage.name.endswith(".partial") and prefix == chunks[0][4 : 4 + 256 * 1024]
    for refused in [args[:-1], [*args[:-1], "bytes=5-1048580"]]:
        call(path, new, *refused, fail=True)
    call(path, master, recover, *file, args[-1], fail=True)
    call(path, new, *args, reserve=HIGH, fail=True)
    alias = root / "alias-dir"
    alias.symlink_to(path, target_is_directory=True)
    call(alias, new, *args, fail=True)
    stage.chmod(0o644)
    call(path, new, *args, fail=True)
    stage.chmod(0o600)
    hard = root / "linked"
    os.link(stage, hard)
    call(path, new, *args, fail=True)
    hard.unlink()
    stage.rename(hard)
    stage.symlink_to(hard)
    call(path, new, *args, fail=True)
    stage.unlink()
    hard.rename(stage)
    assert stage.read_bytes() == prefix
    stage.write_bytes(b"x" + prefix)
    call(path, new, *args, fail=True)
    assert stage.read_bytes() == b"x" + prefix and not (path / "range").exists()
    stage.write_bytes(prefix)
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        call(path, new, *args, fail=True)
    finally:
        os.close(fd)
    result = call(path, new, *args)
    assert result["reused_bytes"] == len(prefix) and result["offset"] == 4
    assert (path / "range").read_bytes() == chunks[0][4:1048580]
    assert not stage.exists()
    path = root / "full-resume"
    interrupt(path, new, "range-staged", [recover, *target])
    assert not (path / "body").exists()
    result = call(path, new, recover, *target)
    assert result["reused_bytes"] == length and result["sha256"] == checked["sha256"]
    assert result["file"] == "body" and "content_range" not in result
    print(
        "Verified SDK byte ranges, private stage, failed prefix, lock, rekey and interrupted resume"
    )


def main(root, large, scale):
    old, archive, master, new = [
        profile(root / x) for x in ("old", "archive", "master", "new")
    ]
    test_certificate(root / "old" / "cert", root / "old" / "private")
    (old.parent / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(old.parent / "cert"),
                "private_key": str(old.parent / "private"),
                "db_key_file": str(old.parent / "key"),
                "users": [],
                "protected_buckets": [],
                "hybrid_only": os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
            }
        )
    )
    live = root / "live"
    chunks = [b"known sensitive bytes" + os.urandom(5 * MIB), os.urandom(2 * MIB + 19)]
    if large:
        chunks = [os.urandom(16 * MIB) for _ in range(8)]
    h = sha256()
    previous = Path(os.getenv("CUTIE_SEALED_PREVIOUS", release)).resolve()
    with (
        patch("recovery.release", previous),
        server(live, security=old.parent, error_log=subprocess.DEVNULL) as (s3, _),
    ):
        s3.create_bucket(Bucket=OBJ["Bucket"], ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="ordinary")
        s3.create_bucket(Bucket="another", ObjectLockEnabledForBucket=True)
        for _ in range(3):
            s3.put_object(Bucket="another", Key=OBJ["Key"], Body=b"same")
        if scale:
            versions = [
                s3.put_object(
                    **OBJ,
                    Body=n.to_bytes(4, "big") * 1024,
                    ObjectLockLegalHoldStatus="ON",
                )["VersionId"]
                for n in range(1001)
            ]
        zero = s3.put_object(**OBJ, Body=b"")["VersionId"]
        retention = (datetime.now(UTC) + timedelta(days=2)).replace(microsecond=0)
        upload = dict(
            **OBJ,
            UploadId=s3.create_multipart_upload(
                **OBJ,
                ObjectLockLegalHoldStatus="ON",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retention,
            )["UploadId"],
        )
        parts = []
        for n, data in enumerate(chunks, 1):
            h.update(data)
            tag = s3.upload_part(**upload, PartNumber=n, Body=data)["ETag"]
            parts.append({"PartNumber": n, "ETag": tag})
        held = s3.complete_multipart_upload(**upload, MultipartUpload={"Parts": parts})
        s3.put_object(**OBJ, Body=b"replacement")
        marker = s3.delete_object(**OBJ)["VersionId"]
        if scale:
            pages = list(s3.get_paginator("list_object_versions").paginate(
                Bucket=OBJ["Bucket"], PaginationConfig={"PageSize": 1000}
            ))
            assert len(pages) == 2 and pages[0]["DeleteMarkers"][0]["VersionId"] == marker
            ids = [item["VersionId"] for page in pages for item in page["Versions"]]
            assert len(ids) == 1004 and ids[1:] == [held["VersionId"], zero, *reversed(versions)]
        if previous == Path(release).resolve() and not scale:
            page = s3.list_object_versions(Bucket=OBJ["Bucket"], EncodingType="url", MaxKeys=1)
            latest = page["DeleteMarkers"][0]
            assert latest["IsLatest"] and latest["VersionId"] == marker
            assert latest["Key"] == page["NextKeyMarker"] == quote(OBJ["Key"])
            older = s3.list_object_versions(
                Bucket=OBJ["Bucket"], EncodingType="url", KeyMarker=OBJ["Key"],
                VersionIdMarker=page["NextVersionIdMarker"]
            )
            assert len(older["Versions"]) == 3
            assert all(
                item["Key"] == latest["Key"] and item["Owner"] == latest["Owner"] and not item["IsLatest"]
                for item in older["Versions"]
            )
        expected = {}
        boundary = len(chunks[0])
        for bounds in (
            "bytes=0-0",
            "bytes=-77",
            f"bytes={boundary - 9}-{boundary + 16}",
            f"bytes={sum(map(len, chunks)) - 12}-",
            f"bytes={sum(map(len, chunks)) - 7}-999999999",
        ):
            result = s3.get_object(**OBJ, VersionId=held["VersionId"], Range=bounds)
            assert result["ResponseMetadata"]["HTTPStatusCode"] == 206
            expected[bounds] = (result["ContentRange"], result["Body"].read())
        packet = call(
            root / "generation", archive, "--snapshot", live / "cutie.db", old
        )
    source = root / "generation" / "cutie.db"
    if scale:
        many_versions(
            root, versions, source, packet["snapshot_sha256"], archive, master, new
        )
    selector = {
        "bucket": OBJ["Bucket"],
        "key": OBJ["Key"],
        "version_id": held["VersionId"],
    }
    args = ("--seal-version", source, packet["snapshot_sha256"], archive)
    if not large:
        bucket_versions(root, args, master, new, selector, sum(map(len, chunks)), scale)
    denied = root / "refused"
    for bad in (
        dict(selector, version_id=marker),
        dict(selector, key="missing"),
        dict(selector, extra=True),
        dict(selector, version_id=""),
    ):
        call(denied, master, *args, selection=bad, fail=True)
    call(
        denied,
        master,
        args[0],
        source,
        "0" * 64,
        archive,
        selection=selector,
        fail=True,
    )
    call(denied, master, *args[:-1], old, selection=selector, fail=True)
    call(denied, master, *args, selection=selector, reserve=HIGH, fail=True)
    call(None, master, *args, selection=selector, fail=True)
    assert not denied.exists()
    blank = root / "empty"
    empty = pin(
        blank, call(blank, master, *args, selection=dict(selector, version_id=zero))
    )
    call(root / "zero", master, "--extract-version", *empty)
    assert (root / "zero" / "body").read_bytes() == b""
    folder = root / "sealed"
    file, digest = pin(folder, call(folder, master, *args, selection=selector))
    call(folder, master, *args, selection=selector, fail=True)
    check = "--check-sealed-version"
    checked = call(None, master, check, file, digest)
    assert (
        checked["verified"]
        and checked["legal_hold"]
        and checked["sha256"] == h.hexdigest()
    )
    assert (
        checked["retention_mode"] == "COMPLIANCE"
        and checked["retain_until_ms"] == int(retention.timestamp()) * 1000
    )
    meta = call(None, master, "--inspect-sealed-version", file, digest)
    assert (
        meta["selection"] == selector
        and meta["snapshot_sha256"] == packet["snapshot_sha256"]
    )
    assert meta["etag"].strip('"') == held["ETag"].strip('"')
    if not large:
        batch(
            root, args, master, new, [dict(selector, version_id=zero), selector], meta
        )
    call(denied, master, "--rekey-version", file, digest, master, fail=True)
    for command in ("--extract-version", "--rekey-version"):
        suffix = [master] if command == "--rekey-version" else []
        call(denied, master, command, file, digest, *suffix, fail=True, reserve=HIGH)
    call(denied, new, "--extract-version", file, digest, fail=True)
    call(denied, master, "--extract-version", file, "0" * 64, fail=True)
    alias = root / file.name
    alias.symlink_to(file)
    call(None, master, check, alias, digest, fail=True)
    side = file.with_suffix(".cv1-wal")
    side.touch()
    call(None, master, check, file, digest, fail=True)
    side.unlink()
    bad = root / "bad"
    bad.mkdir()
    swapped = bad / empty[0].name
    shutil.copyfile(file, swapped)
    call(None, master, check, swapped, digest, fail=True)
    damaged = bad / file.name
    swapped.rename(damaged)
    with damaged.open("r+b") as f:
        f.seek(8192)
        byte = f.read(1)[0]
        f.seek(8192)
        f.write(bytes([byte ^ 1]))
    with damaged.open("rb") as f:
        import hashlib

        changed = hashlib.file_digest(f, "sha256").hexdigest()
    call(denied, master, "--extract-version", damaged, changed, fail=True)
    call(denied, master, "--recover-version", damaged, changed, "bytes=-7", fail=True)
    assert not denied.exists()
    dest = root / "rekeyed"
    target = pin(dest, call(dest, new, "--rekey-version", file, digest, master))
    assert target[0].name != file.name and target[1] != digest
    call(None, master, check, *target, fail=True)
    assert call(None, new, "--inspect-sealed-version", *target) == meta
    assert call(None, master, check, file, digest) == checked
    if os.name == "posix" and not large:
        transport(root, master, new, (file, digest), target, checked, previous)
        recovery_ranges(
            root, master, new, (file, digest), target, empty, chunks, checked, expected
        )
    elif large:
        for i, (bounds, (content_range, data)) in enumerate(expected.items()):
            dest = root / f"sample-{i}"
            restored = call(dest, new, "--recover-version", *target, bounds)
            assert (
                restored["content_range"] == content_range
                and (dest / "range").read_bytes() == data
            )
    output = root / "output"
    call(output, new, "--extract-version", *target)
    call(output, new, "--extract-version", *target, fail=True)
    assert (output / "body").stat().st_mode & 0o077 == 0
    with (output / "body").open("rb") as f:
        for data in chunks:
            assert f.read(len(data)) == data
        assert not f.read(1)
    with server(live, security=old.parent, error_log=subprocess.DEVNULL) as (s3, _):
        try:
            s3.delete_object(**OBJ, VersionId=held["VersionId"])
        except ClientError as e:
            assert e.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("lost hold")
    print(
        "Sealed version, empty and multipart history, COMPLIANCE, hold, corruption, key rotation and extraction passed",
        checked["bytes"],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--large", action="store_true")
    group.add_argument("--scale", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp).resolve(), options.large, options.scale)
