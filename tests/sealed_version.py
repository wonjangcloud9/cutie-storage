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


def call(dest, profile_path, *args, selection=None, fail=False, reserve="1"):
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
        [release, *args],
        env=env,
        input=json.dumps(selection).encode(),
        timeout=120,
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
    assert not denied.exists()
    dest = root / "rekeyed"
    target = pin(dest, call(dest, new, "--rekey-version", file, digest, master))
    assert target[0].name != file.name and target[1] != digest
    call(None, master, check, *target, fail=True)
    assert call(None, new, "--inspect-sealed-version", *target) == meta
    assert call(None, master, check, file, digest) == checked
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
