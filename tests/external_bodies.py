"""Test-only SQLCipher body files and catalog, using a fresh directory per crash."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from external_rotation import check_range, destination, external_binary, install_reader_profile, rotate


def run(root, mode, data=None, fault="", status=0, *, binary=None):
    env = dict(os.environ, CUTIE_TEST_FAULT=fault, CUTIE_EXPERIMENT_DIR=str(root),
               CUTIE_EXPERIMENT_MODE=mode)
    args = [binary or external_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"]
    res = subprocess.run(args, env=env, capture_output=True, timeout=180,
                         **({"input": data} if isinstance(data, bytes) else {"stdin": data}))
    assert res.returncode == status, (mode, fault, res.returncode, res.stderr[-500:])
    assert b"1 passed" in res.stdout or status
    return re.findall(r"verified (\d+) ([0-9a-f]{64})", res.stdout.decode())


def expected(data):
    return str(len(data)), hashlib.sha256(data).hexdigest()


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).resolve()
    key = root / "key"
    key.write_bytes(os.urandom(32))
    base = root / "base"
    base.mkdir()
    (base / "profile.json").write_text(json.dumps(dict(certificate="unused", private_key="unused",
        db_key_file=str(key), hybrid_only=False, users=[], protected_buckets=[])))
    # A repeated plaintext has the same length and SHA256. Copying its first
    # encrypted file over the second must still fail before publishing a rotation.
    twins = root / "twins"
    shutil.copytree(base, twins)
    run(twins, "init")
    payload = b"same private bytes" * 2000
    run(twins, "write", payload)
    left, = twins.glob("v2-*.body")
    run(twins, "write", payload)
    right, = set(twins.glob("v2-*.body")) - {left}
    assert run(twins, "verify") == [expected(payload)] * 2
    shutil.copyfile(left, right)
    run(twins, "verify", status=87)
    check_range(twins, 1, 0, 1, payload[:1])
    check_range(twins, 2, 0, 1)
    refused = destination(twins, root / "refused")
    rotate(twins, refused, status=87)
    assert not (refused / "db").exists()
    print("Identical plaintext swap rejected before external generation publication")
    if prior := os.getenv("CUTIE_PRE_EXTERNAL_TEST"):
        legacy = root / "legacy"
        shutil.copytree(base, legacy)
        run(legacy, "init", binary=prior)
        run(legacy, "write", payload, binary=prior)
        original, = legacy.glob("*.body")
        assert len(original.stem) == 48
        assert run(legacy, "verify") == [expected(payload)]
        run(legacy, "write", b"")
        run(legacy, "verify", status=87, binary=prior)
        assert run(legacy, "verify") == [expected(payload), expected(b"")]
        upgraded = destination(legacy, root / "upgraded")
        rotate(legacy, upgraded, size=len(payload))
        install_reader_profile(upgraded)
        assert len(list((upgraded/"db").glob("v2-*.body"))) == 2
        assert run(upgraded/"db", "verify") == [expected(payload), expected(b"")]
        assert original.exists() and run(legacy, "verify") == [expected(payload), expected(b"")]
        print("Prior catalog, mixed key formats and empty-body migration passed")
    if previous := os.getenv("CUTIE_PRE_RANGE_TEST"):
        prior = root / "before-index"
        shutil.copytree(base, prior)
        run(prior, "init", binary=previous)
        data = os.urandom(2**20)
        run(prior, "write", data, binary=previous)
        assert check_range(prior, 1, 5, 12, data[5:12], legacy=True) == len(data)
        run(prior, "write", data)
        assert check_range(prior, 1, 5, 12, data[5:12], legacy=True) == len(data)
        assert check_range(prior, 2, 5, 12, data[5:12]) < len(data)
        fresh = destination(prior, root / "rebuilt")
        rotate(prior, fresh, size=2 * len(data))
        install_reader_profile(fresh)
        assert check_range(fresh / "db", 1, 5, 12, data[5:12]) < len(data)
        print("Pre-index full scan, mixed generation and rebuilt range index passed")
    run(base, "init")
    old = b"private-previous-body" * 20000
    new = b"private-replacement" * 19000
    run(base, "write", old)
    first, = base.glob("*.body")
    assert old[:100] not in first.read_bytes()
    assert run(base, "verify") == [expected(old)]
    for point in ["writing", "file-synced", "link-synced", "before-reference",
                  "range-index", "before-reference-commit", "after-reference-commit"]:
        test = root / point
        shutil.copytree(base, test)
        run(test, "write", new, point, 86)
        visible = [expected(old)]
        if point == "after-reference-commit":
            visible.append(expected(new))
        assert run(test, "verify") == visible
        assert len(list(test.glob("*.body"))) == (1 if point in ["writing", "file-synced"] else 2)
        assert (test / first.name).read_bytes() == first.read_bytes()
        run(test, "write", b"retry")
        assert run(test, "verify") == visible + [expected(b"retry")]
    run(base, "write", new)
    restored = root / "restored"
    shutil.copytree(base, restored)
    assert run(restored, "verify") == [expected(old), expected(new)]
    for start, end in [(0, 1), (17, 300123), (len(old)-9, len(old)), (0, len(old))]:
        check_range(restored, 1, start, end, old[start:end])
    for start, end in [(-1, 5), (0, 0), (7, 6), (0, len(old)+1)]:
        check_range(restored, 1, start, end)
    check_range(restored, 3, 0, 1)
    body = restored / first.name
    body.unlink()
    check_range(restored, 1, 0, 5)
    run(restored, "verify", status=87)
    other, = restored.glob("*.body")
    shutil.copyfile(other, body)
    run(restored, "verify", status=87)
    shutil.copyfile(first, body)
    with body.open("r+b") as data:
        data.seek(5000)
        byte = data.read(1)
        data.seek(5000)
        data.write(bytes([byte[0] ^ 1]))
    run(restored, "verify", status=87)
    original = key.read_bytes()
    key.write_bytes(os.urandom(32))
    run(base, "verify", status=87)
    key.write_bytes(original)
    print("Seven external body interruptions, retry, cold restore, missing/swapped/corrupt body and wrong key passed")
    for fault in ["rotate-chunk", "rotate-body", "range-index", "rotate-verified", "rotate-published"]:
        dest = destination(base, root / ("rotation-" + fault))
        rotate(base, dest, fault=fault, status=86)
        if fault == "rotate-published":
            install_reader_profile(dest)
            assert run(dest / "db", "verify") == [expected(old), expected(new)]
        else:
            assert (dest / "staging").is_dir() and not (dest / "db").exists()
        rotate(base, dest, status=87)
        assert run(base, "verify") == [expected(old), expected(new)]
    same = destination(base, root / "same-key", same_key=True)
    rotate(base, same, status=87)
    damaged = destination(restored, root / "damaged")
    rotate(restored, damaged, status=87)
    assert not (damaged / "db").exists()
    rotated = destination(base, root / "rotation")
    rotate(base, rotated, size=len(old) + len(new))
    install_reader_profile(rotated)
    assert run(rotated / "db", "verify") == [expected(old), expected(new)]
    assert (rotated / "db" / first.name).read_bytes() != first.read_bytes()
    (rotated / "db" / "profile.json").write_bytes((base / "profile.json").read_bytes())
    run(rotated / "db", "verify", status=87)
    print("External key rotation, five interruption boundaries, wrong key, damaged input and no-clobber passed")
    if "--large" in sys.argv or "--gib" in sys.argv:
        mib = 1025 if "--gib" in sys.argv else 513
        sha = hashlib.sha256()
        with tempfile.TemporaryFile(dir=root) as stream:
            for _ in range(mib):
                block = os.urandom(1024 * 1024)
                stream.write(block)
                sha.update(block)
            start = (mib - 1) * 1024**2 - 7
            stream.seek(start)
            boundary = stream.read(23)
            stream.seek(0)
            run(base, "write", stream)
        clone = root / "large"
        destination(base, clone)
        rotate(base, clone, size=len(old) + len(new) + mib * 1024**2)
        install_reader_profile(clone)
        assert run(clone / "db", "verify") == [expected(old), expected(new), (str(mib * 1024**2), sha.hexdigest())]
        for location in (base, clone / "db"):
            fetched = check_range(location, 3, start, start + len(boundary), boundary)
            assert fetched == 2 * 256 * 1024
        print(f"{mib} MiB encrypted body and rekeyed copy matched SHA256, {fetched} chunk bytes for 23 bytes")
