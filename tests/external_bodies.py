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

from recovery import test_binary
from external_rotation import destination, install_reader_profile, rotate


def run(root, mode, data=None, fault="", status=0, *, binary=None):
    env = dict(os.environ, CUTIE_TEST_FAULT=fault, CUTIE_EXPERIMENT_DIR=str(root),
               CUTIE_EXPERIMENT_MODE=mode)
    args = [binary or test_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"]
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
    for _ in range(2):
        run(twins, "write", payload)
    left, right = twins.glob("v2-*.body")
    assert run(twins, "verify") == [expected(payload)] * 2
    shutil.copyfile(left, right)
    run(twins, "verify", status=87)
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
    run(base, "init")
    old = b"private-previous-body" * 20000
    new = b"private-replacement" * 19000
    run(base, "write", old)
    first, = base.glob("*.body")
    assert old[:100] not in first.read_bytes()
    assert run(base, "verify") == [expected(old)]
    for point in ["writing", "file-synced", "link-synced", "before-reference",
                  "before-reference-commit", "after-reference-commit"]:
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
    body = restored / first.name
    body.unlink()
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
    print("Six external body interruptions, retry, cold restore, missing/swapped/corrupt body and wrong key passed")
    for fault in ["rotate-chunk", "rotate-body", "rotate-verified", "rotate-published"]:
        dest = destination(base, root / fault)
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
    print("External key rotation, four interruption boundaries, wrong key, damaged input and no-clobber passed")
    if "--large" in sys.argv:
        sha = hashlib.sha256()
        with tempfile.TemporaryFile(dir=root) as stream:
            for _ in range(513):
                block = os.urandom(1024 * 1024)
                stream.write(block)
                sha.update(block)
            stream.seek(0)
            run(base, "write", stream)
        clone = root / "large"
        destination(base, clone)
        rotate(base, clone, size=len(old) + len(new) + 513 * 1024**2)
        install_reader_profile(clone)
        assert run(clone / "db", "verify") == [expected(old), expected(new), (str(513 * 1024 * 1024), sha.hexdigest())]
        print("513 MiB encrypted external body rekey and cold restore matched independent SHA256")
