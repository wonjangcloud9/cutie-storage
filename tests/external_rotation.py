"""Utilities for the isolated external body recovery harness."""

import hashlib
import json
import os
import shutil
import subprocess
import sys

from recovery import test_binary


def external_binary():
    return test_binary(optimized="--gib" in sys.argv or "--large" in sys.argv)


def destination(source, dest, *, same_key=False):
    dest.mkdir()
    profile = json.loads((source / "profile.json").read_text())
    if (source / "cert").is_file():
        shutil.copyfile(source / "cert", dest / "cert")
    if not same_key:
        (dest / "key").write_bytes(os.urandom(32))
        profile["db_key_file"] = str(dest / "key")
    (dest / "profile.json").write_text(json.dumps(profile))
    return dest


def rotate(source, dest, *, mirrors=False, fault="", status=0, size=None):
    env = dict(
        os.environ,
        CUTIE_TEST_FAULT=fault,
        CUTIE_EXPERIMENT_DIR=str(source),
        CUTIE_EXPERIMENT_MODE="rotate-mirrors" if mirrors else "rotate",
        CUTIE_EXPERIMENT_DEST=str(dest),
    )
    result = subprocess.run(
        [external_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"],
        env=env,
        capture_output=True,
        timeout=360,
    )
    assert result.returncode == status, (fault, result.returncode, result.stderr[-300:])
    if size is not None:
        assert f"rotated bytes {size}\n".encode() in result.stdout
    assert b"private-name" not in result.stdout + result.stderr


def install_reader_profile(dest):
    # Never copy key material into the backup. The test reader locates the
    # external test key via this disposable profile.
    shutil.copyfile(dest / "profile.json", dest / "db" / "profile.json")


def check_range(root, seq, start, end, expected=None, *, mirror=False, legacy=False):
    env = dict(
        os.environ,
        CUTIE_EXPERIMENT_MODE="mirror-range" if mirror else "range",
        CUTIE_EXPERIMENT_DIR=str(root),
        CUTIE_EXPERIMENT_SEQ=str(seq),
        CUTIE_EXPERIMENT_START=str(start),
        CUTIE_EXPERIMENT_END=str(end),
    )
    result = subprocess.run(
        [external_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"],
        env=env, capture_output=True, timeout=60,
    )
    if expected is None:
        assert result.returncode == 87 and b"range " not in result.stdout, result.stderr
        return
    assert result.returncode == 0, result.stderr
    line, = [line for line in result.stdout.splitlines() if line.startswith(b"range ")]
    _, count, digest = line.split()
    assert digest.decode() == hashlib.sha256(expected).hexdigest()
    if not legacy:
        assert end - start <= int(count) <= end - start + 2 * (256 * 1024 - 1)
    return int(count)
