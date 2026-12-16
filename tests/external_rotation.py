"""Utilities for the isolated external body recovery harness."""

import json
import os
import shutil
import subprocess

from recovery import test_binary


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
        [test_binary(), "--ignored", "--exact", "recovery::external::experiment", "--nocapture"],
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
