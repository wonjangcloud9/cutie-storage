"""Verify preflight behavior against a fake Docker CLI, without a running daemon."""
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    script = root / "import_image.sh"
    shutil.copy("tools/import_image.sh", script)
    revision = "a" * 40
    (root / "REVISION").write_text(revision)
    (root / "PLATFORM").write_text("linux-amd64")
    (root / "IMAGE_ID").write_text("sha256:abc")
    (root / "image.tar").write_bytes(b"fixture")
    docker = root / "docker"
    docker.write_text("""#!/bin/sh
case "$1 $2" in
    'version --format') echo "$PLATFORM";;
    'image ls') echo "$EXISTING";;
    'load -i') touch loaded;;
    'image inspect') echo "$PLATFORM $(cat REVISION) ${EXISTING:-sha256:abc}";;
    *) exit 1;;
esac
""")
    docker.chmod(0o700)
    (root / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((root / name).read_bytes()).hexdigest()}  {name}\n"
        for name in ("REVISION", "PLATFORM", "IMAGE_ID", "image.tar")
    ))

    def check(success, loaded, platform="linux-amd64", existing=""):
        (root / "loaded").unlink(missing_ok=True)
        env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                   PLATFORM=platform, EXISTING=existing)
        result = subprocess.run([script], env=env, capture_output=True)
        assert (result.returncode == 0) == success, result
        assert (root / "loaded").exists() == loaded, result

    check(True, True)
    check(True, False, existing="sha256:abc")
    check(False, False, existing="sha256:other")
    check(False, False, platform="linux-arm64")
    (root / "image.tar").write_bytes(b"corrupt")
    check(False, False)
    print("Import preflight passed")
