"""Temporary encrypted archive shared by loopback KMS and software PKCS#11 fixtures."""
import json
from pathlib import Path
import secrets
import subprocess
import sys

from local_store import binary


class ProviderArchive:
    def __init__(self, root, source, env):
        transfer = root / "transfer"
        transfer.write_bytes(secrets.token_bytes(32))
        transfer.chmod(0o600)
        archive = root / "archive"
        archive.mkdir(mode=0o700)
        snapshot = root / "snapshot"
        settings = dict(env, CUTIE_DATA=str(snapshot))
        settings.pop("CUTIE_ACCESS_KEY", None)
        settings.pop("CUTIE_SECRET_KEY", None)
        receipt = subprocess.check_output(
            [binary, "--snapshot", source / "cutie.db", settings["CUTIE_SECURITY_FILE"]],
            env=settings, timeout=40)
        manifest = json.loads(receipt.splitlines()[-1])
        self.sha = manifest["snapshot_sha256"]
        tool = [sys.executable, "tools/standby.py", "--key-file", transfer, "--stream", "provider"]
        pin = ["--generation", "1", "--sha256", self.sha]
        packet = subprocess.check_output([*tool, "send", snapshot / "cutie.db", *pin], env=settings, timeout=15)
        result = subprocess.run([*tool, "receive", "--root", archive, "--binary", binary,
                                 "--max-bytes", str(manifest["bytes"])], input=packet, env=settings,
                                check=True, stdout=subprocess.PIPE, timeout=40)
        assert json.loads(result.stdout)["snapshot_sha256"] == self.sha
        self.command = [*tool, "restore", "--root", archive, "--binary", binary, *pin]
        self.env = settings

    def restore(self, dest: Path, *, refuse=False):
        result = subprocess.run([*self.command, "--dest", dest], capture_output=True, env=self.env, timeout=40)
        if refuse:
            assert result.returncode and not result.stdout and not (dest / "cutie.db").exists()
            assert b"database key provider" in result.stderr
        else:
            assert not result.returncode, result.stderr
            assert json.loads(result.stdout)["snapshot_sha256"] == self.sha
            assert (dest / "cutie.db").is_file()
