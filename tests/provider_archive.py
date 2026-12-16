"""Temporary encrypted archive shared by loopback KMS and software PKCS#11 fixtures."""
import hashlib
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
        self.env = dict(env)
        self.env.pop("CUTIE_ACCESS_KEY", None)
        self.env.pop("CUTIE_SECRET_KEY", None)
        self.archive = archive
        self.tool = [sys.executable, "tools/standby.py", "--key-file", transfer, "--stream", "provider"]
        self.first = self.capture(source, 1)

    def capture(self, source, number):
        snapshot = self.archive.parent / f"snapshot-{number}"
        settings = dict(self.env, CUTIE_DATA=str(snapshot))
        receipt = subprocess.check_output(
            [binary, "--snapshot", source / "cutie.db", settings["CUTIE_SECURITY_FILE"]],
            env=settings, timeout=40)
        manifest = json.loads(receipt.splitlines()[-1])
        sha = manifest["snapshot_sha256"]
        pin = ["--generation", str(number), "--sha256", sha]
        previous = [] if number == 1 else ["--previous", self.first]
        packet = subprocess.check_output([*self.tool, "send", snapshot / "cutie.db", *pin, *previous],
                                         env=settings, timeout=15)
        result = subprocess.run([*self.tool, "receive", "--root", self.archive, "--binary", binary,
                                 "--max-bytes", str(manifest["bytes"])], input=packet, env=settings,
                                check=True, stdout=subprocess.PIPE, timeout=40)
        assert json.loads(result.stdout)["snapshot_sha256"] == sha
        return sha

    def advance(self, source):
        self.latest = self.capture(source, 2)
        assert self.latest != self.first

    def restore(self, dest: Path, *, refuse=False, earlier=False):
        command = [*self.tool, "restore-point" if earlier else "restore", "--root", self.archive,
                   "--binary", binary, "--generation", "2", "--sha256", self.latest, "--dest", dest]
        if earlier:
            command.extend(["--point-generation", "1", "--point-sha256", self.first])
        result = subprocess.run(command, capture_output=True, env=self.env, timeout=40)
        if refuse:
            assert result.returncode and not result.stdout and not (dest / "cutie.db").exists()
            assert b"database key provider" in result.stderr
        else:
            assert not result.returncode, result.stderr
            report = json.loads(result.stdout)
            assert report["snapshot_sha256"] == self.latest and report["verified_generations"] == 2
            if earlier:
                assert report["restored_generation"] == 1 and report["restored_sha256"] == self.first
            with (dest / "cutie.db").open("rb") as f:
                assert hashlib.file_digest(f, "sha256").hexdigest() == (self.first if earlier else self.latest)
