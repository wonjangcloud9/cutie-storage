"""Temporary encrypted archive shared by loopback KMS and software PKCS#11 fixtures."""
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys

from local_store import binary


class ProviderArchive:
    def __init__(self, root, source, env, *, primary=None, resume=False):
        self.resume = resume
        self.primary = primary or env["CUTIE_SECURITY_FILE"]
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

    def capture(self, source, number, incremental=False):
        snapshot = self.archive.parent / f"snapshot-{number}"
        settings = dict(self.env, CUTIE_DATA=str(snapshot))
        base = self.archive.parent / "snapshot-1" / "cutie.db"
        previous = [] if number == 1 else ["--previous", self.first]
        if incremental:
            previous.extend(["--base", base])
        drill = [sys.executable, "tools/recovery_drill.py", *self.tool[2:]]
        point = self.archive.parent / f"capture-{number}.json"
        receipt = subprocess.check_output(
            [*drill, "capture", "--source", source / "cutie.db", "--source-profile", self.primary,
             "--binary", binary, "--dest", snapshot, "--generation", str(number), *previous],
            env=settings, timeout=40)
        point.write_bytes(receipt)
        point.chmod(0o600)
        manifest = json.loads(receipt)
        sha = manifest["snapshot_sha256"]
        assert manifest["generation"] == number and not manifest["idle"]
        pin = ["--generation", str(number), "--sha256", sha]
        if number == 2:
            nonce = secrets.token_hex(32)
            wire = subprocess.check_output(
                [*self.tool, "receipt", "--root", self.archive, "--challenge", nonce], env=settings, timeout=30)
            gap = subprocess.run(
                [*drill, "gap", "--challenge", nonce, "--generation", "1", "--sha256", self.first, "--base", base,
                 "--capture-file", self.archive.parent / "capture-1.json", "--next-capture", point,
                 "--next-sha256", sha, "--next-db", snapshot / "cutie.db", "--binary", binary],
                input=wire, env=settings, capture_output=True, check=False, timeout=45)
            assert gap.returncode == 3, gap.stderr
            changes = json.loads(gap.stdout)["changes"]
            assert changes and changes.keys() & {"objects", "history", "delete_markers", "upload_parts"}, changes
            print("Verified source changes before transfer of generation", number)
        sender = [*self.tool, "send", snapshot / "cutie.db", *pin, *previous]
        packet = subprocess.check_output(sender, env=settings, timeout=15)
        receiver = [*self.tool, "receive", "--root", self.archive, "--binary", binary,
                    "--max-bytes", str(manifest["bytes"])]
        if self.resume:
            receiver.append("--resumable")
            interrupted = subprocess.run(receiver, input=packet[:len(packet)//2], env=settings,
                                         check=False, capture_output=True, timeout=40)
            assert interrupted.returncode and not interrupted.stdout
            progress = json.loads(subprocess.check_output(
                [*self.tool, "resume-info", "--root", self.archive], env=settings, timeout=15))
            assert progress["snapshot_sha256"] == sha and progress["delta"] == incremental
            assert progress["resume_offset"] > 0
            packet = subprocess.check_output([*sender, "--resume-token", progress["resume_token"]],
                                             env=settings, timeout=15)
            print("Resuming encrypted generation", number, "at", progress["resume_offset"])
        result = subprocess.run(receiver, input=packet, env=settings,
                                check=True, stdout=subprocess.PIPE, timeout=40)
        assert json.loads(result.stdout)["snapshot_sha256"] == sha
        if self.resume:
            proof_path = self.archive.parent / f"restore-{number}.json"
            evidence = subprocess.check_output(
                [*drill, "drill", *pin, "--capture-file", point, "--root", self.archive, "--binary", binary,
                 "--dest", self.archive.parent / f"trial-{number}"], env=settings, timeout=45)
            proof_path.write_bytes(evidence)
            proof_path.chmod(0o600)
            nonce = secrets.token_hex(32)
            proof = subprocess.check_output(
                [*self.tool, "receipt", "--root", self.archive, "--challenge", nonce], env=settings, timeout=30)
            checked = subprocess.check_output(
                [*self.tool, "check-receipt", *pin, "--challenge", nonce], env=settings, input=proof, timeout=15)
            assert json.loads(checked)["status"] == "current"
            print("Verified receiver receipt for generation", number)
            nonce = secrets.token_hex(32)
            proof = subprocess.check_output(
                [*self.tool, "receipt", "--root", self.archive, "--challenge", nonce], env=settings, timeout=30)
            health = subprocess.check_output(
                [*drill, "check", *pin, "--challenge", nonce, "--capture-file", point, "--drill-file", proof_path,
                 "--max-point-age", "900", "--max-drill-age", "300", "--max-restore", "60"],
                env=settings, input=proof, timeout=15)
            assert json.loads(health)["healthy"]
            print("Verified recovery age and restore time for generation", number)
        return sha

    def seal_version(self, obj, version, data, *, destination_profile=None):
        folder = self.archive.parent / "sealed"
        selection = dict(bucket=obj["Bucket"], key=obj["Key"], version_id=version)
        reply = subprocess.check_output(
            [binary, "--seal-version", self.archive / "0000000000000001" / "cutie.db",
             self.first, self.env["CUTIE_SECURITY_FILE"]],
            env=dict(self.env, CUTIE_DATA=str(folder),
                     CUTIE_SECURITY_FILE=str(destination_profile or self.env["CUTIE_SECURITY_FILE"])),
            input=json.dumps(selection).encode(), timeout=40)
        receipt = json.loads(reply)
        assert receipt["sha256"] == hashlib.sha256(data).hexdigest()
        self.version = (folder / receipt["file"], receipt["sealed_sha256"])
        self.expected = data

    def seal_bucket(self, obj, version, count):
        root = self.archive.parent
        delivery = root / "delivery.key"
        delivery.write_bytes(secrets.token_bytes(32))
        delivery.chmod(0o600)
        profile = root / "delivery.json"
        profile.write_text(json.dumps({"db_key_file": str(delivery)}))
        folder = root / "bucket-set"
        self.delivery_env = dict(self.env, CUTIE_SECURITY_FILE=str(profile))
        self.delivery_env.pop("CUTIE_DATA", None)
        self.bucket_input = json.dumps({"bucket": obj["Bucket"]}).encode()
        self.bucket_source = [self.archive / "0000000000000001" / "cutie.db",
                              self.first, self.env["CUTIE_SECURITY_FILE"]]
        response = subprocess.check_output(
            [binary, "--seal-bucket-versions", *self.bucket_source],
            env=dict(self.delivery_env, CUTIE_DATA=str(folder)), input=self.bucket_input, timeout=40)
        receipt = json.loads(response)
        assert receipt["versions"] == count
        self.bundle = [folder / "versions", receipt["manifest_sha256"]]
        self.selector = dict(bucket=obj["Bucket"], key=obj["Key"], version_id=version)

    def rotate_delivery(self, command):
        root = self.archive.parent
        profile = root / "renewal.json"
        profile.write_text(json.dumps({"db_key_command": command, "db_key_timeout_seconds": 8}))
        self.renewal = dict(self.delivery_env, CUTIE_SECURITY_FILE=str(profile))
        output = root / "rotated-set"
        source = [*self.bundle, self.delivery_env["CUTIE_SECURITY_FILE"]]
        receipt = subprocess.check_output(
            [binary, "--rekey-version-set", *source],
            env=dict(self.renewal, CUTIE_DATA=str(output)), timeout=40)
        self.comparison = [binary, "--verify-version-set-rotation", *source,
                           output / "versions", json.loads(receipt)["manifest_sha256"]]
        self.verify_delivery()

    def verify_delivery(self, *, refuse=False):
        result = subprocess.run(self.comparison, env=self.renewal, check=False, capture_output=True, timeout=40)
        if refuse:
            assert result.returncode and not result.stdout
            return
        assert result.returncode == 0 and json.loads(result.stdout)["verified"]
        print("Provider verified both pinned version sets after rotation")

    def check_bucket(self, *, refuse=False):
        result = subprocess.run(
            [binary, "--check-bucket-versions", *self.bucket_source, *self.bundle],
            env=self.delivery_env, input=self.bucket_input, check=False, capture_output=True, timeout=40)
        if refuse:
            assert result.returncode and not result.stdout
            return
        assert result.returncode == 0 and json.loads(result.stdout)["verified"]
        output = self.archive.parent / "verified-body"
        reply = subprocess.check_output(
            [binary, "--recover-from-set", *self.bundle],
            input=json.dumps(self.selector).encode(), timeout=40,
            env=dict(self.delivery_env, CUTIE_DATA=str(output)))
        assert json.loads(reply)["legal_hold"] and (output / "body").read_bytes() == self.expected
        print("Provider-backed bucket comparison and isolated held body recovery passed")

    def extract_version(self, dest, *, refuse=False):
        result = subprocess.run(
            [binary, "--extract-version", *self.version],
            env=dict(self.env, CUTIE_DATA=str(dest)), check=False, capture_output=True, timeout=40)
        if refuse:
            assert result.returncode and not dest.exists()
        else:
            assert result.returncode == 0 and json.loads(result.stdout)["legal_hold"]
            assert (dest / "body").read_bytes() == self.expected
            print("Provider-backed held version decrypted after wrapping key change")
        partial = dest.with_name(dest.name + "-range")
        result = subprocess.run(
            [binary, "--recover-version", *self.version, "bytes=1-3"],
            env=dict(self.env, CUTIE_DATA=str(partial)), check=False, capture_output=True, timeout=40)
        if refuse:
            assert result.returncode and not partial.exists()
            return
        assert not result.returncode, result.stderr
        receipt = json.loads(result.stdout)
        assert receipt["legal_hold"] and receipt["offset"] == 1
        assert receipt["object_sha256"] == hashlib.sha256(self.expected).hexdigest()
        assert receipt["sha256"] == hashlib.sha256(self.expected[1:4]).hexdigest()
        assert (partial / "range").read_bytes() == self.expected[1:4]
        print("Provider-backed range verified after key change")

    def advance(self, source, *, incremental=False):
        self.latest = self.capture(source, 2, incremental)
        assert self.latest != self.first

    def restore(self, dest: Path, *, refuse=False, earlier=False):
        command = [*self.tool, "restore-point" if earlier else "restore", "--root", self.archive,
                   "--binary", binary, "--generation", "2", "--sha256", self.latest, "--dest", dest]
        if earlier:
            command.extend(["--point-generation", "1", "--point-sha256", self.first])
        result = subprocess.run(command, check=False, capture_output=True, env=self.env, timeout=40)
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
