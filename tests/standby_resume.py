"""Crash, untrusted checkpoint, replay and encrypted recovery of full and delta streams."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError
from sealed_parts import setup
from sealed_version import call

from recovery import release, server

MIB = 1024**2
BLOCK = 64 * 1024


def exercise(root):
    primary, vault, recovered = [setup(root / name) for name in ("primary", "backup", "restored")]
    key = root / "transfer"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    archive = root / "archive"
    archive.mkdir(mode=0o700)
    partial = archive / ".incoming-resume" / "cutie.db"
    tool = [sys.executable, "tools/standby.py", "--stream", "offsite", "--key-file", key]
    env = dict(os.environ, CUTIE_SECURITY_FILE=str(vault))
    env.pop("CUTIE_SECRET_KEY", None)
    env.pop("CUTIE_ACCESS_KEY", None)
    receive = [
        "receive",
        "--root",
        archive,
        "--max-bytes",
        str(32 * MIB),
        "--binary",
        release,
        "--reserve-mib",
        "1",
    ]
    info = ["resume-info", "--root", archive]

    def run(*args, packet=b"", error=None):
        result = subprocess.run(
            [*tool, *args], check=False, input=packet, capture_output=True, env=env, timeout=45
        )
        if error:
            assert result.returncode and not result.stdout and error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr
        return result.stdout

    def accept(packet, error=None):
        return run(*receive, "--resumable", packet=packet, error=error)

    def attest(pin, status, gap, pending):
        nonce = os.urandom(32).hex()
        proof = run("receipt", "--root", archive, "--challenge", nonce)
        compare = ["check-receipt", *pin, "--challenge", nonce]
        check = subprocess.run(
            [*tool, *compare], check=False, input=proof, capture_output=True, env=env, timeout=10
        )
        assert check.returncode == (0 if status == "current" else 3), check.stderr
        result = json.loads(check.stdout)
        assert (result["status"], result["generation_gap"], result["pending"]) == (status, gap, pending), (
            result
        )
        if status == "current":
            run(*compare[:-1], os.urandom(32).hex(), packet=proof, error=b"wrong stream or challenge")
            run("--stream", "other", *compare, packet=proof, error=b"wrong stream or challenge")
            run(*compare, packet=proof[:-1], error=b"invalid receipt length")
            run(*compare, packet=proof + b"x", error=b"invalid receipt length")
            bad = bytearray(proof)
            bad[85] ^= 1
            run(*compare, packet=bad, error=b"invalid receipt authentication")
            run(*receive, "--resumable", packet=proof, error=b"standby transfer failed")

    live = root / "live"
    held = dict(Bucket="records", Key="held")
    obj = dict(Bucket="records", Key="pending")
    payload = os.urandom(3 * MIB + 7)
    data = os.urandom(2 * MIB + 5)
    first, second = root / "first", root / "second"
    with server(live, security=primary.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
        version = s3.put_object(**held, Body=payload, ObjectLockLegalHoldStatus="ON")["VersionId"]
        sha1 = call(first, vault, "--snapshot", live / "cutie.db", primary)["snapshot_sha256"]
        s3.put_object(**held, Body=b"current")
        pending = dict(
            **obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")["UploadId"]
        )
        part = s3.upload_part(**pending, PartNumber=1, Body=data, ChecksumAlgorithm="SHA256")
        sha2 = call(second, vault, "--snapshot", live / "cutie.db", primary, first / "cutie.db", sha1)[
            "snapshot_sha256"
        ]
    pin1 = ["--generation", "1", "--sha256", sha1]
    pin2 = ["--generation", "2", "--sha256", sha2]
    full = ["send", first / "cutie.db", *pin1]
    delta = ["send", second / "cutie.db", *pin2, "--previous", sha1, "--base", first / "cutie.db"]
    packet = run(*full)
    with subprocess.Popen(
        [*tool, *receive, "--resumable"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    ) as proc:
        try:
            proc.stdin.write(packet[: MIB + 4096])
            proc.stdin.flush()
            for _ in range(300):
                if partial.exists() and partial.stat().st_size >= MIB:
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("no partial DB")
            run(*info, error=b"standby transfer failed")
        finally:
            proc.kill()
            proc.communicate(timeout=10)
    status = json.loads(run(*info))
    attest(pin1, "behind", 1, True)
    assert status["resume_offset"] == MIB and not status["delta"]
    token = status["resume_token"]
    retry = run(*full, "--resume-token", token)
    assert len(retry) < len(packet) - MIB + 512
    run(*receive, packet=retry, error=b"requires --resumable")
    run(*delta, "--resume-token", token, error=b"another snapshot")
    accept(packet, b"pending transfer")
    with patch.dict(env, CUTIE_RECOVERY_RESERVE_MIB=str(2**44 - 1)):
        accept(retry, b"insufficient destination space")
    with subprocess.Popen(
        [*tool, *receive, "--resumable", "--timeout", "1"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    ) as paused:
        try:
            paused.stdin.write(retry[:4096])
            paused.stdin.flush()
            assert paused.wait(timeout=10) != 0
            assert b"transfer time exceeded" in paused.stderr.read()
        finally:
            if paused.poll() is None:
                paused.kill()
                paused.wait()
    assert json.loads(run(*info)) == status
    print("Reserved space refusal and idle timeout retained the same checkpoint")
    broken = bytearray(retry)
    broken[32] ^= 1
    accept(broken, b"invalid resume authentication")
    alias = root / "alias"
    os.link(partial, alias)
    accept(retry, b"unsafe partial")
    alias.unlink()
    partial.rename(alias)
    partial.symlink_to(alias)
    accept(retry, b"standby transfer failed")
    partial.unlink()
    alias.rename(partial)
    with partial.open("r+b") as f:
        saved = f.read(1)
        f.seek(0)
        f.write(bytes([saved[0] ^ 1]))
    accept(retry, b"partial prefix changed")
    corrupt = json.loads(run(*info))["resume_token"]
    run(*full, "--resume-token", corrupt, error=b"prefix differs")
    run(*info, "--offset", "1", error=b"invalid resume offset")
    with partial.open("r+b") as f:
        f.write(saved)
    accept(retry[: MIB + 1000], b"short snapshot")
    accept(retry, b"stale resume token")
    next_info = json.loads(run(*info))
    assert next_info["resume_offset"] == 2 * MIB
    suffix = run(*full, "--resume-token", next_info["resume_token"])
    with patch.dict(env, CUTIE_SECURITY_FILE=str(primary)):
        accept(suffix, b"standby transfer failed")
    assert not (archive / "0000000000000001").exists()
    complete = json.loads(run(*info))
    finish = run(*full, "--resume-token", complete["resume_token"])
    assert len(finish) < BLOCK + 512
    assert json.loads(accept(finish))["snapshot_sha256"] == sha1
    print("Wrong database key blocked publication and verified retry used", len(finish), "bytes")
    assert not partial.exists()
    accept(suffix, b"out of sequence")
    print("Full crash, stale token, hardlink, prefix damage and replay rejected", len(packet), len(suffix))
    packet = run(*delta)
    accept(packet[: len(packet) // 2], b"standby transfer failed")
    status = json.loads(run(*info))
    assert status["delta"] and status["resume_offset"] >= BLOCK
    attest(pin1, "pending", 0, True)
    attest(pin2, "behind", 1, True)
    assert json.loads(run("verify", "--root", archive, *pin1))["verified_generations"] == 1
    run(
        "rotate-transport",
        "--root",
        archive,
        *pin1,
        "--dest",
        root / "rotate",
        "--new-key-file",
        key,
        error=b"pending transfer",
    )
    old = root / "prior"
    run("restore", "--root", archive, *pin1, "--dest", old, "--binary", release)
    with server(old, security=vault.parent, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_object(**held)["Body"].read() == payload
    parent = archive / "0000000000000001" / "cutie.db"
    with parent.open("r+b") as db:
        original = db.read(1)
        db.seek(0)
        db.write(bytes([original[0] ^ 1]))
        db.flush()
        accept(run(*delta, "--resume-token", status["resume_token"]), b"damaged archive")
        run("receipt", "--root", archive, "--challenge", os.urandom(32).hex(), error=b"damaged archive")
        db.seek(0)
        db.write(original)
    assert json.loads(run(*info)) == status
    token = status["resume_token"]
    suffix = run(*delta, "--resume-token", token)
    assert len(suffix) < len(packet)
    accept(suffix + b"extra", b"unexpected trailing data")
    assert not (archive / "0000000000000002").exists()
    rewind = json.loads(run(*info, "--offset", str(status["resume_offset"])))
    suffix = run(*delta, "--resume-token", rewind["resume_token"])
    assert json.loads(accept(suffix))["snapshot_sha256"] == sha2
    assert not partial.exists()
    assert json.loads(run("verify", "--root", archive, *pin2))["verified_generations"] == 2
    attest(pin1, "ahead", -1, False)
    attest([*pin2[:-1], sha1], "diverged", 0, False)
    attest(pin2, "current", 0, False)
    print("Receipt current, pending, behind, ahead, divergence, challenge, stream and tamper checks passed")
    if previous := os.getenv("CUTIE_PRE_RESUME_TOOL"):
        verified = subprocess.check_output(
            [sys.executable, previous, *tool[2:], "verify", "--root", archive, *pin2],
            env=env,
            timeout=30,
        )
        assert json.loads(verified)["verified_generations"] == 2
        print("Previous tool verified both completed generations")
    cold = root / "cold"
    run("restore", "--root", archive, *pin2, "--dest", cold, "--binary", release)
    dest = root / "dest"
    call(dest, recovered, "--rotate-key", cold / "cutie.db", vault)
    assert call(dest, recovered, "--check-all")["verified"]
    with server(dest, security=recovered.parent, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_object(**held)["Body"].read() == b"current"
        assert s3.get_object(**held, VersionId=version)["Body"].read() == payload
        try:
            s3.delete_object(**held, VersionId=version)
        except ClientError as e:
            assert e.response["Error"]["Code"] == "AccessDenied"
        else:
            raise AssertionError("lost legal hold")
        s3.complete_multipart_upload(
            **pending,
            MultipartUpload={
                "Parts": [dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])]
            },
        )
        assert s3.get_object(**obj)["Body"].read() == data
    print(
        "Delta resume, pinned prior generation restore, rekey, hold and pending SHA256 passed",
        len(packet),
        len(suffix),
    )


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, CUTIE_SEAL_BODIES="1", CUTIE_SEAL_PARTS="1"),
    ):
        exercise(Path(tmp))
