"""Online encrypted generations, separate recovery keys and cold promotion drill."""
import fcntl
import hashlib
import boto3
import json
import os
from pathlib import Path
from unittest.mock import patch
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import sys

from botocore.exceptions import ClientError

import recovery
from local_store import binary, test_certificate


def profile(folder):
    folder.mkdir()
    test_certificate(folder / "cert", folder / "private")
    (folder / "key").write_bytes(os.urandom(32))
    path = folder / "profile.json"
    path.write_text(json.dumps(dict(certificate=str(folder / "cert"), private_key=str(folder / "private"),
        db_key_file=str(folder / "key"), hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1",
        users=[], protected_buckets=[])))
    return path


def env(dest, config):
    return dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32),
                CUTIE_DATA=str(dest), CUTIE_SECURITY_FILE=str(config))


def run(dest, config, *args, fail=False):
    settings = env(dest, config)
    del settings["CUTIE_ACCESS_KEY"], settings["CUTIE_SECRET_KEY"]
    p = subprocess.run([binary, *args], env=settings, capture_output=True, timeout=90)
    assert (p.returncode == 0) != fail, (args, p.stdout, p.stderr)
    if fail:
        return
    return json.loads(p.stdout.splitlines()[-1])


def blocked(dest, config, reason, *args):
    settings = dict(env(dest,config), CUTIE_BIND="127.0.0.1:0")
    proc = subprocess.run([binary, *args], env=settings, capture_output=True, timeout=10)
    assert proc.returncode != 0 and reason in proc.stderr, proc.stderr


def absent(client, obj):
    try:
        client.head_object(**obj)
    except ClientError as e:
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 404
    else:
        raise AssertionError("unexpected object in generation")


def transfer(root, standby, file, second, digest, following):
    key = root / "transport-key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    archive = root / "archive"
    archive.mkdir(mode=0o700)
    tool = [sys.executable, "tools/standby.py", "--key-file", key, "--stream", "site-one"]
    def send(path, n, checksum, *extras):
        return subprocess.check_output([*tool, "send", path, "--generation", str(n),
                                        "--sha256", checksum, *extras], timeout=30)
    high = str(2**44-1)
    def receive(packet, *, reserve=None, fail=False, config=standby, stream="site-one", limit=128*1024**2):
        process = subprocess.run([*tool[:-1], stream, "receive", "--root", archive, "--binary", binary,
                                  "--max-bytes", str(limit), *([] if reserve is None else ["--reserve-mib", reserve])], input=packet, capture_output=True,
                                 env=dict(os.environ, CUTIE_SECURITY_FILE=str(config)), timeout=90)
        assert (process.returncode == 0) != fail, (process.stdout, process.stderr)
        if reserve == high:
            assert not process.stdout and b"insufficient destination space" in process.stderr
        if not fail:
            return json.loads(process.stdout)
    a = send(file, 1, digest)
    b = send(second, 2, following, "--previous", digest, "--base", file)
    full = send(second, 2, following, "--previous", digest)
    assert len(b) < len(full)//2, (len(b), len(full))
    print(f"Incremental transfer {len(b)} bytes, full transfer {len(full)} bytes")
    for packet in (b, a[:15], a[:-1], a+b"x", bytes([a[0]^1])+a[1:], a[:-1]+bytes([a[-1]^1])):
        receive(packet, fail=True)
    receive(a, fail=True, stream="another")
    receive(a, fail=True, limit=1024)
    with patch.dict(os.environ, CUTIE_RECOVERY_RESERVE_MIB=high):
        receive(a, fail=True, reserve="0")
    receive(a, fail=True, reserve=high)
    receive(a, fail=True, reserve="-1")
    receive(a, fail=True, config=profile(root / "unrelated"))
    assert not list(archive.glob("[0-9]*")) and not list(archive.glob(".incoming-*"))
    assert receive(a)["snapshot_sha256"] == digest
    receive(a, fail=True)
    receive(send(file, 2, digest, "--previous", digest), fail=True)
    receive(send(second, 2, following, "--previous", "1"*64), fail=True)
    first = archive / "0000000000000001"
    manifest = first / "cutie.snapshot"
    original = manifest.read_bytes()
    manifest.write_bytes(original[:-1])
    receive(b, fail=True)
    manifest.write_bytes(original)
    for packet in (b[:-1], b+b"x", b[:120]+b"\x03"+b[121:], b[:-1]+bytes([b[-1]^1])):
        receive(packet, fail=True)
    receive(b, fail=True, limit=len(b))
    with (first / "cutie.db").open("r+b") as db:
        byte = db.read(1)
        db.seek(0)
        db.write(bytes([byte[0]^1]))
        db.flush()
        receive(b, fail=True)
        db.seek(0)
        db.write(byte)
    receive(b, fail=True, reserve=high)
    assert set(os.listdir(archive)) == {".lock", "0000000000000001"}
    assert receive(b, reserve="1")["generation"] == 2
    assert hashlib.sha256((archive / "0000000000000002" / "cutie.db").read_bytes()).hexdigest() == following
    assert not list(archive.glob(".incoming-*"))
    verify = [*tool, "verify", "--root", archive, "--generation", "2", "--sha256", following]
    assert json.loads(subprocess.check_output(verify, timeout=30))["verified_generations"] == 2

    def restore(dest, *, reserve=None, number=2, expected=following, config=standby, fail=True, command=tool, vault=archive, point=None):
        cmd = [*command, "restore", "--root", vault, "--generation", str(number), "--sha256", expected,
               "--dest", dest, "--binary", binary]
        if reserve is not None:
            cmd.extend(["--reserve-mib",reserve])
        if point is not None:
            cmd[len(command)] = "restore-point"
            cmd.extend(["--point-generation", str(point[0]), "--point-sha256", point[1]])
        settings = dict(os.environ, CUTIE_SECURITY_FILE=str(config))
        result = subprocess.run(cmd, env=settings, capture_output=True, timeout=60)
        if reserve == high:
            assert b"insufficient destination space" in result.stderr
        if fail:
            assert result.returncode and not result.stdout, result.stdout
        else:
            assert result.returncode == 0, result.stderr
            receipt = dict(verified_generations=2, snapshot_sha256=following, restored_bytes=second.stat().st_size)
            if point is not None:
                receipt.update(restored_generation=1, restored_sha256=digest, restored_bytes=file.stat().st_size)
            assert json.loads(result.stdout) == receipt

    historical = root / "historical"
    with patch.dict(os.environ, CUTIE_RECOVERY_RESERVE_MIB=high):
        restore(historical, reserve="0")
        restore(historical, point=(1, digest))
        assert not historical.exists()
    restore(historical, reserve=high)
    restore(historical, point=(1, digest), reserve=high)
    assert not historical.exists()
    for bad in [(1, following), (0, digest), (2, following), (3, digest), (1, "invalid")]:
        restore(historical, point=bad)
        assert not historical.exists()
    restore(historical, number=1, expected=digest, point=(1, digest))
    assert not historical.exists()
    recovered = root / "recovered"
    restore(recovered, number=1, expected=digest)
    restore(recovered, expected=digest)
    restore(archive / "restored")
    assert not (archive / "restored").exists()
    with (archive / ".lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        restore(recovered)
    assert not recovered.exists()

    def invalid():
        return subprocess.run(verify, capture_output=True, timeout=30).returncode != 0
    tail = archive / "0000000000000002"
    tail.rename(root / "hidden")
    assert invalid()
    restore(recovered)
    assert not recovered.exists()
    restore(historical, point=(1, digest))
    assert not historical.exists()
    (root / "hidden").rename(tail)
    side = tail / "cutie.db-wal"
    side.touch()
    restore(historical, point=(1, digest))
    assert not historical.exists()
    side.unlink()
    with (first / "cutie.db").open("r+b") as db:
        byte = db.read(1)
        db.seek(0)
        db.write(bytes([byte[0]^1]))
        db.flush()
        assert invalid()
        restore(recovered)
        assert not recovered.exists()
        db.seek(0)
        db.write(byte)
    assert json.loads(subprocess.check_output(verify, timeout=30))["snapshot_sha256"] == following
    sidecar = first / "cutie.db-wal"
    sidecar.touch()
    assert invalid()
    restore(recovered)
    sidecar.unlink()
    assert not recovered.exists()
    restore(root / "wrong-dr", config=root / "unrelated" / "profile.json")
    assert not (root / "wrong-dr" / "cutie.db").exists()
    rotated = root / "rotated"
    replacement = root / "new-transport"
    replacement.write_bytes(os.urandom(32))
    replacement.chmod(0o600)
    new_tool = [*tool[:3], replacement, *tool[4:]]
    pin = ["--generation", "2", "--sha256", following]
    rotate = [*tool, "rotate-transport", "--root", archive, *pin, "--dest", rotated, "--new-key-file"]

    def rejected(cmd):
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        assert result.returncode and not result.stdout

    plan = [*tool, "plan", "--root", archive, *pin, "--dest", rotated]
    for reserve, sufficient in (("1", True), (high, False)):
        estimate = json.loads(subprocess.check_output([*plan, "--reserve-mib", reserve], timeout=30))
        assert estimate["verified_generations"] == 2 and estimate["snapshot_sha256"] == following
        assert estimate["restore"]["payload_bytes"] == second.stat().st_size
        assert estimate["rotate_transport"]["payload_bytes"] == second.stat().st_size + file.stat().st_size
        assert estimate["reserve_bytes"] == int(reserve)*1024**2
        for task in ("restore", "rotate_transport"):
            usage = estimate[task]
            assert usage["sufficient"] == sufficient
            assert usage["shortfall_bytes"] == max(0,usage["estimated_required_bytes"]-estimate["available_bytes"])
    assert not rotated.exists()
    with patch.dict(os.environ, CUTIE_RECOVERY_RESERVE_MIB=high):
        estimate = json.loads(subprocess.check_output([*plan, "--reserve-mib", "1"], timeout=30))
        assert not estimate["restore"]["sufficient"] and not estimate["rotate_transport"]["sufficient"]
        rejected([*rotate, replacement, "--reserve-mib", "0"])
    with patch.dict(os.environ, CUTIE_RECOVERY_RESERVE_MIB="1"):
        estimate = json.loads(subprocess.check_output([*plan, "--reserve-mib", "2"], timeout=30))
        assert estimate["reserve_bytes"] == 2*1024**2
    with patch.dict(os.environ, CUTIE_RECOVERY_RESERVE_MIB="-1"):
        rejected(plan)
    print("Recovery reserve enforced across receive, plan, rotation, current and previous restore")
    rejected([*plan, "--sha256", "0"*64])
    rejected([*plan, "--reserve-mib", str(2**44)])
    rejected([*rotate, replacement, "--reserve-mib", high])
    rejected([*rotate, key])
    assert not rotated.exists()
    # Fail the writing subprocess only. Never fill a shared filesystem.
    interrupted = root / "interrupted-rotation"
    limited = ["-c", "import resource, os, sys; resource.setrlimit(resource.RLIMIT_FSIZE, (8192,8192)); "
               "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])"]
    rejected([sys.executable, *limited, *rotate[1:-2], interrupted, "--new-key-file", replacement])
    assert (interrupted / ".rotating").exists()
    rejected([*new_tool, "verify", "--root", interrupted, *pin])
    assert json.loads(subprocess.check_output(verify, timeout=30))["verified_generations"] == 2
    report = json.loads(subprocess.check_output([*rotate, replacement, "--reserve-mib", "1"], timeout=60))
    assert report == dict(verified_generations=2, rotated_generations=2, snapshot_sha256=following)
    rejected([*rotate, replacement])
    rejected([*tool, "verify", "--root", rotated, *pin])
    rejected([*new_tool, "verify", "--root", archive, *pin])
    for directory in (first, tail):
        replica = rotated / directory.name
        assert not (replica / "cutie.db").samefile(directory / "cutie.db")
        assert (replica / "cutie.snapshot").read_bytes() != (directory / "cutie.snapshot").read_bytes()
    marker = rotated / ".rotating"
    marker.touch()
    restore(recovered, command=new_tool, vault=rotated)
    assert not recovered.exists()
    marker.unlink()
    restore(historical, command=new_tool, vault=rotated, point=(1, digest), fail=False, reserve="1")
    restore(historical, command=new_tool, vault=rotated, point=(1, digest))
    assert hashlib.sha256((historical / "cutie.db").read_bytes()).hexdigest() == digest
    print("Pinned historical restore after key rotation, wrong point, missing tip and later sidecar checks passed")
    restore(recovered, command=new_tool, vault=rotated, fail=False)
    restore(recovered)
    assert json.loads(subprocess.check_output(verify, timeout=30))["snapshot_sha256"] == following
    print("Transfer key rotation, interrupted copy, separate generations and old key rejection passed")
    assert hashlib.sha256((recovered / "cutie.db").read_bytes()).hexdigest() == following
    print("Archive planning, low-space receive, pinned restore and rotation refusal and retry passed")
    print("Locked latest restore rejected stale tips, sidecars, corruption, wrong key and overwrite")
    print("Two signed generations, replay, framing, chain, digest, rollback and key checks passed")
    return first / "cutie.db", archive / "0000000000000002" / "cutie.db"


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    source = root / "primary + 원본"
    vault = root / "vault"
    primary = profile(root / "live")
    standby = profile(root / "dr")
    b = dict(Bucket="archive")
    obj = dict(**b, Key="reports/locked")
    pending = dict(**b, Key="pending")
    later = dict(**b, Key="later")
    snap = ["--snapshot", source / "cutie.db", primary]
    data = os.urandom(16*1024**2)
    recovery.release = Path(os.getenv("CUTIE_PRE_SNAPSHOT_BIN", binary)).resolve()
    with (root / "log").open("wb") as log, recovery.server(source, security=primary.parent, error_log=log) as (s3, _):
        if os.name == "posix" and recovery.release == binary:
            blocked(source, primary, b"cannot lock data directory")
        s3.create_bucket(**b, ObjectLockEnabledForBucket=True)
        old = s3.put_object(**obj, Body=data, ChecksumAlgorithm="SHA256", Tagging="scope=private")
        s3.put_object_annotation(**obj, AnnotationName="review", AnnotationPayload=b"approved")
        s3.put_object_legal_hold(**obj, VersionId=old["VersionId"], LegalHold={"Status":"ON"})
        head = s3.put_object(**obj, Body=b"current")
        upload = s3.create_multipart_upload(**pending)
        session = dict(**pending, UploadId=upload["UploadId"])
        part = s3.upload_part(**session, PartNumber=1, Body=b"pending bytes")
        with subprocess.Popen([binary, *snap], env=env(vault, standby), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            assert p.stderr.readline().strip() == b"Snapshot read view pinned", p.communicate(timeout=60)
            # Keep the read view open while the primary commits other transactions.
            if os.name == "posix":
                p.send_signal(signal.SIGSTOP)
            try:
                s3.put_object(**later, Body=b"after pin")
                s3.abort_multipart_upload(**session)
                assert p.poll() is None
            finally:
                if os.name == "posix":
                    p.send_signal(signal.SIGCONT)
            out, err = p.communicate(timeout=90)
            assert p.returncode == 0, (out, err)
        assert b"Snapshot WAL initial_bytes=" in err and b"peak_bytes=" in err
        report, receipt = map(json.loads, out.splitlines())
        assert report["verified"] and report["pending_uploads"] == 1
        file = vault / "cutie.db"
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
        assert stat.S_IMODE(vault.stat().st_mode) == 0o700
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        assert receipt == dict(snapshot_sha256=digest, bytes=file.stat().st_size)
        blocked(vault, standby, b"archive directory")
        run(vault, standby, *snap, fail=True)
        run(root / "wrong", standby, *snap[:-1], standby, fail=True)
        assert not (root / "wrong" / "cutie.db").exists()
        run(root / "bad-parent", standby, *snap, file, "0"*64, fail=True)
        assert not (root / "bad-parent" / "cutie.db").exists()
        run(root / "wrong-base-key", primary, *snap, file, digest, fail=True)
        assert not (root / "wrong-base-key" / "cutie.db").exists()
        s3.put_object(**obj, Body=b"edited")
        s3.put_object_annotation(**obj, AnnotationName="new", AnnotationPayload=b"new review")
        s3.put_object_tagging(**obj, Tagging={"TagSet":[dict(Key="updated",Value="true")]})
        empty = dict(**b, Key="empty")
        s3.put_object(**empty, Body=b"")
        gone = dict(**b, Key="deleted")
        s3.put_object(**gone, Body=b"old")
        marker = s3.delete_object(**gone)
        s3.put_bucket_tagging(**b, Tagging={"TagSet":[dict(Key="dr",Value="copy")]})
        second = root / "next"
        generation = run(second, standby, *snap, file, digest)
        assert generation["snapshot_sha256"] != digest
        assert hashlib.sha256(file.read_bytes()).hexdigest() == digest
        assert run(second, standby, "--check-all")["pending_uploads"] == 0
        limited = root / "limited"
        before = subprocess.run([binary, *snap], capture_output=True, timeout=30,
            env=dict(env(limited, standby), CUTIE_SNAPSHOT_MAX_WAL_BYTES="1"))
        assert before.returncode and b"WAL limit exceeded before export" in before.stderr
        assert not (limited / "cutie.db").exists()
        if os.name == "posix":
            interrupted = root / "interrupt"
            wal = source / "cutie.db-wal"
            cap = wal.stat().st_size
            with subprocess.Popen([binary, *snap, file, digest], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=dict(env(interrupted, standby), CUTIE_SNAPSHOT_MAX_WAL_BYTES=str(cap))) as p:
                assert p.stderr.readline().strip() == b"Snapshot read view pinned", p.communicate(timeout=30)
                p.send_signal(signal.SIGSTOP)
                try:
                    s3.put_object(**b, Key="pressure", Body=data)
                    assert wal.stat().st_size > cap
                finally:
                    p.send_signal(signal.SIGCONT)
                stdout, stderr = p.communicate(timeout=60)
                assert p.returncode and b"WAL limit exceeded during export" in stderr, (stdout,stderr)
            assert not (interrupted / "cutie.db").exists()
            assert s3.head_object(**b, Key="pressure")["ContentLength"] == len(data)
            assert s3.get_object(**obj)["Body"].read() == b"edited"
            print("Snapshot WAL limits stopped export before and during concurrent writes")
    recovery.release = binary
    # No production keys or live DB at the recovery site.
    run(vault, primary, "--check-all", fail=True)
    primary.parent.joinpath("key").unlink()
    shutil.rmtree(source)
    # The receiver has the DR database key without access to TLS signing material.
    private = standby.parent / "private"
    private.rename(root / "offline-private")
    delivered, latest = transfer(root, standby, file, second / "cutie.db", digest, generation["snapshot_sha256"])
    (root / "offline-private").rename(private)
    blocked(latest.parent, standby, b"archive directory")
    archive_hash = generation["snapshot_sha256"]
    blocked(latest.parent, standby, b"snapshot SHA256 mismatch", "--serve-snapshot", digest)
    sidecar = latest.with_suffix(".db-wal")
    sidecar.touch()
    blocked(latest.parent, standby, b"unexpected archive sidecar", "--serve-snapshot", archive_hash)
    sidecar.unlink()
    credentials = secrets.token_hex(32)
    (root / "writer").write_text(credentials)
    config = json.loads(standby.read_text())
    config["users"] = [dict(name="limited", access_key="limited", role="writer",
                            secret_file=str(root/"writer"), buckets=["archive"])]
    standby.write_text(json.dumps(config))
    with (root / "read-only").open("wb") as log, recovery.server(
            latest.parent, security=standby.parent, error_log=log, snapshot=archive_hash) as (s3, _):
        user = boto3.client("s3", endpoint_url=s3.meta.endpoint_url, region_name="us-east-1",
                            verify=str(standby.parent/"cert"), aws_access_key_id="limited",
                            aws_secret_access_key=credentials)
        assert s3.list_buckets()["Buckets"][0]["Name"] == "archive"
        assert s3.head_object(**obj)["ResponseMetadata"]["HTTPHeaders"]["x-cutie-mode"] == "read-only-snapshot"
        assert user.get_object(**obj)["Body"].read() == b"edited"
        assert s3.get_object(**obj, VersionId=old["VersionId"], Range="bytes=1-20")["Body"].read() == data[1:21]
        assert s3.get_object_legal_hold(**obj, VersionId=old["VersionId"])["LegalHold"]["Status"] == "ON"
        assert s3.get_object_annotation(**obj, AnnotationName="new")["AnnotationPayload"].read() == b"new review"
        writes = [(s3.put_object, dict(**obj, Body=b"denied")), (user.put_object, dict(**obj, Body=b"denied")),
                  (user.get_object, dict(Bucket="unassigned", Key="reports/locked")),
                  (s3.delete_object, obj), (s3.delete_objects, dict(**b, Delete={"Objects":[{"Key":"later"}]})),
                  (s3.create_multipart_upload, obj), (s3.copy_object, dict(**later, CopySource=obj)),
                  (s3.put_object_legal_hold, dict(**obj, VersionId=old["VersionId"], LegalHold={"Status":"OFF"})),
                  (s3.delete_bucket_tagging, b), (s3.delete_object_annotation, dict(**obj, AnnotationName="new"))]
        for method, params in writes:
            try:
                method(**params)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied", (method,exc)
            else:
                raise AssertionError(method)
        assert s3.get_object(**later)["Body"].read() == b"after pin"
    events = [json.loads(line) for line in (root / "read-only").read_text().splitlines() if line.startswith("{")]
    denials = [e for e in events if e.get("status")==403]
    assert len(denials)==len(writes) and all(e["request"]["snapshot_sha256"]==archive_hash for e in denials)
    assert {p.name for p in latest.parent.iterdir()} == {"cutie.db", "cutie.snapshot"}
    assert hashlib.sha256(latest.read_bytes()).hexdigest() == archive_hash
    print("Verified immutable S3 standby, audit digest, scoped reads and admin write refusals")
    inbound = root / "transfer"
    shutil.copyfile(delivered, inbound)
    recovered = root / "recovered"
    assert run(recovered, standby, "--check-all")["verified"]
    with (root / "log").open("ab") as log, recovery.server(recovered, security=standby.parent, error_log=log) as (s3, _):
        assert s3.get_object(**later)["Body"].read() == b"after pin"
        assert not s3.list_multipart_uploads(**b).get("Uploads")
        assert s3.get_object(**obj)["Body"].read() == b"edited"
        assert s3.get_object_annotation(**obj, AnnotationName="new")["AnnotationPayload"].read() == b"new review"
        assert s3.get_object_tagging(**obj)["TagSet"] == [dict(Key="updated",Value="true")]
        assert s3.get_bucket_tagging(**b)["TagSet"] == [dict(Key="dr",Value="copy")]
        assert s3.get_object(**empty)["Body"].read() == b""
        absent(s3, gone)
        assert s3.list_object_versions(**b)["DeleteMarkers"][0]["VersionId"] == marker["VersionId"]
        assert s3.get_object_legal_hold(**obj, VersionId=old["VersionId"])["LegalHold"]["Status"] == "ON"
        s3.put_object(**b, Key="post-fence", Body=b"recovered")
    # Continue the same stream after the transfer credential changes.
    rotated = root / "rotated"
    base = rotated / "0000000000000002" / "cutie.db"
    third = root / "third"
    tip = run(third, standby, "--snapshot", recovered / "cutie.db", standby, base, archive_hash)
    assert tip["snapshot_sha256"] != archive_hash
    rotated_tool = [sys.executable, "tools/standby.py", "--key-file", root / "new-transport", "--stream", "site-one"]
    packet = subprocess.check_output([*rotated_tool, "send", third / "cutie.db", "--generation", "3",
                                      "--previous", archive_hash, "--sha256", tip["snapshot_sha256"],
                                      "--base", base], timeout=30)
    assert len(packet) < tip["bytes"]
    settings = dict(os.environ, CUTIE_SECURITY_FILE=str(standby))
    result = subprocess.run([*rotated_tool, "receive", "--root", rotated, "--binary", binary,
                             "--max-bytes", str(128 * 1024**2)], input=packet, capture_output=True,
                            env=settings, timeout=60, check=True)
    assert json.loads(result.stdout)["generation"] == 3
    promoted = root / "third-restored"
    command = [*rotated_tool, "restore", "--root", rotated, "--binary", binary, "--dest", promoted]
    stale = subprocess.run([*command, "--generation", "2", "--sha256", archive_hash],
                           env=settings, capture_output=True, timeout=60)
    assert stale.returncode and not promoted.exists()
    latest_report = json.loads(subprocess.check_output(
        [*command, "--generation", "3", "--sha256", tip["snapshot_sha256"]], env=settings, timeout=60))
    assert latest_report["verified_generations"] == 3
    with (root / "log").open("ab") as log, recovery.server(promoted, security=standby.parent, error_log=log) as (s3, _):
        assert s3.get_object(**b, Key="post-fence")["Body"].read() == b"recovered"
        assert s3.get_object_legal_hold(**obj, VersionId=old["VersionId"])["LegalHold"]["Status"] == "ON"
    print("New signed delta after transfer rotation, stale tip refusal and retained history passed")
    restore = ["--restore-snapshot", inbound, digest]
    run(root / "bad-key", profile(root / "wrong-key"), *restore, fail=True)
    run(root / "stale", standby, *restore[:-1], generation["snapshot_sha256"], fail=True)
    assert not (root / "stale" / "cutie.db").exists()
    dest = root / "promoted"
    assert run(dest, standby, *restore) == receipt
    run(dest, standby, *restore, fail=True)
    with inbound.open("r+b") as f:
        f.truncate(1024)
    run(root / "short", standby, *restore, fail=True)
    assert not (root / "short" / "cutie.db").exists()
    assert run(dest, standby, "--check-all")["verified"]
    dest = root / "historical"
    with (root / "log").open("ab") as log, recovery.server(dest, security=standby.parent, error_log=log) as (s3, _):
        absent(s3, later)
        assert s3.head_object(**obj)["VersionId"] == head["VersionId"]
        previous = dict(**obj, VersionId=old["VersionId"])
        assert s3.get_object(**previous)["Body"].read() == data
        assert s3.get_object_tagging(**previous)["TagSet"] == [{"Key":"scope", "Value":"private"}]
        assert s3.get_object_annotation(**previous, AnnotationName="review")["AnnotationPayload"].read() == b"approved"
        assert s3.get_object_legal_hold(**previous)["LegalHold"]["Status"] == "ON"
        try:
            s3.delete_object(**previous)
        except ClientError as e:
            assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        else:
            raise AssertionError("lost legal hold")
        s3.complete_multipart_upload(**session, MultipartUpload={"Parts":[dict(PartNumber=1, ETag=part["ETag"])]})
        assert s3.get_object(**pending)["Body"].read() == b"pending bytes"
    assert run(dest, standby, "--check-all")["verified"]
    print("Live snapshot, independent keys, generation pin, held history and staged parts passed")

# Refuse to merge independent installations or schemas. Compare the new
# generation with a stopped primary after replacing and deleting actual rows.
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    live = profile(root / "live")
    dr = profile(root / "dr")
    src = root / "db"
    snap = ["--snapshot", src / "cutie.db", live]
    bucket = dict(Bucket="documents")
    obj = dict(**bucket, Key="replace")
    with (root/"audit").open("wb") as log, recovery.server(src, security=live.parent, error_log=log) as (client,_):
        client.create_bucket(**bucket)
        client.create_bucket(Bucket="delivery")
        client.put_object(**obj, Body=b"before")
        a = run(root/"a",dr,*snap)
        parent = [root/"a"/"cutie.db", a["snapshot_sha256"]]
        notification = dict(Id="dr",QueueArn="arn:cutie:sqs:local:000000000000:delivery",
                            Events=["s3:ObjectCreated:Put"])
        client.put_bucket_notification_configuration(**bucket,NotificationConfiguration={"QueueConfigurations":[notification]})
        client.put_object(**obj, Body=b"123456789", ChecksumCRC64NVME="rosUhgp5mIg=")
        client.put_object(**bucket, Key="discard", Body=b"discard")
        client.put_bucket_logging(**bucket, BucketLoggingStatus={
            "LoggingEnabled":dict(TargetBucket="delivery", TargetPrefix="log/")})
        b = run(root/"b",dr,*snap,*parent)
        sha = b["snapshot_sha256"]
        assert sha != a["snapshot_sha256"]
        parent = [root/"b"/"cutie.db",sha]
        idle = run(root/"idle",dr,*snap,*parent)
        assert idle == b
        with (root/"audit-other").open("wb") as other, recovery.server(
                root/"other", security=live.parent, error_log=other) as (foreign,_):
            foreign.create_bucket(**bucket)
            run(root/"foreign",dr,"--snapshot",root/"other"/"cutie.db",live,*parent,fail=True)
            assert not (root/"foreign"/"cutie.db").exists()
        client.put_bucket_logging(**bucket, BucketLoggingStatus={})
        client.delete_object(**bucket, Key="discard")
        client.put_bucket_versioning(**bucket, VersioningConfiguration={"Status":"Enabled"})
        run(root/"schema",dr,*snap,*parent,fail=True)
        assert not (root/"schema"/"cutie.db").exists()
        c = run(root/"c",dr,*snap)
        fresh = client.put_object(**obj, Body=b"third")
        client.delete_object(**obj, VersionId=fresh["VersionId"])
        upload = client.create_multipart_upload(**obj)
        client.upload_part(**obj, UploadId=upload["UploadId"], PartNumber=1, Body=b"partial")
        run(root/"d",dr,*snap,root/"c"/"cutie.db",c["snapshot_sha256"])
    result = subprocess.check_output([binary, "--verify-copy",src/"cutie.db",live],
                                     env=env(root/"d",dr),timeout=45)
    assert result == b"Logical copy verified\n"
    with (root/"audit-ro").open("wb") as log, recovery.server(
            root/"b", security=dr.parent, snapshot=sha, error_log=log) as (client,_):
        assert client.get_bucket_logging(**bucket)["LoggingEnabled"]["TargetBucket"]=="delivery"
        assert client.get_object(**obj)["Body"].read() == b"123456789"
        assert client.head_object(**obj, ChecksumMode="ENABLED")["ChecksumCRC64NVME"] == "rosUhgp5mIg="
        assert client.get_bucket_notification_configuration(**bucket)["QueueConfigurations"] == [notification]
        items = client.list_objects_v2(Bucket="delivery")["Contents"]
        assert len(items) == 3 and all(e["Key"].startswith("events/") for e in items)
        notice = json.loads(client.get_object(Bucket="delivery",Key=items[1]["Key"])["Body"].read())
        assert notice["Records"][0]["s3"]["object"]["key"] == obj["Key"]
    print("Incremental owner, schema boundary, idle, logging, sequence gap and stopped comparison passed")
