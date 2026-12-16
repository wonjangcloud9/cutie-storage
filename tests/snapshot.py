"""Online encrypted generations, separate recovery keys and cold promotion drill."""
import hashlib
import json
import os
from pathlib import Path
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


def blocked(dest, config, reason):
    settings = dict(env(dest,config), CUTIE_BIND="127.0.0.1:0")
    proc = subprocess.run([binary], env=settings, capture_output=True, timeout=10)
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
    def receive(packet, *, fail=False, config=standby, stream="site-one", limit=128*1024**2):
        process = subprocess.run([*tool[:-1], stream, "receive", "--root", archive, "--binary", binary,
                                  "--max-bytes", str(limit)], input=packet, capture_output=True,
                                 env=dict(os.environ, CUTIE_SECURITY_FILE=str(config)), timeout=90)
        assert (process.returncode == 0) != fail, (process.stdout, process.stderr)
        if not fail:
            return json.loads(process.stdout)
    a = send(file, 1, digest)
    b = send(second, 2, following, "--previous", digest)
    for packet in (b, a[:15], a[:-1], a+b"x", bytes([a[0]^1])+a[1:], a[:-1]+bytes([a[-1]^1])):
        receive(packet, fail=True)
    receive(a, fail=True, stream="another")
    receive(a, fail=True, limit=1024)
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
    assert receive(b)["generation"] == 2
    assert not list(archive.glob(".incoming-*"))
    verify = [*tool, "verify", "--root", archive, "--generation", "2", "--sha256", following]
    assert json.loads(subprocess.check_output(verify, timeout=30))["verified_generations"] == 2
    def invalid():
        return subprocess.run(verify, capture_output=True, timeout=30).returncode != 0
    tail = archive / "0000000000000002"
    tail.rename(root / "hidden")
    assert invalid()
    (root / "hidden").rename(tail)
    with (first / "cutie.db").open("r+b") as db:
        byte = db.read(1)
        db.seek(0)
        db.write(bytes([byte[0]^1]))
        db.flush()
        assert invalid()
        db.seek(0)
        db.write(byte)
    assert json.loads(subprocess.check_output(verify, timeout=30))["snapshot_sha256"] == following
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
        second = root / "next"
        generation = run(second, standby, *snap)
        assert generation["snapshot_sha256"] != digest
        assert hashlib.sha256(file.read_bytes()).hexdigest() == digest
        assert run(second, standby, "--check-all")["pending_uploads"] == 0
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
    inbound = root / "transfer"
    shutil.copyfile(delivered, inbound)
    recovered = root / "recovered"
    assert run(recovered, standby, "--restore-snapshot", latest, generation["snapshot_sha256"]) == generation
    with (root / "log").open("ab") as log, recovery.server(recovered, security=standby.parent, error_log=log) as (s3, _):
        assert s3.get_object(**later)["Body"].read() == b"after pin"
        assert not s3.list_multipart_uploads(**b).get("Uploads")
        s3.put_object(**b, Key="post-fence", Body=b"recovered")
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
