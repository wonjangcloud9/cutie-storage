"""Run a preloaded Linux CLI on an isolated server's loopback, no host ports."""

import argparse
import base64
import hashlib
from contextlib import ExitStack
import json
import os
from pathlib import Path
from unittest.mock import patch
import re
import secrets
import subprocess
import tempfile

from local_store import test_certificate
from offline import docker
from cli_capacity import large_put, preflight

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("server")
parser.add_argument("cli")
parser.add_argument("--classic", action="store_true")
parser.add_argument("--sealed", action="store_true", help="test AES256 on a fresh encrypted store")
capacity = parser.add_mutually_exclusive_group()
capacity.add_argument("--session", action="store_true", help="issue and use local STS reader credentials")
capacity.add_argument("--disk-full", action="store_true", help="exercise rollback on an isolated 384 MiB tmpfs")
capacity.add_argument("--large-put", action="store_true", help="exercise a 256 MiB retained PUT and copy")
capacity.add_argument("--copy-part", action="store_true", help="exercise a 101 MiB policy-controlled part copy")
capacity.add_argument("--upgrade-from", metavar="IMAGE", help="seed an encrypted volume with an earlier image")
capacity.add_argument("--restore-point", action="store_true", help="recover a native host snapshot inside Linux")
parser.add_argument("--parallel", action="store_true", help="also transfer four 64 MiB parts with --large-put --classic")
options = parser.parse_args()
if options.sealed and (options.restore_point or options.upgrade_from):
    parser.error("--sealed requires a fresh store")
if options.parallel and not (options.large_put and options.classic):
    parser.error("--parallel requires --large-put and --classic")


def require_denial(aws, command):
    try:
        aws(*command)
    except subprocess.CalledProcessError as exc:
        assert exc.returncode == 254
    else:
        raise AssertionError("unexpected CLI success")


def isolated_version(root, archive, original, version, data):
    """Only a per-export master and ciphertext travel to this isolated worker."""
    from local_store import binary

    def key(name):
        material = secrets.token_bytes(32)
        (root / name).write_bytes(material)
        config = root / f"{name}.json"
        config.write_text(json.dumps({"db_key_file": str(root / name)}))
        return material, config

    first, initial = key("first")
    second, rotated = key("second")
    archive.seal_version(original, version, data, destination_profile=initial)
    source, digest = archive.version
    with ExitStack() as cleanup:
        name = docker("volume", "create").decode().strip()
        cleanup.callback(docker, "volume", "rm", name)
        worker = ["run", "--rm", *flags, "--network=none", "-v", f"{name}:/data"]
        for path, body in [
            (source.name, source.read_bytes()), ("first", first), ("second", second),
            ("first.json", b'{"db_key_file":"/data/first"}'),
            ("second.json", b'{"db_key_file":"/data/second"}'),
        ]:
            docker(*worker, "-i", "--entrypoint", "/bin/bash", server, "-ec",
                   'umask 077; set -C; cat > "/data/$1"', "install", path, data=body)
        secured = [*worker, "-e", "CUTIE_SECURITY_FILE=/data/second.json",
                   "-e", "CUTIE_RECOVERY_RESERVE_MIB=1"]
        pin = json.loads(docker(*secured, "-e", "CUTIE_DATA=/data/export", server,
                                "--rekey-version", "/data/" + source.name, digest, "/data/first.json"))
        target = "/data/export/" + pin["file"]
        receipt = json.loads(docker(*secured, "-e", "CUTIE_DATA=/data/extract", server,
                                    "--extract-version", target, pin["sealed_sha256"]))
        assert receipt["legal_hold"] and receipt["sha256"] == hashlib.sha256(data).hexdigest()
        assert docker(*worker, "--entrypoint", "/bin/cat", server, "/data/extract/body") == data
        bounds = "bytes=1048573-1048585"
        result = json.loads(docker(*secured, "-e", "CUTIE_DATA=/data/segment", server,
                                   "--seal-version-range", "/data/" + source.name, digest,
                                   "/data/first.json", bounds))
        segment = root / result["file"]
        segment.write_bytes(docker(*worker, "--entrypoint", "/bin/cat", server, "/data/segment/" + result["file"]))
        recovered = json.loads(docker(*secured, "-e", "CUTIE_DATA=/data/suffix", server,
                                      "--recover-version", target, pin["sealed_sha256"], "bytes=-17"))
        assert recovered["sha256"] == hashlib.sha256(data[-17:]).hexdigest()
        assert docker(*worker, "--entrypoint", "/bin/cat", server, "/data/suffix/range") == data[-17:]
        parts = json.loads(docker(*secured, "-e", "CUTIE_DATA=/data/split", server,
                                  "--split-version", "/data/" + source.name, digest, "/data/first.json", "1"))
        assert parts["parts"] == 3
        transit = root / "transit"
        transit.mkdir(mode=0o700)
        manifest = docker(*worker, "--entrypoint", "/bin/cat", server, "/data/split/parts/manifest.json")
        assert hashlib.sha256(manifest).hexdigest() == parts["manifest_sha256"]
        (transit / "manifest.json").write_bytes(manifest)
        for entry in json.loads(manifest):
            part_name = entry["file"]
            assert re.fullmatch(r"[a-f0-9]{48}\.cr1", part_name)
            (transit / part_name).write_bytes(docker(*worker, "--entrypoint", "/bin/cat", server,
                                                    "/data/split/parts/" + part_name))
        returned = root / pin["file"]
        returned.write_bytes(docker(*worker, "--entrypoint", "/bin/cat", server, target))
    settings = dict(archive.env, CUTIE_SECURITY_FILE=str(rotated))
    record = json.loads(subprocess.check_output(
        [binary, "--inspect-sealed-version", returned, pin["sealed_sha256"]], env=settings, timeout=30))
    assert record["selection"]["version_id"] == version and record["sha256"] == receipt["sha256"]
    subset = json.loads(subprocess.check_output(
        [binary, "--recover-version", segment, result["sealed_sha256"]],
        env=dict(settings, CUTIE_DATA=str(root / "received")), timeout=30))
    assert subset["parent_sealed_sha256"] == digest and subset["offset"] == 1048573 and subset["legal_hold"]
    assert subset["object_sha256"] == record["sha256"]
    assert (root / "received" / "range").read_bytes() == data[1048573:1048586]
    _, destination = key("joined-key")
    joined = root / "joined"
    package = json.loads(subprocess.check_output(
        [binary, "--join-version", transit, parts["manifest_sha256"], rotated],
        env=dict(settings, CUTIE_DATA=str(joined), CUTIE_SECURITY_FILE=str(destination)), timeout=30))
    restored = json.loads(subprocess.check_output(
        [binary, "--inspect-sealed-version", joined / package["file"], package["sealed_sha256"]],
        env=dict(settings, CUTIE_SECURITY_FILE=str(destination)), timeout=30))
    assert restored == record
    print("Isolated Linux rekey, encrypted segment, suffix, three-part split and native reassembly passed")


def host_snapshot(root, key):
    """Send an encrypted full generation and a delta, then recover the earlier state."""
    from provider_archive import ProviderArchive
    from recovery import server as live_server

    def profile(name, material):
        folder = root / name
        folder.mkdir()
        test_certificate(folder / "cert", folder / "private")
        (folder / "key").write_bytes(material)
        path = folder / "profile.json"
        path.write_text(json.dumps(dict(
            certificate=str(folder / "cert"), private_key=str(folder / "private"),
            db_key_file=str(folder / "key"), hybrid_only=True, users=[], protected_buckets=[])))
        return path

    primary = profile("primary", secrets.token_bytes(32))
    recovery = profile("recovery", key)
    source = root / "live"
    original = dict(Bucket="evidence", Key="original")
    pending = dict(Bucket="evidence", Key="pending")
    data = secrets.token_bytes(2 * 1024**2 + 33)
    with (
        patch.dict(os.environ, CUTIE_SEAL_PARTS="1"),
        (root / "audit").open("wb") as log,
        live_server(source, security=primary.parent, error_log=log) as (s3, _),
    ):
        s3.create_bucket(Bucket="evidence", ObjectLockEnabledForBucket=True)
        version = s3.put_object(**original, Body=data, ObjectLockLegalHoldStatus="ON", Tagging="state=sealed")
        upload = s3.create_multipart_upload(**pending, Tagging="state=sealed", ChecksumAlgorithm="SHA256")
        part = s3.upload_part(**pending, UploadId=upload["UploadId"], PartNumber=1,
                              Body=b"staged", ChecksumAlgorithm="SHA256")
        rule = dict(Effect="Deny", Principal="*", Action="s3:PutObject", Resource="arn:aws:s3:::evidence/*",
                    Condition={"StringNotEquals": {"s3:RequestObjectTag/state": ["sealed", "accepted"]}})
        s3.put_bucket_tagging(Bucket="evidence", Tagging={"TagSet": [{"Key": "phase", "Value": "sealed"}]})
        s3.put_bucket_abac(Bucket="evidence", AbacStatus={"Status": "Enabled"})
        frozen = dict(rule, Resource="arn:aws:s3:::evidence/frozen/*",
                      Condition={"StringEquals": {"s3:BucketTag/phase": "sealed"}})
        create_only = dict(rule, Resource="arn:aws:s3:::evidence/create/*",
                           Condition={"Null": {"s3:if-none-match": "true"},
                                      "Bool": {"s3:ObjectCreationOperation": "true"}})
        s3.put_bucket_policy(Bucket="evidence", Policy=json.dumps(
            dict(Version="2012-10-17", Statement=[rule, frozen, create_only])))
        archive = ProviderArchive(root, source, dict(os.environ, CUTIE_SECURITY_FILE=str(recovery)),
                                  primary=primary, resume=True)
        s3.abort_multipart_upload(**pending, UploadId=upload["UploadId"])
        s3.put_object(**original, Body=b"later", Tagging="state=accepted")
        archive.advance(source, incremental=True)
        archive.verify_source(source, refuse=True)
    archive.verify_source(source)
    archive.restore(root / "isolated", earlier=True)
    isolated_version(root, archive, original, version["VersionId"], data)
    return version["VersionId"], data, upload["UploadId"], part


def verify_point(aws, shared, point):
    version, data, upload, part = point
    key = ["--bucket", "evidence", "--key", "original"]
    assert json.loads(aws("s3api", "get-object", *key, "/client/original"))["VersionId"] == version
    assert (shared / "original").read_bytes() == data
    lock = json.loads(aws("s3api", "get-object-legal-hold", *key, "--version-id", version))
    assert lock["LegalHold"]["Status"] == "ON"
    require_denial(aws, ["s3api", "delete-object", *key, "--version-id", version])
    require_denial(aws, ["s3api", "put-object", *key, "--body", "/client/ca"])
    bucket = ["--bucket", "evidence"]
    assert json.loads(aws("s3api", "get-bucket-abac", *bucket))["AbacStatus"]["Status"] == "Enabled"
    require_denial(aws, ["s3api", "put-object", *bucket, "--key", "frozen/item", "--body", "/client/ca",
                         "--tagging", "state=accepted"])
    aws("s3api", "put-object", *bucket, "--key", "active/item", "--body", "/client/ca", "--tagging", "state=accepted")
    guarded = ["s3api", "put-object", *bucket, "--key", "create/receipt", "--body", "/client/ca",
               "--tagging", "state=accepted"]
    require_denial(aws, guarded)
    guarded.extend(["--if-none-match", "*"])
    created = json.loads(aws(*guarded))
    require_denial(aws, guarded)
    metadata = json.loads(aws("s3api", "head-object", *bucket, "--key", "create/receipt"))
    assert metadata["VersionId"] == created["VersionId"]
    selection = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])
    target = ["--bucket", "evidence", "--key", "pending"]
    staged = json.loads(aws("s3api", "get-part", *target, "--upload-id", upload, "--part-number", "1",
                            "--checksum-mode", "ENABLED", "/client/before"))
    assert staged["MultipartUploadStatus"] == "IN_PROGRESS" and staged["ChecksumSHA256"] == part["ChecksumSHA256"]
    assert (shared / "before").read_bytes() == b"staged"
    aws("s3api", "complete-multipart-upload", *target, "--upload-id", upload,
        "--multipart-upload", json.dumps(dict(Parts=[selection])))
    aws("s3api", "get-object", *target, "/client/pending")
    assert (shared / "pending").read_bytes() == b"staged"
    print("Linux CLI authenticated pending part and completed the host-encrypted upload")


def copy_part(aws, shared):
    bucket = ["--bucket", "archive"]
    src = [*bucket, "--key", "receipt"]
    dst = [*bucket, "--key", "verified"]
    config = json.loads(aws("s3api", "get-bucket-default-storage-class", *bucket))
    assert config["DefaultStorageClassConfiguration"]["DefaultStorageClass"] == "STANDARD"
    expected = hashlib.sha256()
    with (shared / "large").open("wb") as f:
        for _ in range(101):
            chunk = secrets.token_bytes(1024**2)
            expected.update(chunk)
            f.write(chunk)
    aws("s3api", "put-object", *src, "--tagging", "department=internal", "--storage-class", "STANDARD", "--body", "/client/large")
    upload = json.loads(aws("s3api", "create-multipart-upload", *dst, "--checksum-algorithm", "SHA256"))
    session = [*dst, "--upload-id", upload["UploadId"]]
    number = [*session, "--part-number", "1"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::archive/*",
            "Condition": {"StringEquals": {"s3:ExistingObjectTag/department": "internal"}},
        }],
    }
    aws("s3api", "put-bucket-policy", *bucket, "--policy", json.dumps(policy))
    copy = ["s3api", "upload-part-copy", *number, "--copy-source", "archive/receipt"]
    require_denial(aws, copy)
    assert not json.loads(aws("s3api", "list-parts", *session)).get("Parts")
    aws("s3api", "delete-bucket-policy", *bucket)
    part = json.loads(aws(*copy))["CopyPartResult"]
    assert part["ChecksumSHA256"] == base64.b64encode(expected.digest()).decode()
    staged = json.loads(aws("s3api", "get-part", *number, "--checksum-mode", "ENABLED", "/client/staged"))
    assert staged["MultipartUploadStatus"] == "IN_PROGRESS" and staged["ETag"] == part["ETag"]
    assert staged["ChecksumSHA256"] == part["ChecksumSHA256"]
    with (shared / "staged").open("rb") as f:
        assert hashlib.file_digest(f, "sha256").digest() == expected.digest()
    selection = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])
    aws("s3api", "complete-multipart-upload", *session, "--multipart-upload", json.dumps({"Parts": [selection]}))
    done = json.loads(aws("s3api", "get-part", *number, "--range", "bytes=67108863-67108868", "/client/end"))
    assert done["MultipartUploadStatus"] == "COMPLETED"
    with (shared / "large").open("rb") as f:
        f.seek(67108863)
        assert (shared / "end").read_bytes() == f.read(6)


def full_disk(aws, cid, shared):
    # Reserve space only on our private, size-limited tmpfs, never on the host.
    def inside(command):
        return docker("exec", cid, "/bin/bash", "-ec", command)

    aws("s3api", "create-bucket", "--bucket", "retained", "--object-lock-enabled-for-bucket")
    payload = secrets.token_bytes(36 * 1024**2)
    (shared / "single").write_bytes(payload)
    aws("s3api", "put-object", "--bucket", "archive", "--key", "direct", "--body", "/client/single")
    dest = ["--bucket", "retained", "--key", "held"]
    hold = ["--object-lock-legal-hold-status", "ON"]
    prior = json.loads(aws("s3api", "put-object", *dest, "--body", "/client/input/small", *hold))
    put = ["s3api", "put-object", *dest, "--body", "/client/single", *hold]
    copy = ["s3api", "copy-object", *dest, "--copy-source", "archive/direct", *hold]
    session = [*dest, "--upload-id", json.loads(aws("s3api", "create-multipart-upload", *dest, *hold))["UploadId"]]
    number = [*session, "--part-number", "1"]
    old = json.loads(aws("s3api", "upload-part", *number, "--body", "/client/input/small"))
    staged = ["s3api", "upload-part-copy", *number, "--copy-source", "archive/direct"]
    if inside("stat -fc %T /limited").strip() != b"tmpfs":
        raise RuntimeError("expected isolated tmpfs")
    available = int(inside("df -kP /limited | tail -1 | awk '{print $4}'"))
    if not 128 * 1024 < available < 384 * 1024:
        raise RuntimeError("unexpected scratch capacity")
    reserve = (available - 20 * 1024) * 1024
    inside(f"set -C; head -c {reserve} /dev/zero >/limited/reserve")
    # The 36 MiB request fails before receiving the body. A 32 MiB
    # request stays in memory and reaches the database write instead.
    (shared / "in-memory").write_bytes(payload[:32 * 1024**2])
    small_put = ["s3api", "put-object", *dest, "--body", "/client/in-memory", *hold]
    for args in (put, copy, staged, small_put):
        try:
            aws(*args)
        except subprocess.CalledProcessError as error:
            assert error.returncode == 254
        else:
            raise AssertionError("write succeeded on full volume")
        head = json.loads(aws("s3api", "head-object", *dest))
        assert head["VersionId"] == prior["VersionId"] and head["ObjectLockLegalHoldStatus"] == "ON"
        versions = json.loads(aws("s3api", "list-object-versions", "--bucket", "retained"))
        assert len(versions["Versions"]) == 1
    listed = json.loads(aws("s3api", "list-parts", *session))["Parts"]
    assert len(listed) == 1 and listed[0]["ETag"] == old["ETag"]
    aws("s3api", "get-part", *number, "/client/prior")
    assert (shared / "prior").read_bytes() == b"123456789"
    inside(": >/limited/reserve")
    aws(*staged)
    aws("s3api", "get-part", *number, "/client/retry")
    assert (shared / "retry").read_bytes() == payload
    aws("s3api", "abort-multipart-upload", *session)
    latest = json.loads(aws(*copy))
    assert latest["VersionId"] != prior["VersionId"]
    for version, expected in ((latest, payload), (prior, b"123456789")):
        args = [*dest, "--version-id", version["VersionId"]]
        lock = json.loads(aws("s3api", "get-object-legal-hold", *args))
        assert lock["LegalHold"]["Status"] == "ON"
        aws("s3api", "get-object", *args, "/client/restored")
        assert (shared / "restored").read_bytes() == expected


def image_id(name):
    return docker("image", "inspect", "--format", "{{.Id}}", name).decode().strip()


server = image_id(options.server)
cli = image_id(options.cli)
flags = ["--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"]
secret = secrets.token_hex(32)
env = dict(
    os.environ,
    CUTIE_ACCESS_KEY="offline",
    CUTIE_SECRET_KEY=secret,
    AWS_ACCESS_KEY_ID="offline",
    AWS_SECRET_ACCESS_KEY=secret,
)
with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
    volume = docker("volume", "create").decode().strip()
    stack.callback(docker, "volume", "rm", volume)
    mounts = ["--network=none", "-v", f"{volume}:/data"]
    root = Path(directory)
    shared = root / "client"
    shared.mkdir()
    test_certificate(shared / "ca", root / "private")
    profile = dict(
        certificate="/data/ca",
        private_key="/data/private",
        db_key_file="/data/key",
        users=[],
        protected_buckets=[],
        hybrid_only=True,
    )
    db_key = secrets.token_bytes(32)
    extra = []
    if options.session:
        publisher_secret = secrets.token_hex(32)
        extra.append(("publisher", publisher_secret.encode()))
        auditor_secret = secrets.token_hex(32)
        extra.append(("auditor", auditor_secret.encode()))
        issuer_secret = secrets.token_hex(32)
        delegate_secret = secrets.token_hex(32)
        extra.extend([("reader", issuer_secret.encode()), ("delegate", delegate_secret.encode())])
        profile["bucket_owner_id"] = "123456789012"
        profile["users"] = [dict(name="reader", access_key="reader", secret_file="/data/reader",
                                 role="reader", buckets=["archive"], session_tokens=True),
                            dict(name="delegate", access_key="delegate", secret_file="/data/delegate",
                                 role="issuer", buckets=[])]
        profile["evidence_limits"] = dict(max_versions=1, max_bytes=9, puts_per_minute=2)
        profile["users"].append(dict(name="publisher", access_key="publisher", secret_file="/data/publisher",
                                     role="evidence_publisher", buckets=["evidence"], session_tokens=True))
        profile["users"].append(dict(name="auditor", access_key="auditor", secret_file="/data/auditor",
                                     role="evidence_reader", buckets=["evidence"]))
        profile["assume_roles"] = [dict(name="Read", role="reader", buckets=["archive"],
                                        trusted_access_keys=["delegate"])]
    if options.restore_point:
        point = host_snapshot(root, db_key)
        extra.append(("cutie.db", (root / "isolated" / "cutie.db").read_bytes()))
    for name, payload in [
        ("ca", (shared / "ca").read_bytes()),
        ("private", (root / "private").read_bytes()),
        ("key", db_key),
        *extra,
        ("profile", json.dumps(profile).encode()),
    ]:
        docker(
            "run",
            "--rm",
            "-i",
            *flags,
            *mounts,
            "--entrypoint",
            "/bin/bash",
            server,
            "-ec",
            'umask 077; set -C; cat > "/data/$1"',
            "install",
            name,
            data=payload,
        )
    storage = ["-e", "CUTIE_DATA=/data/store"]
    if options.restore_point:
        storage = ["-e", "CUTIE_DATA=/data"]
    elif options.disk_full:
        storage = ["--tmpfs", "/limited:rw,nodev,nosuid,noexec,size=384m,mode=1777",
                   "-e", "CUTIE_DATA=/limited/store", "-e", "CUTIE_PUT_MIB=40", "-e", "CUTIE_COPY_PART_MIB=40"]
    elif options.copy_part:
        storage.extend(["-e", "CUTIE_COPY_PART_MIB=128", "-e", "CUTIE_PUT_MIB=128"])
    elif options.large_put:
        storage.extend(["-e", "CUTIE_PUT_MIB=256", "-e", "CUTIE_RESERVE_MIB=512"])
        if options.parallel:
            storage.extend(["-e", "CUTIE_LARGE_WRITES=4", "-e", "CUTIE_PART_MIB=64"])

    if options.sealed:
        storage.extend(["-e", "CUTIE_SEAL_BODIES=1"])
    elif options.copy_part or options.disk_full:
        storage.extend(["-e", "CUTIE_SEAL_PARTS=1"])

    def launch(image):
        cid = (
            docker(
                "run",
                "-d",
                *flags,
                *mounts,
                "-e",
                "CUTIE_SECURITY_FILE=/data/profile",
                *storage,
                "-e",
                "CUTIE_ACCESS_KEY",
                "-e",
                "CUTIE_SECRET_KEY",
                "-e",
                "CUTIE_TLS_DIAGNOSTICS=1",
                image,
                env=env,
            )
            .decode()
            .strip()
        )
        stack.callback(docker, "rm", "-f", cid)
        return cid

    source = shared / "input"
    source.mkdir()
    (source / "small").write_bytes(b"123456789")
    (source / "large").write_bytes(secrets.token_bytes(17 * 1024**2))
    (shared / "config").write_text(
        "[default]\ns3 =\n    preferred_transfer_client = classic\n" if options.classic else ""
    )

    def aws(*args, credentials=None, stdin=None):
        client_env = dict(env)
        client_env.pop("AWS_SESSION_TOKEN", None)
        if credentials:
            client_env.update(credentials)
        return docker(
            "run",
            "--rm",
            *(["-i"] if stdin is not None else []),
            *flags,
            "--network=container:" + cid,
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{shared}:/client",
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            *(["-e", "AWS_SESSION_TOKEN"] if "AWS_SESSION_TOKEN" in client_env else []),
            "-e",
            "AWS_CA_BUNDLE=/client/ca",
            "-e",
            "AWS_CONFIG_FILE=/client/config",
            "-e",
            "AWS_DEFAULT_REGION=us-east-1",
            "-e",
            "AWS_EC2_METADATA_DISABLED=true",
            *(["-e", "AWS_MAX_ATTEMPTS=1"] if options.disk_full or options.parallel or options.session else []),
            "-e",
            "HOME=/tmp",
            cli,
            "--endpoint-url",
            "https://127.0.0.1:9000",
            *args,
            data=stdin,
            env=client_env,
        )

    if options.upgrade_from:
        previous = image_id(options.upgrade_from)
        assert previous != server, "supply a distinct previous image"
        cid = launch(previous)
        retained = ["--bucket", "retained"]
        held = [*retained, "--key", "original"]
        output = [*retained, "--key", "pending"]
        try:
            aws("s3api", "create-bucket", *retained, "--object-lock-enabled-for-bucket")
            version = json.loads(aws("s3api", "put-object", *held, "--tagging", "state=sealed",
                                     "--object-lock-legal-hold-status", "ON", "--body", "/client/input/small"))
            rule = dict(Effect="Deny", Principal="*", Action="s3:GetObjectVersion",
                        Resource="arn:aws:s3:::retained/*",
                        Condition={"StringEquals": {"s3:ExistingObjectTag/state": "sealed"}})
            aws("s3api", "put-bucket-policy", *retained, "--policy",
                json.dumps(dict(Version="2012-10-17", Statement=[rule])))
            upload = json.loads(aws("s3api", "create-multipart-upload", *output, "--tagging", "state=sealed",
                                    "--checksum-algorithm", "SHA256"))
            pending = [*output, "--upload-id", upload["UploadId"]]
            part = json.loads(aws("s3api", "upload-part", *pending, "--part-number", "1",
                                  "--body", "/client/input/small", "--checksum-algorithm", "SHA256"))
        finally:
            docker("stop", cid)

    cid = launch(server)
    try:
        if options.restore_point:
            verify_point(aws, shared, point)
        if options.upgrade_from:
            historical = [*held, "--version-id", version["VersionId"]]
            denied = ["s3api", "get-object", *historical, "/client/denied"]
            require_denial(aws, denied)
            assert json.loads(aws("s3api", "get-object-legal-hold", *historical))["LegalHold"]["Status"] == "ON"
            require_denial(aws, ["s3api", "delete-object", *historical])
            rule.update(Action="s3:PutObject", Condition={"StringNotEquals": {
                "s3:RequestObjectTag/state": ["approved", "published"]}})
            aws("s3api", "put-bucket-policy", *retained, "--policy",
                json.dumps(dict(Version="2012-10-17", Statement=[rule])))
            selection = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])
            finish = ["s3api", "complete-multipart-upload", *pending, "--multipart-upload",
                      json.dumps({"Parts": [selection]})]
            require_denial(aws, finish)
            assert json.loads(aws("s3api", "list-parts", *pending))["Parts"][0]["ETag"] == part["ETag"]
            aws("s3api", "delete-bucket-policy", *retained)
            aws(*finish)
            for key_args in (historical, output):
                aws("s3api", "get-object", *key_args, "/client/verified")
                assert (shared / "verified").read_bytes() == b"123456789"
                (shared / "verified").unlink()
        print(aws("--version").decode().strip(), flush=True)
        aws("s3", "mb", "s3://archive")
        aws("s3", "sync", "/client/input", "s3://archive/")
        aws("s3", "cp", "s3://archive/large", "s3://archive/copy")
        aws("s3", "sync", "s3://archive/", "/client/output")
        if options.sealed:
            bucket = ["--bucket", "archive"]
            config = json.loads(aws("s3api", "get-bucket-encryption", *bucket))
            rules = config["ServerSideEncryptionConfiguration"]["Rules"]
            assert rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256"
            assert rules[0]["BlockedEncryptionTypes"]["EncryptionType"] == ["SSE-C"]
            aws("s3api", "put-bucket-encryption", *bucket, "--server-side-encryption-configuration",
                json.dumps(config["ServerSideEncryptionConfiguration"]))
            active = json.loads(aws("s3api", "get-bucket-encryption", *bucket))
            assert active["ServerSideEncryptionConfiguration"]["Rules"][0]["BucketKeyEnabled"] is False
            assert json.loads(aws("s3api", "head-object", *bucket, "--key", "copy"))["ServerSideEncryption"] == "AES256"
            aws("s3", "cp", "/client/input/small", "s3://archive/explicit", "--sse", "AES256",
                "--content-encoding", "identity", "--content-language", "ko-KR", "--expires", "2030-01-01T00:00:00Z")
            aws("s3", "cp", "s3://archive/explicit", "s3://archive/second", "--sse", "AES256")
            obj = [*bucket, "--key", "second"]
            reply = json.loads(aws("s3api", "get-object", *obj, "/client/aes"))
            assert reply["ServerSideEncryption"] == "AES256"
            assert reply["ContentLanguage"] == "ko-KR" and reply["ContentEncoding"] == "identity"
            assert "2030" in reply["Expires"]
            print("Offline CLI representation headers survived encrypted server-side copy")
            assert (shared / "aes").read_bytes() == b"123456789"
            if options.session:
                policy = {"Version":"2012-10-17","Statement":[{
                    "Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::archive/require-*",
                    "Condition":{"StringNotEquals":{"s3:x-amz-server-side-encryption":"AES256"}}}]}
                aws("s3api", "put-bucket-policy", *bucket, "--policy", json.dumps(policy))
                require_denial(aws, ["s3api", "create-multipart-upload", *bucket, "--key", "require-large"])
                aws("s3", "cp", "/client/input/large", "s3://archive/require-large", "--sse", "AES256")
                result = json.loads(aws("s3api", "get-object", *bucket, "--key", "require-large", "/client/required"))
                assert result["ServerSideEncryption"] == "AES256" and "-" in result["ETag"]
                assert (shared / "required").read_bytes() == (shared / "input" / "large").read_bytes()
                aws("s3api", "delete-bucket-policy", *bucket)
                print("Multipart encryption policy rejected missing choice and preserved 17 MiB CLI bytes")
            aws("s3api", "delete-bucket-encryption", *bucket)
            reset = json.loads(aws("s3api", "get-bucket-encryption", *bucket))
            assert reset["ServerSideEncryptionConfiguration"] == config["ServerSideEncryptionConfiguration"]
            print("Offline AES256 default, explicit upload, copy, download and encryption reset passed")
        if options.session:
            item = ["--bucket", "archive", "--key", "small"]
            stream = (source / "large").read_bytes()
            aws("s3", "cp", "-", "s3://archive/stdin", "--no-progress", stdin=stream)
            materials = [issuer_secret, delegate_secret, auditor_secret, publisher_secret]
            aws("s3api", "create-bucket", "--bucket", "evidence", "--object-lock-enabled-for-bucket")
            data = (source / "small").read_bytes()
            path = "cutie-evidence/v1/" + hashlib.sha256(data).hexdigest() + ".json"
            record = ["--bucket", "evidence", "--key", path]
            preflight_command = ["exec", cid, "cutie-storage", "--check-evidence", "evidence", str(len(data))]
            before = json.loads(docker(*preflight_command))
            assert before["sufficient"] and before["evidence"]["remaining_bytes"] == len(data)
            parent = dict(AWS_ACCESS_KEY_ID="publisher", AWS_SECRET_ACCESS_KEY=publisher_secret)
            session = json.loads(aws("sts", "get-session-token", "--duration-seconds", "900",
                                     credentials=parent))["Credentials"]
            publishing = dict(AWS_ACCESS_KEY_ID=session["AccessKeyId"],
                              AWS_SECRET_ACCESS_KEY=session["SecretAccessKey"],
                              AWS_SESSION_TOKEN=session["SessionToken"])
            materials.extend(publishing.values())

            def publisher(*args):
                return aws(*args, credentials=publishing)

            command = ["s3api", "put-object", *record, "--object-lock-legal-hold-status", "ON",
                       "--server-side-encryption", "AES256", "--body", "/client/input/small",
                       "--checksum-sha256", base64.b64encode(hashlib.sha256(data).digest()).decode()]
            require_denial(publisher, command)
            saved = json.loads(publisher(*command, "--if-none-match", "*"))
            after = json.loads(docker(*preflight_command, check=False))
            assert not after["sufficient"] and not after["evidence"]["within_limits"]
            assert after["evidence"]["remaining_bytes"] == after["evidence"]["remaining_versions"] == 0
            assert after["evidence"]["puts_per_minute"] == 2
            print("Live Linux vault preflight matched actual publication bytes and version count")
            extra_body = b"abcdefghi"
            (shared / "extra-record").write_bytes(extra_body)
            extra_path = "cutie-evidence/v1/" + hashlib.sha256(extra_body).hexdigest() + ".json"
            changes = {path: extra_path, "/client/input/small": "/client/extra-record",
                       command[-1]: base64.b64encode(hashlib.sha256(extra_body).digest()).decode()}
            retry = [*(changes.get(arg, arg) for arg in command), "--if-none-match", "*"]
            require_denial(publisher, retry)
            require_denial(publisher, retry)
            require_denial(publisher, ["s3api", "list-object-versions", "--bucket", "evidence"])
            scoped = json.loads(publisher("s3api", "list-object-versions", "--bucket", "evidence", "--prefix", path))
            assert [v["VersionId"] for v in scoped["Versions"]] == [saved["VersionId"]]
            require_denial(publisher, ["s3api", "delete-object", *record])
            pinned = [*record, "--version-id", saved["VersionId"]]
            aws("s3api", "delete-object", *record)

            def auditor(*args):
                return aws(*args, credentials=dict(AWS_ACCESS_KEY_ID="auditor", AWS_SECRET_ACCESS_KEY=auditor_secret))

            require_denial(auditor, ["s3api", "get-object", *record, "/client/denied-evidence"])
            require_denial(auditor, ["s3api", "delete-object", *pinned])
            auditor("s3api", "get-object", *pinned, "/client/evidence")
            assert (shared / "evidence").read_bytes() == data
            require_denial(auditor, ["s3api", "get-object-retention", *record])
            assert json.loads(auditor("s3api", "get-object-retention", *pinned))["Retention"] == {}
            assert json.loads(auditor("s3api", "get-object-legal-hold", *pinned))["LegalHold"]["Status"] == "ON"
            for key, password, action in (("reader", issuer_secret, "get-session-token"),
                                           ("delegate", delegate_secret, "assume-role")):
                parent = dict(AWS_ACCESS_KEY_ID=key, AWS_SECRET_ACCESS_KEY=password)
                role_args = []
                if key == "delegate":
                    require_denial(lambda *args: aws(*args, credentials=parent), ["s3api", "head-object", *item])
                    role_args = ["--role-arn", "arn:aws:iam::123456789012:role/Read", "--role-session-name", "local"]
                issued = json.loads(aws("sts", action, "--duration-seconds", "900", *role_args,
                                        credentials=parent))["Credentials"]
                temporary = dict(AWS_ACCESS_KEY_ID=issued["AccessKeyId"],
                                 AWS_SECRET_ACCESS_KEY=issued["SecretAccessKey"],
                                 AWS_SESSION_TOKEN=issued["SessionToken"])
                materials.extend(temporary.values())

                def reader(*args):
                    return aws(*args, credentials=temporary)

                identity = json.loads(reader("sts", "get-caller-identity"))
                if key == "delegate":
                    assert identity["Arn"] == "arn:aws:sts::123456789012:assumed-role/Read/local"
                else:
                    assert identity["UserId"] == "reader"
                reader("s3api", "get-object", *item, "/client/" + key)
                assert (shared / key).read_bytes() == b"123456789"
                assert reader("s3", "cp", "s3://archive/stdin", "-", "--no-progress") == stream
                require_denial(reader, ["s3api", "delete-object", *item])
            aws("s3", "rm", "s3://archive/stdin")
            print("17 MiB offline stdin matched stdout for token and assumed role")
        for key in ("small", "large", "copy"):
            assert (shared / "output" / key).read_bytes() == (
                source / ("large" if key == "copy" else key)
            ).read_bytes()
            head = json.loads(
                aws("s3api", "head-object", "--bucket", "archive", "--key", key, "--checksum-mode", "ENABLED")
            )
            assert head.get("ChecksumType") == "FULL_OBJECT" and head.get("ChecksumCRC64NVME"), key
            if key == "small":
                assert head["ChecksumCRC64NVME"] == "rosUhgp5mIg="
            elif key == "large":
                original = head["ChecksumCRC64NVME"]
            else:
                assert head["ChecksumCRC64NVME"] == original
        # Read an actual staged part, then the same upload ID after completion.
        key_args = ["--bucket", "archive", "--key", "resume"]
        upload = json.loads(aws("s3api", "create-multipart-upload", *key_args, "--checksum-algorithm", "SHA256"))
        session = [*key_args, "--upload-id", upload["UploadId"]]
        number = [*session, "--part-number", "1"]
        part = json.loads(aws("s3api", "upload-part", *number, "--checksum-algorithm", "SHA256",
                              "--body", "/client/input/small"))
        staged = json.loads(aws("s3api", "get-part", *number, "--checksum-mode", "ENABLED", "/client/staged"))
        assert staged["MultipartUploadStatus"] == "IN_PROGRESS" and staged["ETag"] == part["ETag"]
        assert staged["ChecksumSHA256"] == part["ChecksumSHA256"]
        assert (shared / "staged").read_bytes() == b"123456789"
        selection = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])
        aws("s3api", "complete-multipart-upload", *session, "--multipart-upload", json.dumps({"Parts": [selection]}))
        done = json.loads(aws("s3api", "get-part", *number, "--range", "bytes=1-3", "/client/complete"))
        assert done["MultipartUploadStatus"] == "COMPLETED" and done["ContentRange"] == "bytes 1-3/9"
        assert (shared / "complete").read_bytes() == b"234"
        if options.disk_full:
            full_disk(aws, cid, shared)
        elif options.large_put:
            stat = docker("exec", cid, "df", "-kP", "/data").splitlines()[-1].split()
            preflight(shared, int(stat[3]) * 1024)
            digest = large_put(aws, shared)
            if options.parallel:
                with (shared / "config").open("a") as cfg:
                    cfg.write("    max_concurrent_requests = 4\n    multipart_threshold = 64MB\n"
                              "    multipart_chunksize = 64MB\n")
                aws("s3", "cp", "/client/single", "s3://retained/parallel", "--no-progress")
                item = ["--bucket", "retained", "--key", "parallel"]
                aws("s3api", "put-object-legal-hold", *item, "--legal-hold", '{"Status":"ON"}')
                result = json.loads(aws("s3api", "get-object", *item, "/client/parallel"))
                assert result["ETag"].endswith('-4"') and result["ObjectLockLegalHoldStatus"] == "ON"
                with (shared / "parallel").open("rb") as stream:
                    assert hashlib.file_digest(stream, "sha256").digest() == digest
        elif options.copy_part:
            copy_part(aws, shared)
    finally:
        docker("stop", cid)
        lines = (
            subprocess.check_output(["docker", "logs", cid], stderr=subprocess.STDOUT, timeout=30)
            .decode()
            .splitlines()
        )
        for line in lines:
            if line.startswith("TLS handshake failures "):
                print(line)
    totals = [
        json.loads(line.removeprefix("TLS handshake failures "))
        for line in lines
        if line.startswith("TLS handshake failures ")
    ]
    assert len(totals) == 1 and not any(totals[0].values())
    events = [json.loads(line) for line in lines if line.startswith("{")]
    assert events and all(e["tls_group"] == "X25519MLKEM768" for e in events)
    assert any(e["request"]["operation"] == "CompleteMultipartUpload" and e["status"] == 200 for e in events)
    if options.restore_point:
        failures = [(e["request"]["operation"], e["status"]) for e in events if e["status"] >= 400]
        assert failures == [("DeleteObject", 403), ("PutObject", 403), ("PutObject", 403),
                            ("PutObject", 403), ("PutObject", 412)], failures
        print("Native to Linux restore preserved historical bytes, legal hold, bucket ABAC, conditional policy, required tags and pending upload")
    if options.upgrade_from:
        failures = [(e["request"]["operation"], e["status"]) for e in events if e["status"] >= 400]
        assert failures == [("GetObject", 403), ("DeleteObject", 403), ("CompleteMultipartUpload", 403)], failures
        print("Encrypted upgrade preserved the previous tag policy, held object and pending upload")
    if options.session:
        assert all(value not in line for line in lines for value in materials)
        publications = [e for e in events if e["request"]["actor"] == "publisher"]
        issue = publications.pop(0)
        assert issue["request"]["operation"] == "GetSessionToken" and issue["status"] == 200
        assert all(e["request"]["access_key_sha256"] == issue["result"]["issued_access_key_sha256"]
                   for e in publications)
        writes = [(e["request"]["operation"], e["status"]) for e in publications]
        assert writes == [("PutObject", 403), ("PutObject", 200), ("PutObject", 400),
                          ("PutObject", 503), ("ListObjectVersions", 403),
                          ("ListObjectVersions", 200), ("DeleteObject", 403)], writes
        print("Offline evidence publisher verified conditional PUT, scoped version list, delete denial and session audit with quota and rate refusal")
        evidence = [(e["request"]["operation"], e["status"]) for e in events if e["request"]["actor"] == "auditor"]
        assert evidence == [("GetObject", 403), ("DeleteObject", 403), ("GetObject", 200),
                            ("GetObjectRetention", 403), ("GetObjectRetention", 200),
                            ("GetObjectLegalHold", 200)], evidence
        print("Offline evidence reader verified historical GET, hold, current denial and delete denial")
        for actor, method in (("reader", "GetSessionToken"), ("delegate", "AssumeRole")):
            role = "assumed-role/123456789012/Read/delegate" if method == "AssumeRole" else actor
            session_events = [e for e in events if e["request"]["actor"] in (actor, role)]
            if role != actor:
                denial = session_events.pop(0)
                assert denial["request"]["operation"] == "HeadObject" and denial["status"] == 403
            observed = [(e["request"]["operation"], e["status"]) for e in session_events]
            assert observed[:3] == [(method, 200), ("GetCallerIdentity", 200), ("GetObject", 200)]
            assert observed[-1] == ("DeleteObject", 403)
            download = observed[3:-1]
            if download[:1] == [("HeadObject", 200)]:
                download = download[1:]
            assert download == [("GetObject", 200)] or (
                len(download) >= 2 and all(op == ("GetObject", 206) for op in download)
            ), observed
            fingerprint = session_events[0]["result"]["issued_access_key_sha256"]
            assert all(e["request"]["access_key_sha256"] == fingerprint and e["request"]["actor"] == role
                       for e in session_events[1:])
        print("Offline STS session and role, reader access, denied deletion and audit correlation passed")
    reads = [e["status"] for e in events if e["request"]["operation"] == "GetPart"]
    expected = [200, 200, 206] if options.restore_point else [200, 206]
    if options.copy_part:
        expected.extend([200, 206])
    if options.disk_full:
        expected.extend([200, 200])
    assert reads == expected, reads
    if options.copy_part:
        copies = [e["status"] for e in events if e["request"]["operation"] == "UploadPartCopy"]
        assert copies[-2:] == [403, 200], copies
        print("101 MiB copy denial, retry, staged SHA256 and completed range passed")
    if options.disk_full:
        failures = [(e["request"]["operation"], e["status"]) for e in events if e["status"] >= 500]
        assert failures == [("PutObject", 503), ("CopyObject", 500),
                            ("UploadPartCopy", 500), ("PutObject", 500)], failures
        assert sum("SQLITE_FULL" in line for line in lines) >= 3
        print("Isolated disk exhaustion preserved the staged part and both held versions after retry")
    if options.parallel:
        assert not any(e["status"] >= 500 for e in events)
        parts = [e["status"] for e in events if e["request"]["operation"] == "UploadPart"
                 and e["request"]["bucket"] == "retained"]
        assert parts == [200] * 4, parts
        print("Offline classic 4 x 64 MiB, SHA256 and legal hold passed without retries")
    if options.large_put:
        print("256 MiB PUT, conditional copy, SHA256 and both legal holds passed")
    print("Offline hybrid CLI round trip and GetPart passed", len(events))
