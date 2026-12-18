"""Exercise the independent file engine only on private temporary volumes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup

MIB = 1024**2


def reject(code, call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
    else:
        raise AssertionError(call)


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
    root = Path(folder).resolve()
    catalog = root / "catalog"
    profile = root / "tls"
    setup(profile)
    volumes = [root / str(n) for n in range(3)]
    for path in [catalog, *volumes]:
        path.mkdir()
    os.environ.update(CUTIE_ENGINE="stripe-v1", CUTIE_DATA=str(catalog),
                      CUTIE_SECURITY_FILE=str(profile / "profile.json"),
                      CUTIE_VOLUMES=json.dumps(list(map(str, volumes))))

    def run(*args, fail=False, **changes):
        result = subprocess.run([release, *args], env=dict(os.environ, **changes),
                                capture_output=True, timeout=40)
        assert (result.returncode != 0) == fail, result.stderr[-500:]
        return result.stdout

    if prior := os.getenv("CUTIE_PRE_STRIPE_BIN"):
        with tempfile.TemporaryDirectory(dir=root) as old, patch.dict(os.environ):
            legacy = Path(old)
            paths = [legacy / str(i) for i in range(4)]
            for path in paths:
                path.mkdir()
            os.environ.update(CUTIE_DATA=str(paths[0]), CUTIE_VOLUMES=json.dumps(list(map(str, paths[1:]))))
            item = dict(Bucket="upgrade-source", Key="archive")
            subprocess.run([prior,"--init-stripes"],check=True,timeout=30)
            with patch("recovery.release",Path(prior)), server(paths[0], security=profile) as (s3, _):
                s3.create_bucket(Bucket=item["Bucket"])
                s3.put_object(**item, Body=b"pre-upgrade")
            run("--scrub-stripes",fail=True)
            run("--upgrade-stripes")
            with server(paths[0], security=profile) as (s3, _):
                assert s3.get_object(**item)["Body"].read() == b"pre-upgrade"
            assert subprocess.run([prior,"--scrub-stripes"], capture_output=True, timeout=30).returncode
            print("Previous stripe marker upgraded, body intact, downgrade rejected")
    run("--init-stripes")
    run("--init-stripes", fail=True)
    run("--scrub-stripes", fail=True, CUTIE_VOLUMES=json.dumps(list(map(str, reversed(volumes)))))
    other = root / "other"
    setup(other)
    run("--scrub-stripes", fail=True, CUTIE_SECURITY_FILE=str(other / "profile.json"))
    bucket = dict(Bucket="file-engine")
    obj = dict(**bucket, Key="유나/../../α + ?%")
    data = os.urandom(4 * MIB + 32)
    with server(catalog, security=profile) as (s3, proc):
        run("--gc-stripes", fail=True)
        duplicate = shutil.copytree(catalog, root / "duplicate")
        run("--gc-stripes", fail=True, CUTIE_DATA=str(duplicate))
        s3.create_bucket(**bucket)
        aborted = dict(**obj, UploadId=s3.create_multipart_upload(**obj)["UploadId"])
        s3.abort_multipart_upload(**aborted)
        reject("NoSuchUpload", s3.list_parts, **aborted)
        assert s3.list_buckets()["Buckets"][0]["Name"] == bucket["Bucket"]
        s3.head_bucket(**bucket)
        result = s3.put_object(**obj, Body=data, Metadata={"kind": "report"}, IfNoneMatch="*")
        assert result["ETag"] == '"' + hashlib.md5(data).hexdigest() + '"'
        assert s3.head_object(**obj)["Metadata"] == {"kind": "report"}
        reject("PreconditionFailed", s3.put_object, **obj, Body=b"bad", IfNoneMatch="*")
        reject("BadDigest", s3.put_object, **obj, Body=b"bad", ChecksumSHA256="wrong")
        assert s3.get_object(**obj, Range="bytes=4194300-4194312")["Body"].read() == data[4194300:4194313]
        assert s3.list_objects_v2(**bucket)["Contents"][0]["Key"] == obj["Key"]
        assert not (catalog / "cutie.db").exists()
        # Two simultaneous creators must not both commit.
        race = dict(**bucket, Key="race")

        def create(value):
            try:
                s3.put_object(**race, Body=value, IfNoneMatch="*")
                return value
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412
                return None

        with ThreadPoolExecutor(2) as pool:
            winner, = filter(None, pool.map(create, [b"one", b"two"]))
        assert s3.get_object(**race)["Body"].read() == winner
        deleted = s3.delete_objects(**bucket, Delete={"Objects": [{"Key": race["Key"]}]})
        assert deleted["Deleted"][0]["Key"] == race["Key"] and not deleted.get("Errors")
        proc.kill()
        proc.wait()
    run("--gc-stripes")
    assert b"orphaned=0" in run("--scrub-stripes")
    for path in [catalog, *volumes]:
        assert all(data[:128] not in f.read_bytes() for f in path.iterdir() if f.is_file())
    first = max(volumes[0].glob("*.shard"), key=lambda p: p.stat().st_size)
    original = first.read_bytes()
    first.write_bytes(b"damaged")
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == data
        assert first.read_bytes() == original
        upload = dict(**obj, UploadId=s3.create_multipart_upload(**obj, ChecksumAlgorithm="SHA256")["UploadId"])
        block = os.urandom(8 * MIB)
        count = 129 if os.getenv("CUTIE_STRIPE_LARGE") else 2
        parts = []
        for number in range(1, count + 1):
            p = s3.upload_part(**upload, Body=block, PartNumber=number, ChecksumAlgorithm="SHA256")
            parts.append(dict(ETag=p["ETag"], PartNumber=number, ChecksumSHA256=p["ChecksumSHA256"]))
    volumes[1].rename(root / "lost-disk")
    volumes[1].mkdir()
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == data
        reject("InternalError", s3.delete_object, **obj)
        assert not list(volumes[1].iterdir())
    run("--gc-stripes", fail=True)
    run("--rebuild-stripe")
    assert sorted(f.name for f in volumes[1].iterdir()) == sorted(f.name for f in (root / "lost-disk").iterdir())
    run("--rebuild-stripe", fail=True)
    first.unlink()
    assert b"repaired=1" in run("--gc-stripes")
    assert first.read_bytes() == original
    parity = volumes[2] / first.name
    saved = parity.read_bytes()
    first.unlink()
    parity.unlink()
    run("--gc-stripes", fail=True)
    with server(catalog, security=profile) as (s3, _):
        reject("InternalError", s3.get_object, **obj)
    parity.write_bytes(saved)
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == data
        assert len(s3.list_parts(**upload)["Parts"]) == count
        reject("InvalidPartOrder", s3.complete_multipart_upload, **upload,
               MultipartUpload={"Parts": parts[::-1]})
        assert s3.get_object(**obj)["Body"].read() == data
        s3.complete_multipart_upload(**upload, MultipartUpload={"Parts": parts})
        assert s3.head_object(**obj)["ContentLength"] == len(block) * count
        assert s3.get_object(**obj, Range="bytes=8388604-8388611")["Body"].read() == block[-4:] + block[:4]
        proc_body = s3.get_object(**obj)["Body"]
        for _ in range(count):
            assert proc_body.read(len(block)) == block
        assert not proc_body.read()
        s3.delete_object(**obj)
        s3.delete_bucket(**bucket)
    run("--gc-stripes")
    assert not any(f for v in volumes for f in v.glob("*.shard"))
    assert not (catalog / "cutie.db").exists()
    print(f"Stripe catalog, restart, parity repair, dual loss refusal and {count * 8} MiB multipart passed")

    # Import from a distinct, stopped, encrypted store. Only plain current
    # objects qualify, never silently discard retention, tags or version state.
    legacy = root / "legacy"
    with patch.dict(os.environ, CUTIE_ENGINE="sqlite", CUTIE_SEAL_BODIES="1"):
        del os.environ["CUTIE_VOLUMES"]
        with server(legacy, security=other) as (s3, _):
            s3.create_bucket(**bucket)
            s3.put_object(**obj, Body=data, ContentType="image/png", Metadata={"sample": "yes"})
            s3.create_bucket(Bucket="protected", ObjectLockEnabledForBucket=True)
            s3.create_bucket(Bucket="labeled")
            s3.put_object(Bucket="labeled", Key="test", Body=b"private", Tagging="owner=test")
    source = legacy / "cutie.db"
    before = hashlib.sha256(source.read_bytes()).digest()
    command = ["--import-stripe-bucket", legacy, other / "profile.json"]
    run(*command, "protected", fail=True)
    run(*command, "labeled", fail=True)
    run(*command, bucket["Bucket"])
    run(*command, bucket["Bucket"], fail=True)
    assert hashlib.sha256(source.read_bytes()).digest() == before
    with server(catalog, security=profile) as (s3, _):
        assert len(s3.list_buckets()["Buckets"]) == 1
        resp = s3.get_object(**obj)
        assert resp["Metadata"]["sample"] == "yes" and resp["ContentType"] == "image/png"
        assert resp["Body"].read() == data
    print("SQLCipher import preserved bytes, metadata and source digest, rejected protected and tagged buckets")

    replica = shutil.copytree(catalog, root / "cold-catalog")
    disks = [shutil.copytree(v, root / ("cold-" + v.name)) for v in volumes]
    with patch.dict(os.environ, CUTIE_VOLUMES=json.dumps(list(map(str, disks)))):
        run("--scrub-stripes", CUTIE_DATA=str(replica))
        with server(replica, security=profile) as (s3, _):
            assert s3.get_object(**obj)["Body"].read() == data
        manifest, = replica.glob("part-*")
        manifest.write_bytes(b"broken")
        run("--gc-stripes", fail=True, CUTIE_DATA=str(replica))
        assert all(list(d.glob("*.shard")) for d in disks)
    print("Cold restore, exclusive volume locks and corrupted catalog GC refusal passed")
