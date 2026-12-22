"""Two independent encrypted S3 servers, immutable archive and verified recovery."""
from contextlib import contextmanager
import json
import secrets
import socket
import ssl
import subprocess
import time
from urllib.request import urlopen
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ceph_extended import server, launch
from tier import endpoint, export, restore, sweep, send, checksum, PART
from datetime import datetime, timezone, timedelta


def refused(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (ValueError, ClientError) as exc:
        if isinstance(exc, ClientError):
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] in (403, 404, 412), exc
        return
    raise AssertionError("expected failure")


def connect(cfg, root, name):
    os.environ.update({name + "_URL": "https://127.0.0.1:" + cfg["port"],
                       name + "_CA": str(root / "cert"),
                       name + "_ACCESS_KEY": cfg["access_key"],
                       name + "_SECRET_KEY": cfg["secret_key"]})
    return endpoint(name)


@contextmanager
def archive_server(path):
    if not os.getenv("MINIO_BIN"):
        with server(path, True) as cfg:
            yield cfg
        return
    with server(path, True):
        pass
    certs = path / "certs"
    certs.mkdir()
    (certs / "public.crt").hardlink_to(path / "cert")
    (certs / "private.key").hardlink_to(path / "private")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    address = "127.0.0.1:" + port
    secret = secrets.token_hex(32)
    api = subprocess.Popen(
        [os.environ["MINIO_BIN"], "server", "--certs-dir", str(certs),
         "--address", address, str(path / "minio")],
        env=dict(PATH=os.environ["PATH"], HOME=str(path), MINIO_ROOT_USER="cold",
                 MINIO_ROOT_PASSWORD=secret, MINIO_BROWSER="off", MINIO_UPDATE="off"),
    )
    try:
        ctx = ssl.create_default_context(cafile=str(path / "cert"))
        for _ in range(150):
            if api.poll() is not None:
                raise RuntimeError("MinIO exited")
            try:
                with urlopen("https://" + address + "/minio/health/cluster", context=ctx, timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("MinIO failed to become ready")
        yield dict(port=port, access_key="cold", secret_key=secret)
    finally:
        api.terminate()
        api.wait(timeout=15)


with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    hotroot, coldroot = base / "hot", base / "cold"
    env = {}
    with server(hotroot, True, env):
        pass
    env.pop("CUTIE_MINIO_COMPAT")
    env["CUTIE_TIER_EXPORT"] = "1"
    with archive_server(coldroot) as cfg, launch(env) as primary:
        cold = connect(cfg, coldroot, "CUTIE_COLD")
        hot = connect(primary, hotroot, "CUTIE_HOT")
        cold.create_bucket(Bucket="archive", ObjectLockEnabledForBucket=True)
        hot.create_bucket(Bucket="active")
        hot.put_bucket_versioning(Bucket="active", VersioningConfiguration={"Status": "Enabled"})
        obj = dict(Bucket="active", Key="폴더/data")
        older = hot.put_object(**obj, Body=b"prior")["VersionId"]
        data = os.urandom(131072)
        version = hot.put_object(**obj, Metadata={"check": "yes"}, Body=data)["VersionId"]
        source = dict(**obj, VersionId=version)
        receipt = base / "receipt"
        with patch.object(cold, "get_object_retention", return_value={"Retention":{"Mode":"GOVERNANCE"}}):
            refused(export, hot, cold, source, "archive", receipt, 1, True)
        assert not receipt.exists() and hot.get_object(**source)["Body"].read() == data
        export(hot, cold, source, "archive", receipt, 1, True)
        refused(hot.get_object, **obj)
        refused(hot.get_object, **source)
        assert hot.get_object(**obj, VersionId=older)["Body"].read() == b"prior"
        altered = base / "altered"
        altered.write_text(json.dumps(dict(json.loads(receipt.read_bytes()), sha256="0"*64)))
        refused(restore, hot, cold, altered, obj)
        refused(hot.get_object, **obj)
        restore(hot, cold, receipt, obj)
        refused(restore, hot, cold, receipt, obj)
        export(hot, cold, dict(**obj, VersionId=older), "archive", base/"older", 1, True)
        item = hot.get_object(**obj)
        assert item["Body"].read() == data and item["Metadata"] == {"check":"yes"}
        refused(hot.get_object, **obj, VersionId=older)
        hot.put_object(Bucket="active", Key="keep", Body=b"keep")
        args = (hot, cold, "active", "폴더/", base, "archive", 30, 1, 5)
        assert sweep(*args, True) == 0
        with patch("tier.datetime", wraps=datetime) as now:
            now.now.return_value = datetime.now(timezone.utc) + timedelta(days=2)
            assert sweep(*args, False) == 1
            assert sweep(*args, True) == 1
            assert sweep(*args, True) == 0
        refused(hot.get_object, **obj)
        assert hot.get_object(Bucket="active", Key="keep")["Body"].read() == b"keep"
        # Nine parts. Do not allocate a whole test object in memory.
        import hashlib
        with tempfile.TemporaryFile() as body:
            sha = hashlib.sha256()
            for i in range(65):
                block = bytes([i]) * (PART // 8)
                body.write(block)
                sha.update(block)
            large = dict(Bucket="active", Key="large")
            size = body.tell()
            body.seek(0)
            v = send(hot, large, body, size, sha.hexdigest(), {})["VersionId"]
            export(hot, cold, dict(**large, VersionId=v), "archive", base/"large", 1, True)
            refused(hot.get_object, **large)
            restore(hot, cold, base/"large", large)
            assert checksum(hot.get_object(**large)) == sha.hexdigest()
            print("65 MiB multipart archive and restore passed")
print("External S3 archive, retention check, version retirement and verified restore passed")


def until(fn, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if fn():
            return
        time.sleep(0.25)
    raise AssertionError("tier state did not converge")


with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    hotroot, coldroot = base / "primary", base / "secondary"
    env = {}
    with server(hotroot, True, env):
        pass
    env.pop("CUTIE_MINIO_COMPAT")
    receipts = base / "receipts"
    receipts.mkdir(mode=0o700)
    with archive_server(coldroot) as cfg:
        cold = connect(cfg, coldroot, "CUTIE_COLD")
        cold.create_bucket(Bucket="vault", ObjectLockEnabledForBucket=True)
        env.update({k:v for k,v in os.environ.items() if k.startswith("CUTIE_COLD_")})
        env.update(CUTIE_TIER_EXPORT="1", CUTIE_TIER_WORKER=str(Path("tools/tier.py").absolute()),
                   CUTIE_TIER_PYTHON=sys.executable, CUTIE_TIER_RECEIPTS=str(receipts),
                   CUTIE_TIER_BUCKET="vault", CUTIE_TIER_RETENTION_DAYS="2",
                   CUTIE_HOT_CA=str(hotroot / "cert"))
        obj = dict(Bucket="primary", Key="cold/기록")
        with launch(env) as primary:
            hot = connect(primary, hotroot, "CUTIE_HOT")
            hot.create_bucket(Bucket="primary")
            hot.put_bucket_versioning(Bucket="primary", VersioningConfiguration={"Status":"Enabled"})
            rule = dict(ID="external", Prefix="cold/", Status="Enabled",
                        Transitions=[dict(Days=1, StorageClass="CLOUDTIER")])
            hot.put_bucket_lifecycle_configuration(Bucket="primary", LifecycleConfiguration={"Rules":[rule]})
            hot.put_object(Bucket="primary", Key="stay", Body=b"hot")
            original = hot.put_object(**obj, Body=b"automatic")["VersionId"]
            until(lambda: hot.head_object(**obj).get("StorageClass") == "CLOUDTIER")
            assert len(list(receipts.glob("*.json"))) == 1
            assert hot.get_object(Bucket="primary", Key="stay")["Body"].read() == b"hot"
            refused(hot.get_object, **obj)
        with launch(env) as primary:
            hot = connect(primary, hotroot, "CUTIE_HOT")
            hot.restore_object(**obj, VersionId=original, RestoreRequest={"Days":3})
            until(lambda: 'ongoing-request="false"' in hot.head_object(**obj).get("Restore",""))
            assert hot.get_object(**obj)["Body"].read() == b"automatic"
            assert hot.get_object(**obj, VersionId=original)["Body"].read() == b"automatic"
            assert "expiry-date" in hot.head_object(**obj, VersionId=original)["Restore"]
            until(lambda: hot.head_object(**obj).get("StorageClass") == "CLOUDTIER")
            hot.restore_object(**obj, RestoreRequest={"Days":2})
            until(lambda: 'ongoing-request="false"' in hot.head_object(**obj).get("Restore",""))
            hot.put_object(**obj, Body=b"newer")
            hot.delete_bucket_lifecycle(Bucket="primary")
            time.sleep(6)
            assert hot.get_object(**obj)["Body"].read() == b"newer"
            print("Lifecycle cloud migration, restart, RestoreObject, expiry and concurrent replacement passed")
