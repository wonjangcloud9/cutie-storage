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
from tier import endpoint, export, restore, sweep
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
                with urlopen("https://" + address + "/minio/health/ready", context=ctx, timeout=1):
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
print("External S3 archive, retention check, version retirement and verified restore passed")
