"""Measure real HTTP requests on a private synthetic backlog without timing gates."""
from pathlib import Path
import sqlite3
import json
import os
import secrets
import subprocess
from statistics import median
import tempfile
from time import perf_counter
from urllib.request import urlopen

from local_store import binary, start

bucket = "backlog"
prefix = "한글/%_/"
count = 20000


def measure(label, operation):
    operation()
    samples = []
    for _ in range(9):
        before = perf_counter()
        result = operation()
        samples.append(1000 * (perf_counter() - before))
    print(f"{label}: median {median(samples):.2f} ms, max {max(samples):.2f} ms")
    return result


with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (client, _, _):
        client.create_bucket(Bucket=bucket)
    # Seed only while stopped. Four uploads per key force page breaks inside keys.
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executemany("INSERT INTO uploads(id,bucket,key,created,metadata) VALUES(?,?,?,?,'null')",
                       ((f"{i:040x}", bucket, f"{i//4:06d}" if i < count-12 else prefix + str(i//4),
                         1700000000 + i) for i in range(count)))
        db.execute("""INSERT INTO upload_parts(upload,number,updated,etag,data)
                      SELECT id,1,created,'test',zeroblob(32) FROM uploads""")
    with start(folder) as (client, _, request):
        def page(**kwargs):
            return client.list_multipart_uploads(Bucket=bucket, MaxUploads=5, **kwargs)

        html = measure("Console", lambda: urlopen(request, timeout=10).read().decode())
        assert "Total: 20000 · 625.0 KiB in stored parts" in html
        assert html.count("<summary>Upload ID</summary>") == 50
        assert f"<code>{49:040x}</code>" in html and f"<code>{50:040x}</code>" not in html
        first = measure("First page", page)
        assert first["IsTruncated"] and len(first["Uploads"]) == 5
        result = measure("Late prefix", lambda: page(Prefix=prefix))
        ids = [u["UploadId"] for u in result["Uploads"]]
        marker = dict(KeyMarker=result["NextKeyMarker"], UploadIdMarker=result["NextUploadIdMarker"])
        result = measure("Continuation", lambda: page(Prefix=prefix, **marker))
        ids.extend(u["UploadId"] for u in result["Uploads"])
        assert result["IsTruncated"]
        result = page(Prefix=prefix, KeyMarker=result["NextKeyMarker"],
                      UploadIdMarker=result["NextUploadIdMarker"])
        ids.extend(u["UploadId"] for u in result["Uploads"])
        assert not result["IsTruncated"] and ids == [f"{i:040x}" for i in range(count-12, count)]
        assert page(KeyMarker=prefix + "4997")["Uploads"][0]["Key"] == prefix + "4998"
        assert not page(Prefix="missing/").get("Uploads")
        exact = page(Prefix=prefix + "4997", KeyMarker="000001")
        assert not exact["IsTruncated"] and len(exact["Uploads"]) == 4
        assert not page(Prefix="000001", KeyMarker="000002").get("Uploads")
        assert not page(Prefix=prefix, KeyMarker=prefix + "4999").get("Uploads")
        # Old hex IDs stay valid. A new upload must sort after their last marker.
        key = prefix + "4999"
        legacy = page(Prefix=key)["Uploads"]
        fresh = client.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
        resumed = page(KeyMarker=key, UploadIdMarker=legacy[-1]["UploadId"])
        assert [u["UploadId"] for u in resumed["Uploads"]] == [fresh]
        client.create_bucket(Bucket="retention", ObjectLockEnabledForBucket=True)
    # All bodies are noncurrent because the only key ends with a delete marker.
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("""INSERT INTO history(bucket,key,id,updated,etag,metadata,data,hold,mode,until_ms)
                      SELECT 'retention','report',upload,updated,etag,'null',data,1,'COMPLIANCE',1000
                      FROM upload_parts""")
        db.execute("""INSERT INTO history(bucket,key,id,updated)
                      VALUES('retention','report','marker',unixepoch())""")
    with start(folder) as (_, _, request):
        html = measure("Console with 20k older versions", lambda: urlopen(request, timeout=10).read().decode())
        assert "Noncurrent versions · 20000 · 625.0 KiB" in html
        assert "<td>20000</td><td>625.0 KiB</td><td>1</td><td>0</td><td>0</td><td>20000</td><td>20000</td>" in html


with tempfile.TemporaryDirectory() as folder:
    # A separate unversioned bucket with multi-byte keys, small bodies and metadata.
    with start(folder) as (client, _, _):
        client.create_bucket(Bucket="migration")
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        db.execute("""INSERT INTO objects(bucket,key,updated,etag,mime,metadata,data)
                      WITH RECURSIVE items(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM items WHERE n<?)
                      SELECT 'migration','자료/'||printf('%040x',n),1700000000,'test','application/octet-stream',
                             '{"label":"백업"}',zeroblob(32) FROM items""", (count,))
    env = dict(os.environ, CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secrets.token_hex(32), CUTIE_DATA=folder)
    env.pop("CUTIE_SECURITY_FILE", None)
    cmd = [binary, "--check-versioning", "migration"]
    plan = json.loads(subprocess.check_output(cmd, env=env, timeout=10))
    assert plan["sufficient"] and plan["inventory"]["objects"] == count
    assert plan["inventory"]["body_bytes"] == count * 32
    assert plan["inventory"]["copy_bytes"] == count * (
        32 + len('{"label":"백업"}'.encode()) + len("application/octet-stream")
        + 3 * (len("migration") + len("자료/".encode()) + 40) + 256)
    with start(folder) as (client, _, _):
        database = Path(folder) / "cutie.db"
        wal = Path(folder) / "cutie.db-wal"
        before = database.stat().st_size + wal.stat().st_size
        begin = perf_counter()
        client.put_bucket_versioning(Bucket="migration", VersioningConfiguration={"Status": "Enabled"})
        elapsed = 1000 * (perf_counter() - begin)
        growth = database.stat().st_size + wal.stat().st_size - before
        print(f"Versioning {count} objects: {elapsed:.2f} ms, estimated {plan['estimated_required_bytes']} B, "
              f"DB + WAL growth at response {growth} B")
    with sqlite3.connect(Path(folder) / "cutie.db") as db:
        assert db.execute("SELECT count(*) FROM history WHERE bucket='migration' AND id='null'").fetchone() == (count,)
