"""Bound the WAL while slow downloads overlap writes, and keep every download exact."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import time
from unittest.mock import patch

from botocore.exceptions import ClientError
from local_store import start

MIB = 1024 * 1024
LIMIT = 16
SIZE = 24 * MIB


def slow_read(stream, pause):
    digest = hashlib.sha256()
    for chunk in stream.iter_chunks(256 * 1024):
        digest.update(chunk)
        time.sleep(pause)
    return digest.digest()


def version_list(client, **page):
    return [v["VersionId"] for v in client.list_object_versions(**page).get("Versions", [])]


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, CUTIE_WAL_MIB=str(LIMIT)):
    with Path(folder, "log").open("wb") as log, start(Path(folder), error_log=log) as (client, proc, _):
        wal = Path(folder, "cutie.db-wal")
        plain, kept = "wal-plain", "wal-versions"
        client.create_bucket(Bucket=plain)
        client.create_bucket(Bucket=kept)
        client.put_bucket_versioning(Bucket=kept, VersioningConfiguration={"Status": "Enabled"})
        body = os.urandom(SIZE)
        expected = hashlib.sha256(body).digest()
        client.put_object(Bucket=plain, Key="big", Body=body)
        old = client.put_object(Bucket=kept, Key="big", Body=body)["VersionId"]
        client.put_object(Bucket=kept, Key="big", Body=b"newer")
        upload = dict(Bucket=plain, Key="staged")
        upload["UploadId"] = client.create_multipart_upload(**upload)["UploadId"]
        client.upload_part(**upload, PartNumber=1, Body=body)

        # 1. Three overlapping slow readers pin live, historical and staged rows
        # while a writer sends ten times the WAL limit.
        sources = [
            lambda: client.get_object(Bucket=plain, Key="big")["Body"],
            lambda: client.get_object(Bucket=kept, Key="big", VersionId=old)["Body"],
            lambda: client.get_part(**upload, PartNumber=1)["Body"],
        ]
        results, peak, done = [], [0], threading.Event()

        def reader(source, delay):
            time.sleep(delay)
            while not done.is_set():
                results.append(slow_read(source(), 0.02))

        def watch():
            while not done.is_set():
                try:
                    peak[0] = max(peak[0], wal.stat().st_size)
                except FileNotFoundError:
                    pass
                time.sleep(0.01)

        workers = [threading.Thread(target=reader, args=(source, i * 0.7))
                   for i, source in enumerate(sources)]
        workers.append(threading.Thread(target=watch))
        for worker in workers:
            worker.start()
        block = os.urandom(MIB)
        started = time.monotonic()
        written = 0
        # Keep writing until every reader finished at least one full download.
        while written < LIMIT * 10 or len(results) < len(sources):
            client.put_object(Bucket=plain, Key=f"churn/{written % 8}", Body=block)
            written += 1
            assert time.monotonic() - started < 120, len(results)
        elapsed = time.monotonic() - started
        done.set()
        for worker in workers:
            worker.join(60)
        assert len(results) >= 3 and all(digest == expected for digest in results), len(results)
        # The file never shrinks below the largest single commit (the 24 MiB body).
        # Without the valve it grows by every byte written.
        assert peak[0] <= (LIMIT + SIZE // MIB + 4) * MIB, (peak[0] // MIB, Path(folder, "log").read_text()[-3000:])
        assert written > peak[0] // MIB * 3, (written, peak[0] // MIB)
        print(f"{len(results)} exact downloads across {written} MiB of writes in {elapsed:.1f} s, "
              f"WAL peak {peak[0] // MIB} MiB with a {LIMIT} MiB limit")

        # 2. A download whose object is replaced after its snapshot was released
        # ends early. It never continues with bytes of the new object.
        client.put_object(Bucket=plain, Key="victim", Body=body)
        stream = client.get_object(Bucket=plain, Key="victim")["Body"]
        head = stream.read(MIB)
        client.put_object(Bucket=plain, Key="victim", Body=os.urandom(SIZE))
        for i in range(LIMIT + 4):
            client.put_object(Bucket=plain, Key=f"churn/{i % 8}", Body=block)
        received = head
        try:
            while chunk := stream.read(MIB):
                received += chunk
        except Exception:
            pass
        else:
            assert len(received) < SIZE, "replaced object was served to the end"
        assert body.startswith(received) and len(received) < SIZE, len(received)
        assert b"download interrupted" in Path(folder, "log").read_bytes()
        fresh = client.get_object(Bucket=plain, Key="victim")["Body"].read()
        assert len(fresh) == SIZE and fresh != body
        print(f"Replaced object: download stopped after {len(received) // MIB} of {SIZE // MIB} MiB, "
              "all of it from the first object")

        # 3. A pinned historical version survives the same pressure untouched.
        stream = client.get_object(Bucket=kept, Key="big", VersionId=old)["Body"]
        head = stream.read(MIB)
        client.put_object(Bucket=kept, Key="big", Body=os.urandom(MIB))
        for i in range(LIMIT + 4):
            client.put_object(Bucket=plain, Key=f"churn/{i % 8}", Body=block)
        assert hashlib.sha256(head + stream.read()).digest() == expected
        client.abort_multipart_upload(**upload)
        print("Historical version downloaded exactly while its key was overwritten")

        # 4. Paging versions while deleting each page: the marker no longer exists.
        for i in range(5):
            client.put_object(Bucket=kept, Key="paged", Body=str(i).encode())
        seen, page = [], dict(Bucket=kept, Prefix="paged", MaxKeys=2)
        while True:
            listing = client.list_object_versions(**page)
            batch = [v["VersionId"] for v in listing.get("Versions", [])]
            seen += batch
            for version in batch:
                client.delete_object(Bucket=kept, Key="paged", VersionId=version)
            if not listing["IsTruncated"]:
                break
            page.update(KeyMarker=listing["NextKeyMarker"],
                        VersionIdMarker=listing["NextVersionIdMarker"])
        assert len(seen) == len(set(seen)) == 5, seen
        assert not version_list(client, Bucket=kept, Prefix="paged")
        # A marker that was never issued is still refused.
        try:
            client.list_object_versions(Bucket=kept, KeyMarker="big", VersionIdMarker="not-an-id")
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "InvalidArgument", exc
        else:
            raise AssertionError("malformed version marker accepted")
        print("Five versions listed once each while every page was deleted before the next request")
