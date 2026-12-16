"""Optional PyIceberg test with a local SQL catalog and S3 storage."""
import argparse
import multiprocessing
import os
import shutil
import sqlite3

import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog

from queue_replay import replay, subscribe
import workload_sessions
from analytics_store import audit, fixture, running


def catalog(root, url, role, filename):
    access, key, token = workload_sessions.credentials(root, url, role)
    options = {
        "s3.endpoint": url,
        "s3.region": "us-east-1",
        "s3.access-key-id": access,
        "s3.secret-access-key": key,
        "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
    }
    if token:
        options["s3.session-token"] = token
    return SqlCatalog("lake", uri="sqlite:///" + str(root / filename),
                      warehouse="s3://reports/warehouse", **options)


def batch(index):
    size = (123, 456)[index]
    start = 10000 + 1000 * index
    return pa.table({"id": range(start, start + size), "value": [str(index)] * size})


def producer(root, url, name, snapshot, barrier, index):
    client = catalog(root, url, "object_manager", "catalog.db")
    try:
        table = client.load_table(name)
        assert table.current_snapshot().snapshot_id == snapshot
        rows = batch(index)
        barrier.wait(timeout=30)
        table.append(rows)
    finally:
        client.close()


def concurrent_append(root, url, name, snapshot):
    # A fresh interpreter per client avoids inherited database handles and event loops.
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    children = []
    try:
        for index in range(2):
            process = ctx.Process(target=producer, args=(root, url, name, snapshot, barrier, index))
            process.start()
            children.append(process)
        for process in children:
            process.join(timeout=60)
            assert process.exitcode == 0, process.exitcode
    finally:
        for process in children:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                if process.is_alive():
                    process.kill()
                    process.join()
            process.close()


def check(concurrent):
    with fixture("object_manager") as root:
        os.environ["AWS_CA_BUNDLE"] = str(root / "cert")
        os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
        os.environ["AWS_CONFIG_FILE"] = os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
        with running(root, "db") as s3:
            s3.create_bucket(Bucket="reports")
            subscribe(s3, "reports")
            client = catalog(root, s3.meta.endpoint_url, "object_manager", "catalog.db")
            client.create_namespace("metrics")
            initial = pa.table({"id":range(10000), "value":["data"]*10000})
            name = "metrics.events"
            table = client.create_table(name, schema=initial.schema)
            table.append(initial)
            old = table.current_snapshot().snapshot_id
            if concurrent:
                client.close()
                concurrent_append(root, s3.meta.endpoint_url, name, old)
            else:
                stale = client.load_table(name)
                table.append(initial.slice(0, 123))
                # The stale producer must retry without losing the prior append.
                stale.append(initial.slice(0, 456))
                assert len(stale.snapshots()) == 3
                middle = table.current_snapshot().snapshot_id
                client.close()
        with sqlite3.connect(root / "catalog.db") as src, sqlite3.connect(root / "copy.db") as dest:
            src.backup(dest)
        src.close()
        dest.close()
        shutil.copytree(root / "db", root / "restored")
        with running(root, "restored") as s3:
            client = catalog(root, s3.meta.endpoint_url, "reader", "copy.db")
            table = client.load_table(name)
            assert table.scan(snapshot_id=old).to_arrow().equals(initial)
            assert len(table.snapshots()) == 3
            if concurrent:
                middle = table.current_snapshot().parent_snapshot_id
                assert middle is not None and table.snapshot_by_id(middle).parent_snapshot_id == old
            prior = table.scan(snapshot_id=middle).to_arrow()
            if concurrent:
                additions = [batch(0), batch(1)]
                first = 0 if len(prior) == 10123 else 1
            else:
                additions = [initial.slice(0, 123), initial.slice(0, 456)]
                first = 0
            assert prior.sort_by("id").equals(pa.concat_tables([initial, additions[first]]).sort_by("id"))
            current = table.scan().to_arrow()
            expected = pa.concat_tables([initial, *additions])
            assert current.sort_by("id").equals(expected.sort_by("id"))
            client.close()
            notices = replay(s3, "reports")
            assert notices["ObjectRemoved:Delete"] > 0
        workload_sessions.verify(root, "reader", "object_manager")
        events = audit(root)
        assert events and all(e["tls_group"] == "X25519MLKEM768" and e["status"] != 403 for e in events)
        deletes = [e for e in events if e["request"]["operation"] == "DeleteObjects"]
        assert deletes and all(e["request"]["actor"] == workload_sessions.actor("object_manager") and e["status"] == 200
                               and e["result"]["delete_count"] > 0 and e["result"]["delete_errors"] == 0 for e in deletes)
        if concurrent:
            print("Two processes committed from one initial snapshot, restored rows", len(current))
        print("Iceberg conflict retry, manifest cleanup and all three snapshots after S3 restore passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--concurrent", action="store_true", help="start two writers at the same catalog snapshot")
    check(parser.parse_args().concurrent)
