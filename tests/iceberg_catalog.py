"""Optional PyIceberg test with a local SQL catalog and S3 storage."""
import os
import shutil
import sqlite3

import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog

from queue_replay import replay, subscribe
from analytics_store import audit, fixture, running


def catalog(root, url, role, filename):
    options = {
        "s3.endpoint": url,
        "s3.region": "us-east-1",
        "s3.access-key-id": role,
        "s3.secret-access-key": (root / role).read_text(),
        "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
    }
    return SqlCatalog("lake", uri="sqlite:///" + str(root / filename),
                      warehouse="s3://reports/warehouse", **options)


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
        prior = table.scan(snapshot_id=middle).to_arrow()
        assert prior.sort_by("id").equals(pa.concat_tables([initial, initial.slice(0, 123)]).sort_by("id"))
        current = table.scan().to_arrow()
        expected = pa.concat_tables([initial, initial.slice(0, 123), initial.slice(0, 456)])
        assert current.sort_by("id").equals(expected.sort_by("id"))
        client.close()
        notices = replay(s3, "reports")
        assert notices["ObjectRemoved:Delete"] > 0
    events = audit(root)
    assert events and all(e["tls_group"] == "X25519MLKEM768" and e["status"] != 403 for e in events)
    deletes = [e for e in events if e["request"]["operation"] == "DeleteObjects"]
    assert deletes and all(e["request"]["actor"] == "object_manager" and e["status"] == 200
                           and e["result"]["delete_count"] > 0 and e["result"]["delete_errors"] == 0 for e in deletes)
    print("Iceberg conflict retry, manifest cleanup and all three snapshots after S3 restore passed")
