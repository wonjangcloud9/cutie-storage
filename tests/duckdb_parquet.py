"""Optional offline DuckDB Parquet test. Requires a locally installed signed httpfs extension."""
import os
import shutil

import duckdb

from queue_replay import replay, subscribe
import workload_sessions
from analytics_store import audit, fixture, running


def connect(endpoint, root, role):
    user, key, token = workload_sessions.credentials(root, endpoint, role)
    session = f"SESSION_TOKEN '{token}'," if token else ""
    db = duckdb.connect(config={"threads": 4, "autoinstall_known_extensions": False,
                                "autoload_known_extensions": False})
    extension = os.environ.get("CUTIE_HTTPFS", "httpfs").replace("'", "''")
    db.execute(f"LOAD '{extension}'")
    db.execute("SET enable_server_cert_verification = true")
    db.execute("SET ca_cert_file = ?", [str(root / "cert")])
    db.execute("SET s3_uploader_max_filesize = '512MB'")
    db.execute(f"""CREATE TEMPORARY SECRET local_s3 (
        TYPE s3, KEY_ID '{user}', SECRET '{key}', {session} REGION 'us-east-1',
        SCOPE 's3://reports/', ENDPOINT '{endpoint.removeprefix("https://")}',
        URL_STYLE 'path', USE_SSL true)""")
    return db


with fixture("writer") as root:
    with running(root, "db") as s3:
        s3.create_bucket(Bucket="reports")
        subscribe(s3, "reports")
        with connect(s3.meta.endpoint_url, root, "writer") as db:
            for day in range(2):
                db.execute(f"""COPY (SELECT i, md5(i::VARCHAR) AS value FROM range(500000) t(i))
                    TO 's3://reports/events/day={day}/events.parquet' (FORMAT parquet, COMPRESSION uncompressed, ROW_GROUP_SIZE 16384)""")
        assert not s3.list_multipart_uploads(Bucket="reports").get("Uploads")
    shutil.copytree(root / "db", root / "restored")
    with running(root, "restored") as s3:
        with connect(s3.meta.endpoint_url, root, "reader") as db:
            results = db.sql("""SELECT day, count(*), sum(i), countif(md5(i::VARCHAR) = value)
                              FROM read_parquet('s3://reports/events/*/*.parquet', hive_partitioning=true)
                              GROUP BY day ORDER BY day""").fetchall()
            assert results == [(day, 500000, 499999*250000, 500000) for day in range(2)], results
        notices = replay(s3, "reports")
        assert notices["ObjectCreated:CompleteMultipartUpload"] == 2
    workload_sessions.verify(root, "writer", "reader")
    events = audit(root)
    assert events and all(e["tls_group"] == "X25519MLKEM768" and e["status"] != 403 for e in events)
    calls = [(e["request"]["actor"], e["request"]["operation"], e["status"]) for e in events]
    assert calls.count((workload_sessions.actor("writer"), "CompleteMultipartUpload", 200)) == 2
    assert (workload_sessions.actor("reader"), "ListObjectsV2", 200) in calls and (workload_sessions.actor("reader"), "GetObject", 206) in calls
    print("DuckDB multipart Parquet export, restored partition scan and one million rows passed")
