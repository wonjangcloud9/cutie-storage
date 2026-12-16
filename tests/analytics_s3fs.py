"""Exercise the default s3fs streaming threshold on either side of 50 MiB."""
import hashlib
import os
import shutil
from collections import Counter

import s3fs
import workload_sessions
from analytics_store import audit, fixture, running

mib = 1024**2
key = "reports/items/증빙 + 1.bin"


def filesystem(s3, credentials):
    access, secret, token = credentials
    return s3fs.S3FileSystem(
        key=access, secret=secret, token=token, endpoint_url=s3.meta.endpoint_url,
        client_kwargs={"region_name": "us-east-1"}, skip_instance_cache=True,
    )


with fixture("object_manager") as root:
    os.environ.update(AWS_CA_BUNDLE=str(root / "cert"), AWS_EC2_METADATA_DISABLED="true",
                      AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                      CUTIE_PART_MIB="64", CUTIE_PUT_MIB="100", CUTIE_COPY_PART_MIB="128")
    data = os.urandom(101 * mib)
    with running(root, "db") as s3:
        s3.create_bucket(Bucket="reports")
        manager = workload_sessions.credentials(root, s3.meta.endpoint_url, "object_manager")
        uploader = filesystem(s3, manager)
        assert uploader.default_block_size == 50 * mib
        for path, size in (("reports/small", 49), (key, 101)):
            with uploader.open(path, "wb") as stream:
                for i in range(size):
                    stream.write(data[i * mib:(i + 1) * mib])
        # put_file switches at twice the default block size and can submit
        # parts concurrently. Keep the SDK's normal retry behavior.
        local = root / "source.bin"
        for size in (99, 101):
            local.write_bytes(data[:size * mib])
            uploader.put_file(str(local), f"reports/file-{size}", mode="create")
        for conflict in (b"conflict", bytes(len(data))):
            local.write_bytes(conflict)
            try:
                uploader.put_file(str(local), "reports/file-101", mode="create")
            except FileExistsError:
                pass
            else:
                raise AssertionError("conditional write replaced existing data")
        assert not s3.list_multipart_uploads(Bucket="reports").get("Uploads")
        uploader.copy(key, "reports/copied")
        with uploader.open("reports/copied", "ab") as stream:
            stream.write(b"next")
        assert not s3.list_multipart_uploads(Bucket="reports").get("Uploads")

    shutil.copytree(root / "db", root / "replica")
    del os.environ["CUTIE_PART_MIB"], os.environ["CUTIE_PUT_MIB"], os.environ["CUTIE_COPY_PART_MIB"]
    with running(root, "replica") as s3:
        if workload_sessions.enabled:
            # No session state should travel with the encrypted database.
            stale = filesystem(s3, manager)
            try:
                stale.cat_file("reports/copied", start=0, end=1)
            except PermissionError:
                pass
            else:
                raise AssertionError("pre-restore session accepted")
        reader = filesystem(s3, workload_sessions.credentials(root, s3.meta.endpoint_url, "reader"))
        try:
            reader.pipe_file("reports/copied", b"denied")
        except PermissionError:
            pass
        else:
            raise AssertionError("reader overwrote the restored copy")
        assert reader.cat_file("reports/copied") == data + b"next"
        boundary = 50 * mib
        assert reader.cat_file("reports/copied", start=boundary-1, end=boundary+11) == data[boundary-1:boundary+11]
        for path, size in (("reports/small", 49), (key, 101), ("reports/file-99", 99), ("reports/file-101", 101)):
            assert hashlib.sha256(reader.cat_file(path)).digest() == hashlib.sha256(data[:size * mib]).digest()

    workload_sessions.verify(root, "object_manager", "reader")
    events = audit(root)
    denied = [x["request"] for x in events if x["status"] == 403]
    if workload_sessions.enabled:
        # Stale credentials fail before the request has an authenticated actor.
        assert len(denied) == 2 and denied[0] is None
    else:
        assert len(denied) == 1
    assert denied[-1]["actor"] == workload_sessions.actor("reader") and denied[-1]["operation"] == "PutObject"
    assert events and all(x["tls_group"] == "X25519MLKEM768" for x in events)
    calls = Counter((x["request"]["operation"], x["status"]) for x in events if x["request"])
    for op, count in (("PutObject", 2), ("UploadPart", 10), ("UploadPartCopy", 1), ("CompleteMultipartUpload", 3), ("CopyObject", 1)):
        assert calls[op, 200] == count, calls
    assert calls["GetObject", 206] > 0
    assert calls["PutObject", 412] == 1
    assert calls["CompleteMultipartUpload", 412] == 1
    assert calls["AbortMultipartUpload", 204] == 1
    print("s3fs append, stream and put_file, cold copy, range, 412 and SHA256 passed. UploadPart retries", calls["UploadPart", 503])
