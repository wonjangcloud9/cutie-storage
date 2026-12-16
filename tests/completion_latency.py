"""Optional local 32 MiB completion contention trial. Allow 4 GiB of free storage."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import tempfile
import time

from local_store import test_certificate
from recovery import server


def measure(fn, **params):
    start = time.monotonic()
    result = fn(**params)
    return round((time.monotonic() - start) * 1000), result


def report(values):
    return dict(count=len(values), median_ms=statistics.median(values),
                p95_ms=sorted(values)[math.ceil(.95 * len(values))-1], max_ms=max(values))


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    test_certificate(root / "cert", root / "private")
    (root / "key").write_bytes(os.urandom(32))
    (root / "profile.json").write_text(json.dumps(dict(
        certificate=str(root / "cert"), private_key=str(root / "private"),
        db_key_file=str(root / "key"), hybrid_only=True, users=[], protected_buckets=[])))
    bucket = dict(Bucket="archive")
    blocks = [os.urandom(16*1024**2) for _ in range(2)]
    expected = hashlib.sha256(b"".join(blocks)).digest()
    completions, following, concurrent = [], [], []
    with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _), \
            ThreadPoolExecutor(4) as pool:
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        for i in range(20):
            obj = dict(**bucket, Key=str(i))
            upload = s3.create_multipart_upload(**obj, ObjectLockLegalHoldStatus="ON")
            session = dict(**obj, UploadId=upload["UploadId"])
            parts = []
            for n, data in enumerate(blocks, 1):
                part = s3.upload_part(**session, Body=data, PartNumber=n)
                parts.append(dict(PartNumber=n, ETag=part["ETag"]))
            complete = pool.submit(measure, s3.complete_multipart_upload, **session, MultipartUpload=dict(Parts=parts))
            time.sleep(.05)
            writes = [pool.submit(measure, s3.put_object, **bucket, Key=f"small-{i}-{n}", Body=b"x")
                      for n in range(3)]
            duration, result = complete.result()
            completions.append(duration)
            following.append(measure(s3.put_object, **bucket, Key=f"follow-{i}", Body=b"y")[0])
            concurrent.extend(write.result()[0] for write in writes)
            version = dict(**obj, VersionId=result["VersionId"])
            assert hashlib.sha256(s3.get_object(**version)["Body"].read()).digest() == expected
            assert s3.get_object_legal_hold(**version)["LegalHold"]["Status"] == "ON"
        assert s3.list_objects_v2(**bucket)["KeyCount"] == 100
    print(json.dumps(dict(complete=report(completions), following=report(following), concurrent=report(concurrent))))
