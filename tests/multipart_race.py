"""Race real SDK clients on one disposable key with no automatic retries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import secrets
import tempfile
from threading import Barrier

from botocore.exceptions import ClientError
from local_store import new_client, start

obj = dict(Bucket="concurrency", Key="backup/동시 + %.bin")
listing = dict(Bucket=obj["Bucket"], Prefix=obj["Key"])
secret = secrets.token_hex(32)


def together(*calls):
    gate = Barrier(len(calls), timeout=10)

    def run(call):
        gate.wait()
        return call()

    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        return list(pool.map(run, calls))


def create(client, writer):
    return client.create_multipart_upload(
        **obj, Metadata={"writer": writer}, ChecksumAlgorithm="SHA256")["UploadId"]


def sessions(client):
    pages = client.get_paginator("list_multipart_uploads").paginate(
        **listing, PaginationConfig={"PageSize": 2})
    return (item["UploadId"] for page in pages for item in page.get("Uploads", []))


def compete(clients, ids, generation, condition):
    def finish(index):
        client = clients[index]
        target = dict(**obj, UploadId=ids[index])
        body = f"{generation}/{index}".encode()
        part = client.upload_part(**target, PartNumber=1, Body=body, ChecksumAlgorithm="SHA256")
        record = dict(PartNumber=1, ETag=part["ETag"], ChecksumSHA256=part["ChecksumSHA256"])

        def commit():
            try:
                return client.complete_multipart_upload(
                    **target, MultipartUpload={"Parts": [record]}, **condition)
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412, exc
                assert exc.response["Error"]["Code"] == "PreconditionFailed", exc
                assert (exc.response["Error"].get("Condition") == "If-None-Match") == ("IfNoneMatch" in condition)
                remaining = client.list_parts(**target)["Parts"]
                assert [{k: p[k] for k in record} for p in remaining] == [record]
                return None

        return commit

    results = together(*(finish(i) for i in range(len(clients))))
    winner, = [i for i, result in enumerate(results) if result is not None]
    result = results[winner]
    actual = clients[0].get_object(**obj, ChecksumMode="ENABLED")
    assert actual["Body"].read() == f"{generation}/{winner}".encode()
    assert actual["Metadata"] == {"writer": f"{generation}-{winner}"}
    assert actual["ChecksumSHA256"] == result["ChecksumSHA256"]
    assert actual["ETag"] == result["ETag"]
    return ids[winner], actual["ETag"]


with tempfile.TemporaryDirectory() as folder:
    with start(folder, secret=secret) as (reader, _, _), ExitStack() as stack:
        reader.create_bucket(Bucket=obj["Bucket"])
        clients = [stack.enter_context(closing(new_client(reader.meta.endpoint_url, secret)))
                   for _ in range(5)]
        writers = clients[:4]
        waves = []
        removed = set()
        for generation in range(5):
            creates = [lambda i=i: create(writers[i], f"{generation}-{i}") for i in range(4)]
            # Leave a full page plus lookahead committed before racing the next read.
            # Once a listing ends it cannot promise to include future creations.
            if generation < 2:
                waves.append(together(*creates))
                continue
            if generation == 2:
                stream = sessions(reader)
                seen = [next(stream), next(stream)]
            # The previous page's marker can disappear while the next page is fetched.
            marker = seen[-1]
            removed.add(marker)
            batch = together(*creates, lambda: [next(stream), next(stream)],
                             lambda: clients[4].abort_multipart_upload(**obj, UploadId=marker))
            waves.append(batch[:4])
            seen.extend(batch[4])
        seen.extend(stream)
        assert len(seen) == len(set(seen)) == 20
        for index, wave in enumerate(waves):
            assert set(seen[index*4:index*4+4]) == set(wave)
        pending = [uid for uid in seen if uid not in removed]
        assert list(sessions(reader)) == pending
        created, etag = compete(writers, waves[3], 3, {"IfNoneMatch": "*"})
        updated, latest = compete(writers, waves[4], 4, {"IfMatch": etag})
        pending.remove(created)
        pending.remove(updated)
    with start(folder) as (reader, _, _):
        assert list(sessions(reader)) == pending
        assert reader.head_object(**obj)["ETag"] == latest
        for uid in pending:
            reader.abort_multipart_upload(**obj, UploadId=uid)
        assert not list(sessions(reader))
        assert reader.head_object(**obj)["ETag"] == latest
    print("Concurrent multipart creation, cursor removal and conditional completion passed")
