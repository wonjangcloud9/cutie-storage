"""Scale gateways out and in under load, with every peer addressed by DNS name.

Runs three etcd members, three shard servers and up to five gateways on one
host. It covers what a Kubernetes HPA does to the service: simultaneous first
starts, new replicas during an upload, SIGTERM during a transfer and a lost
metadata quorum. It does not measure separate hosts."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup
from stripe_cluster import Raft, eventually, kill
from stripe_network import start_node

MIB = 1024**2


class Pattern:
    """A seekable deterministic body that never sits in memory as a whole."""

    def __init__(self, size, pause=0.0):
        self.block = hashlib.sha256(b"cutie").digest() * (MIB // 32)
        self.size, self.pos, self.pause = size, 0, pause
        self.started = threading.Event()

    def __len__(self):
        return self.size

    def seek(self, offset, whence=0):
        self.pos = offset + (0, self.pos, self.size)[whence]
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        left = self.size - self.pos
        n = left if n is None or n < 0 else min(n, left, MIB)
        if n and self.pause and self.pos:
            self.started.set()
            time.sleep(self.pause)
        start = self.pos % MIB
        self.pos += n
        return (self.block + self.block)[start : start + n]


def digest(stream):
    h = hashlib.sha256()
    while chunk := stream.read(MIB):
        h.update(chunk)
    return h.hexdigest()


class Balancer:
    """A layer 4 balancer: every new connection goes to the next gateway."""

    def __init__(self, stack):
        self.ports, self.opened = [], []
        self.door = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        self.port = self.door.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                near = self.door.accept()[0]
            except OSError:
                return
            port = self.ports[len(self.opened) % len(self.ports)]
            self.opened.append(port)
            far = socket.create_connection(("127.0.0.1", port))
            for a, b in ((near, far), (far, near)):
                threading.Thread(target=self.copy, args=(a, b), daemon=True).start()

    @staticmethod
    def copy(source, target):
        try:
            while data := source.recv(1 << 16):
                target.sendall(data)
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def rebalance(stack, fleet, profile):
    """Busy clients that never drop a connection must reach a gateway added later."""
    ports = [int(c.meta.endpoint_url.rsplit(":", 1)[1]) for c, _ in fleet]
    front = Balancer(stack)
    front.ports.append(ports[0])
    model = fleet[0][0]
    keys = model._request_signer._credentials
    client = boto3.client(
        "s3", endpoint_url=f"https://127.0.0.1:{front.port}", verify=str(profile / "cert"),
        region_name="us-east-1", aws_access_key_id=keys.access_key, aws_secret_access_key=keys.secret_key,
        config=Config(max_pool_connections=8, read_timeout=60, retries={"max_attempts": 0}))
    client.put_object(Bucket="scale", Key="steady", Body=b"steady")
    stop, served = threading.Event(), []

    def work(_):
        n = 0
        while not stop.is_set():
            assert client.get_object(Bucket="scale", Key="steady")["Body"].read() == b"steady"
            n += 1
        return n

    with ThreadPoolExecutor(8) as pool:
        jobs = pool.map(work, range(8))
        try:
            time.sleep(1)
            front.ports.append(ports[1])
            begin = time.monotonic()
            while front.opened.count(ports[1]) < 3 and time.monotonic() - begin < 30:
                time.sleep(0.1)
            took = time.monotonic() - begin
        finally:
            stop.set()
        served = list(jobs)
    assert front.opened.count(ports[1]) >= 3, "connections never moved to the new gateway"
    # The connections must still be reused in between.
    assert sum(served) > 5 * len(front.opened), (served, len(front.opened))
    print(f"Busy clients reached a new gateway after {took:.1f} s: {sum(served)} requests "
          f"without an error over {len(front.opened)} connections", flush=True)


def equal(found, expected):
    assert found == expected, found


def complete(stack, root, key, started, path):
    """Missing shards return soon, long before the next full scan."""
    with patch.dict(os.environ, CUTIE_MINIO_COMPAT="1"):
        client = stack.enter_context(server(path, security=root / "tls", read_timeout=60))[0]
    names = lambda i: {f.name for f in (root / f"node-{i}").glob("*.shard")}
    bucket, before = dict(Bucket="scale"), names(2)
    assert before == names(0)
    path = root / "keeper"
    path.mkdir()

    def keeper():
        # The maintenance process. Its full scan is a week away.
        with patch.dict(os.environ, CUTIE_STRIPE_REPAIR_SECONDS="604800"):
            return stack.enter_context(server(path, security=root / "tls", read_timeout=60))

    def halt(process):
        process.terminate()
        assert process.wait(timeout=20) is not None

    subprocess.run([release, "--attach-stripes"], env=dict(os.environ, CUTIE_DATA=str(path)),
                   check=True, timeout=20, capture_output=True)
    repairing, keeping = keeper()

    def thin():
        # How many parts wait for a shard. Only the maintenance process knows.
        url = repairing.meta.endpoint_url + "/_cutie/metrics"
        user = repairing._get_credentials()
        login = base64.b64encode(f"{user.access_key}:{user.secret_key}".encode()).decode()
        context = ssl.create_default_context(cafile=root / "tls" / "cert")
        with urlopen(Request(url, headers={"Authorization": f"Basic {login}"}), context=context, timeout=10) as r:
            lines = r.read().decode().splitlines()
        return next(int(line.split()[1]) for line in lines if line.startswith("cutie_stripe_thin_parts "))

    time.sleep(2)
    process, address = started[2]
    halt(process)
    large = os.urandom(5 * MIB)
    client.put_bucket_encryption(**bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]}}]})
    secret = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=os.urandom(32))
    client.put_object(**bucket, Key="thin", Body=b"written with two shards")
    client.copy_object(**bucket, Key="thin-copy", CopySource="scale/thin", **secret)
    client.put_object(**bucket, Key="removed", Body=b"gone before the repair")
    client.delete_object(**bucket, Key="removed")
    parts = {}
    for name in ("thin-parts", "thin-staged"):
        obj = dict(**bucket, Key=name)
        obj["UploadId"] = client.create_multipart_upload(**obj)["UploadId"]
        tag = client.upload_part(**obj, PartNumber=1, Body=large)["ETag"]
        parts[name] = dict(**obj, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]})
    client.complete_multipart_upload(**parts["thin-parts"])
    added = names(0) - before
    assert len(added) == 7 and names(2) == before, len(added)
    # A rolling update stops the next node soon after this one is back, however
    # long it was away.
    time.sleep(20)
    assert thin() == 5
    begin = time.monotonic()
    started[2] = start_node(stack, root / "node-2", key, 2, address)

    def whole():
        # All but the page of the removed object, which nobody uses.
        assert len(names(2) - before) == 6, len(names(2) - before)

    eventually(whole, 90)
    took = time.monotonic() - begin
    assert took < 10, took
    # The note of the removed object stays until no commit can use it.
    eventually(lambda: equal(thin(), 1), 20)

    def readable():
        for name in ("thin-parts", "thin-staged"):
            assert client.get_object(**bucket, Key=name)["Body"].read() == large
        for name, extra in (("thin", {}), ("thin-copy", secret)):
            body = client.get_object(**bucket, Key=name, **extra)["Body"].read()
            assert body == b"written with two shards"

    client.complete_multipart_upload(**parts["thin-staged"])
    process, address = started[0]
    halt(process)
    readable()
    started[0] = start_node(stack, root / "node-0", key, 0, address)
    print(f"Writes during a node restart were complete again {took:.0f} s after it", flush=True)

    # Replace a disk while the maintenance process is down as well.
    used = names(2)
    halt(keeping)
    process, address = started[1]
    halt(process)
    (root / "node-1").rename(root / "lost-disk")
    started[1] = start_node(stack, root / "node-1", key, 1, address)
    begin = time.monotonic()
    _, keeping = keeper()

    def rebuilt():
        assert names(1) >= used, len(used - names(1))

    eventually(rebuilt, 60)
    took = time.monotonic() - begin
    process, address = started[2]
    halt(process)
    readable()
    started[2] = start_node(stack, root / "node-2", key, 2, address)
    halt(keeping)
    print(f"A replaced disk had its {len(used)} shards again after {took:.1f} s", flush=True)


def interrupt(client, stack, root, key, started):
    """Large transfers survive a restart of two shard nodes. Small requests fail at once."""
    bucket = dict(Bucket="scale")
    obj = dict(**bucket, Key="interrupted")
    size = 96 * MIB
    client.put_object(**bucket, Key="small", Body=b"x")

    def refused(call, **params):
        begin = time.monotonic()
        try:
            call(**bucket, **params)
        except ClientError as e:
            assert e.response["Error"]["Code"] == "ServiceUnavailable", e
        else:
            raise AssertionError("One shard role is not enough")
        assert time.monotonic() - begin < 5

    def outage(running):
        for i in (0, 1):
            started[i][0].terminate()
            assert started[i][0].wait(timeout=20) is not None
        assert not running.done()
        refused(client.put_object, Key="refused", Body=b"x")
        refused(client.get_object, Key="small")
        time.sleep(4)
        for i in (0, 1):
            started[i] = start_node(stack, root / f"node-{i}", key, i, started[i][1])

    with ThreadPoolExecutor(1) as pool:
        obj["UploadId"] = client.create_multipart_upload(**obj)["UploadId"]
        body = Pattern(size, pause=0.03)
        part = pool.submit(client.upload_part, **obj, PartNumber=1, Body=body, ContentLength=size)
        assert body.started.wait(20)
        time.sleep(0.5)
        outage(part)
        tag = part.result(timeout=60)["ETag"]
        client.complete_multipart_upload(**obj, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]})
        stream = client.get_object(**bucket, Key="interrupted")["Body"]
        begun = threading.Event()

        def receive():
            h = hashlib.sha256()
            while chunk := stream.read(MIB):
                h.update(chunk)
                begun.set()
                time.sleep(0.03)
            return h.hexdigest()

        download = pool.submit(receive)
        assert begun.wait(20)
        outage(download)
        assert download.result(timeout=60) == digest(Pattern(size))
    for name in ("interrupted", "small"):
        client.delete_object(**bucket, Key=name)
    print("96 MiB went up and down while two shard nodes were away for four seconds", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--large-mib", type=int, default=832, help="single part size, above the 768 MiB SQLite limit")
    parser.add_argument("--parts", type=int, default=48, help="parts uploaded concurrently to one key")
    args = parser.parse_args()
    if not __debug__ or not 32 < args.large_mib <= 5120:
        parser.error("Enable assertions and use --large-mib from 33 to 5120")
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ), ExitStack() as stack:
        root = Path(work).resolve()
        if shutil.disk_usage(root).free < (args.large_mib * 3 + 2048) * MIB:
            raise RuntimeError("insufficient temporary space")
        profile, key = root / "tls", root / "shard-secret"
        setup(profile)
        key.write_bytes(os.urandom(32))
        raft = Raft(root, stack)
        config = profile / "profile.json"
        config.write_text(json.dumps(dict(json.loads(config.read_text()),
                                          certificate=str(root / "server.pem"), private_key=str(root / "server.key"))))
        shutil.copyfile(root / "ca.pem", profile / "cert")
        named = lambda address: address.replace("127.0.0.1", "localhost")
        os.environ.pop("CUTIE_VOLUMES", None)
        # As in the Helm chart: gateways do not sweep, but allow a collector.
        # Large bodies then go to the shards without a temporary file.
        os.environ["CUTIE_STRIPE_GC_SECONDS"] = "0"
        started = [start_node(stack, root / f"node-{i}", key, i) for i in range(3)]
        nodes = [named(address) for _, address in started]
        os.environ.update(
            CUTIE_ENGINE="stripe-v1", CUTIE_ETCD_NAMESPACE="scale", CUTIE_NODE_KEY_FILE=str(key),
            CUTIE_STRIPE_NODES=json.dumps(nodes), CUTIE_ETCD_ENDPOINTS=json.dumps([named(c) for c in raft.clients]),
            CUTIE_SECURITY_FILE=str(profile / "profile.json"), CUTIE_PART_MIB="5120", CUTIE_PUT_MIB="5120",
            CUTIE_DRAIN_SECONDS="60", CUTIE_CONNECTION_SECONDS="4",
        )

        def attach(i):
            path = root / f"gateway{i}"
            path.mkdir(exist_ok=True)
            subprocess.run([release, "--attach-stripes"], env=dict(os.environ, CUTIE_DATA=str(path)),
                           check=True, timeout=20, capture_output=True)
            return path

        with ThreadPoolExecutor(4) as pool:
            paths = list(pool.map(attach, range(4)))
        assert len({(p / "stripe-v1").read_bytes() for p in paths}) == 1
        attach(0)
        print("Four simultaneous first starts agreed on one cluster", flush=True)

        def start(path):
            return stack.enter_context(server(path, security=profile, read_timeout=120))

        fleet = [start(p) for p in paths]
        clients = [c for c, _ in fleet]
        tls = ssl.create_default_context(cafile=profile / "cert")

        def probe(client, path):
            try:
                with urlopen(client.meta.endpoint_url + path, context=tls, timeout=8) as r:
                    return r.status
            except HTTPError as e:
                return e.code

        assert {probe(c, p) for c in clients for p in ("/_health", "/_ready")} == {200}
        bucket = dict(Bucket="scale")
        clients[0].create_bucket(**bucket)
        rebalance(stack, fleet, profile)
        complete(stack, root, key, started, attach(9))
        interrupt(clients[0], stack, root, key, started)

        # Every gateway publishes parts of one upload at once. SDK retries are off,
        # so one surfaced catalog conflict fails the test.
        obj = dict(**bucket, Key="contended")
        session = dict(**obj, UploadId=clients[1].create_multipart_upload(**obj)["UploadId"])
        payloads = [os.urandom(5 * MIB) for _ in range(4)]
        joined = threading.Event()

        def part(n):
            if n == args.parts // 3:
                clients.append(start(attach(4))[0])
                joined.set()
            pool = clients[: 5 if joined.is_set() else 4]
            r = pool[n % len(pool)].upload_part(**session, PartNumber=n, Body=payloads[n % 4])
            return dict(PartNumber=n, ETag=r["ETag"])

        begin = time.monotonic()
        with ThreadPoolExecutor(12) as pool:
            parts = list(pool.map(part, range(1, args.parts + 1)))
        clients[4].complete_multipart_upload(**session, MultipartUpload={"Parts": parts})
        expected = hashlib.sha256(b"".join(payloads[p["PartNumber"] % 4] for p in parts)).hexdigest()
        assert digest(clients[0].get_object(**obj)["Body"]) == expected
        edge = 5 * MIB
        got = clients[2].get_object(**obj, Range=f"bytes={edge - 9}-{edge + 8}")["Body"].read()
        assert got == payloads[1][-9:] + payloads[2][:9]
        print(f"{args.parts} concurrent parts through 4-5 gateways, no conflicts, {time.monotonic() - begin:.1f}s", flush=True)

        # Parts do not rewrite the bucket catalog, whatever their number.
        def etcd(start, end=None):
            data = {"key": base64.b64encode(start).decode(), "keys_only": True, "limit": "2000"}
            if end:
                data["range_end"] = base64.b64encode(end).decode()
            request = Request(raft.clients[0] + "/v3/kv/range", data=json.dumps(data).encode(),
                              headers={"Content-Type": "application/json"})
            with urlopen(request, context=raft.ctx, timeout=10) as r:
                return json.load(r).get("kvs", [])

        prefix = b"/cutie/stripe-v1/scale/"
        catalog = prefix + hashlib.sha256(b"bucket-scale").hexdigest().encode()
        staged = lambda: len(etcd(prefix + b"staged/", prefix + b"staged0"))
        assert staged() == 0
        obj = dict(**bucket, Key="many")
        session = dict(**obj, UploadId=clients[1].create_multipart_upload(**obj)["UploadId"])
        revision = etcd(catalog)[0]["mod_revision"]

        def small(n):
            return clients[n % 5].upload_part(**session, PartNumber=n, Body=b"%d" % n)["ETag"]

        begin = time.monotonic()
        with ThreadPoolExecutor(12) as pool:
            tags = dict(enumerate(pool.map(small, range(1, 602)), 1))
        spent = time.monotonic() - begin
        # A repeated number replaces the part. Two at once leave exactly one.
        with ThreadPoolExecutor(5) as pool:
            again = list(pool.map(lambda i: clients[i].upload_part(**session, PartNumber=7, Body=b"r%d" % i)["ETag"], range(5)))
        listed = [p for page in clients[3].get_paginator("list_parts").paginate(**session, PaginationConfig={"PageSize": 250})
                  for p in page["Parts"]]
        assert [p["PartNumber"] for p in listed] == list(range(1, 602))
        found = {p["PartNumber"]: p["ETag"] for p in listed}
        assert found.pop(7) in again and tags.pop(7) and found == tags
        assert etcd(catalog)[0]["mod_revision"] == revision and staged() == 602
        copy = clients[2].upload_part_copy(**session, PartNumber=602, CopySource=dict(**bucket, Key="contended"))
        assert copy["CopyPartResult"]["ETag"] and staged() == 603
        clients[4].abort_multipart_upload(**session)
        assert staged() == 0
        try:
            clients[0].upload_part(**session, PartNumber=1, Body=b"late")
            raise AssertionError("aborted upload accepted a part")
        except ClientError as e:
            assert e.response["Error"]["Code"] == "NoSuchUpload", e
        print(f"601 small parts without a catalog write, {601 / spent:.0f} parts/s", flush=True)

        def create(i):
            try:
                clients[i].put_object(**bucket, Key="once", Body=bytes([i]), IfNoneMatch="*")
                return i
            except ClientError as e:
                assert e.response["ResponseMetadata"]["HTTPStatusCode"] in (409, 412), e

        with ThreadPoolExecutor(5) as pool:
            winners = [i for i in pool.map(create, range(5)) if i is not None]
        assert len(winners) == 1 and clients[0].get_object(**bucket, Key="once")["Body"].read() == bytes(winners)

        big = Pattern(args.large_mib * MIB)
        obj = dict(**bucket, Key="large")
        session = dict(**obj, UploadId=clients[0].create_multipart_upload(**obj)["UploadId"])
        begin = time.monotonic()
        etag = clients[0].upload_part(**session, PartNumber=1, Body=big, ContentLength=big.size)["ETag"]
        sent = time.monotonic()
        clients[1].complete_multipart_upload(**session, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=etag)]})
        body = clients[3].get_object(**obj)
        assert body["ContentLength"] == big.size and digest(body["Body"]) == digest(Pattern(big.size))
        print(f"One {args.large_mib} MiB part: upload {args.large_mib / (sent - begin):.0f} MiB/s, "
              f"verified download {args.large_mib / (time.monotonic() - sent):.0f} MiB/s", flush=True)

        # Slow clients must not use up the upload slots of an idle gateway.
        crowd = [Pattern(8 * MIB, pause=0.2) for _ in range(20)]
        with ThreadPoolExecutor(len(crowd)) as pool:
            jobs = [pool.submit(clients[0].put_object, **bucket, Key=f"slow/{i}", Body=body,
                                ContentLength=body.size) for i, body in enumerate(crowd)]
            assert all(body.started.wait(20) for body in crowd)
            begin = time.monotonic()
            clients[0].put_object(**bucket, Key="quick", Body=b"quick")
            waited = time.monotonic() - begin
            assert sum(not job.done() for job in jobs) > 12, "the crowd was not slow enough"
            for job in jobs:
                job.result(timeout=120)
        print(f"A small upload took {waited:.2f} s beside {len(crowd)} slow ones", flush=True)

        # Scale in: the transfer in progress finishes, new connections are refused.
        slow = Pattern(24 * MIB, pause=0.15)
        victim, process = fleet[3]
        with ThreadPoolExecutor(1) as pool:
            job = pool.submit(victim.put_object, **bucket, Key="draining", Body=slow, ContentLength=slow.size)
            assert slow.started.wait(20)
            process.send_signal(signal.SIGTERM)
            job.result(timeout=60)
        assert process.wait(timeout=60) == 0
        assert digest(clients[0].get_object(**bucket, Key="draining")["Body"]) == digest(Pattern(slow.size))
        print("SIGTERM drained an upload in progress without losing it", flush=True)

        for i in (0, 1):
            kill(raft.procs[i])

        def unready():
            assert probe(clients[0], "/_ready") == 503

        eventually(unready)
        assert probe(clients[0], "/_health") == 200
        for i in (0, 1):
            raft.start(i)

        def ready():
            assert probe(clients[0], "/_ready") == 200

        eventually(ready)
        print("Readiness followed the metadata quorum while liveness stayed up", flush=True)


if __name__ == "__main__":
    main()
