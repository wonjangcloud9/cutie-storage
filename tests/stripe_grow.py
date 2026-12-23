"""Three shard nodes become six while clients write, read and delete.

Gateways that know the nodes to come follow the change by themselves. No request
may fail, although no client retries. Nothing changes while a new node is missing
or while a gateway runs that does not know them, unless it is to be kept out.

Afterwards the existing data moves: every shard ends on the node where it is
looked for first, and nowhere else. The requests go on during that, too."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from recovery import release, secret, server
from sealed_parts import setup
from stripe_cluster import Raft, eventually
from stripe_network import start_node, stop

MIB = 1024**2
BUCKET = dict(Bucket="grow")


def main():
    if not __debug__:
        raise SystemExit("Enable assertions")
    with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ), ExitStack() as stack:
        root = Path(folder).resolve()
        profile, key = root / "tls", root / "nodes.key"
        setup(profile)
        key.write_bytes(os.urandom(32))
        raft = Raft(root, stack)
        config = profile / "profile.json"
        config.write_text(json.dumps(dict(json.loads(config.read_text()), certificate=str(root / "server.pem"),
                                          private_key=str(root / "server.key"))))
        shutil.copyfile(root / "ca.pem", profile / "cert")
        os.environ.update(CUTIE_STRIPE_GC_SECONDS="0", CUTIE_ENGINE="stripe-v1", CUTIE_ETCD_NAMESPACE="grow",
                          CUTIE_NODE_KEY_FILE=str(key), CUTIE_ETCD_ENDPOINTS=json.dumps(raft.clients),
                          CUTIE_SECURITY_FILE=str(config))
        disks = [root / f"node-{i}" for i in range(6)]
        started = [start_node(stack, disks[i], key, i % 3) for i in range(6)]
        few = json.dumps([[started[i][1]] for i in range(3)])
        many = json.dumps([[started[i][1], started[i + 3][1]] for i in range(3)])
        known, final = {"CUTIE_STRIPE_NODES": few, "CUTIE_NEXT_STRIPE_NODES": many}, {"CUTIE_STRIPE_NODES": many}

        def run(command, name, env, check=True):
            path = root / name
            path.mkdir(exist_ok=True)
            done = subprocess.run([release, command], env=dict(os.environ, CUTIE_DATA=str(path), **env),
                                  timeout=60, capture_output=True, text=True)
            assert not check or done.returncode == 0, done.stderr
            return done

        def gateway(name, env, collect="0", attach=True):
            if attach:
                run("--attach-stripes", name, env)
            life = stack.enter_context(ExitStack())
            with patch.dict(os.environ, CUTIE_STRIPE_GC_SECONDS=collect, CUTIE_STRIPE_REPAIR_SECONDS="3600", **env):
                client, _ = life.enter_context(server(root / name, security=profile, read_timeout=60))
            return client, life

        def shards(i):
            return {f.stem for f in disks[i].glob("*.shard")}

        def placed(copies=False):
            """Every page has its three shards on the first node of each role."""
            found = [shards(i) for i in range(6)]
            pages = set().union(*found)
            for page in pages:
                first = 3 * (int(page[32:40], 16) % 2)
                for role in range(3):
                    assert page in found[role + first], (page, role)
                    assert copies or page not in found[role + 3 - first], (page, role)

        blind, _ = gateway("blind", {"CUTIE_STRIPE_NODES": few})
        blind.create_bucket(**BUCKET)
        first, first_life = gateway("first", known)
        second, second_life = gateway("second", known, collect="1")
        data, guard, over = {}, threading.Lock(), threading.Event()

        def store(client, name, size):
            body = os.urandom(size)
            client.put_object(**BUCKET, Key=name, Body=body)
            with guard:
                data[name] = hashlib.sha256(body).hexdigest()

        def intact(client, name):
            got = client.get_object(**BUCKET, Key=name)["Body"].read()
            assert hashlib.sha256(got).hexdigest() == data[name], name

        for n in range(40):
            store(blind, f"old/{n}", 5 * MIB if n % 8 == 0 else 1000 + n)
        upload = dict(**BUCKET, Key="parts")
        upload["UploadId"] = first.create_multipart_upload(**upload)["UploadId"]
        bodies = [os.urandom(5 * MIB) for _ in range(4)]
        tags = [first.upload_part(**upload, PartNumber=n, Body=bodies[n - 1])["ETag"] for n in (1, 2)]
        for i in range(3, 6):
            assert not shards(i), "a new node got pages before the cluster grew"

        # Nothing changes while one of the new nodes is away.
        stop(started[5][0])
        refused = run("--expand-stripes", "command", final, check=False)
        assert refused.returncode and "only 5 of 6 shard nodes answer" in refused.stderr, refused.stderr
        intact(blind, "old/1")
        started[5] = start_node(stack, disks[5], key, 2, started[5][1])

        first_pages = shards(0)

        def none(left):
            assert not left, len(left)

        def traffic(n):
            """No SDK retries: recovery.server disables them, and so do these clients."""
            clients = [boto3.client("s3", endpoint_url=c.meta.endpoint_url, verify=str(profile / "cert"),
                                    region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key=secret,
                                    config=Config(retries={"total_max_attempts": 1}, read_timeout=60))
                       for c in (first, second)]
            i = 0
            while not over.is_set():
                name = f"new/{n}/{i}"
                store(clients[i % 2], name, 5 * MIB if i % 5 == 0 else 20_000)
                # The other gateway may not have heard of the new nodes yet.
                intact(clients[(i + 1) % 2], name)
                intact(clients[i % 2], f"old/{i % 40}")
                gone = f"gone/{n}/{i}"
                clients[0].put_object(**BUCKET, Key=gone, Body=os.urandom(6000))
                clients[1].delete_object(**BUCKET, Key=gone)
                i += 1
            return i

        # It waits for gateways that do not know the new nodes.
        with patch.dict(os.environ, CUTIE_EXPAND_WAIT_SECONDS="2"):
            refused = run("--expand-stripes", "command", final, check=False)
        assert refused.returncode and "1 running gateways do not know" in refused.stderr, refused.stderr

        os.environ["CUTIE_EXPAND_WAIT_SECONDS"] = "0"
        with ThreadPoolExecutor(6) as pool:
            jobs = [pool.submit(traffic, n) for n in range(6)]
            try:
                time.sleep(3)
                before = len(data)
                done = run("--expand-stripes", "command", final)
                assert "Committed new topology" in done.stdout, done.stdout
                begin = time.monotonic()
                time.sleep(5)
                # Requests in progress may always leave something for a moment.
                old = lambda: {f for f in shards(0) if int(f[32:40], 16) % 2 and f in first_pages}
                eventually(lambda: none(old()), 90)
                moved = time.monotonic() - begin
            finally:
                over.set()
            rounds = sum(job.result() for job in jobs)
        assert len(data) > before
        assert all(shards(i) for i in range(6)), "a new node stayed empty"
        assert "already uses" in run("--expand-stripes", "command", final).stdout
        assert "already uses" in run("--expand-stripes", "command", known).stdout
        for call in (lambda: blind.put_object(**BUCKET, Key="stale", Body=b"stale"),
                     lambda: blind.get_object(**BUCKET, Key="old/1")):
            try:
                call()
            except ClientError:
                continue
            raise AssertionError("a gateway that does not know the new nodes was served")

        # Parts from before and after belong to one object.
        tags += [second.upload_part(**upload, PartNumber=n, Body=bodies[n - 1])["ETag"] for n in (3, 4)]
        first.complete_multipart_upload(**upload, MultipartUpload={
            "Parts": [dict(PartNumber=n, ETag=tag) for n, tag in enumerate(tags, 1)]})
        data["parts"] = hashlib.sha256(b"".join(bodies)).hexdigest()

        # A gateway that restarts in between, and one with only the final list.
        first_life.close()
        again, _ = gateway("first", known, attach=False)
        last, _ = gateway("last", final)
        for client in (again, second, last):
            for name in data:
                intact(client, name)
        # The final list also works with the directory from before.
        second_life.close()
        second, _ = gateway("second", final, collect="1", attach=False)
        intact(second, "parts")
        eventually(placed, 60)
        # A lost node on either side of the change hides nothing. What is written
        # meanwhile gets its place when the node is back.
        for i in (0, 4):
            stop(started[i][0])
            for name in data:
                intact(last, name)
            for n in range(12):
                store(last, f"away/{i}/{n}", 9000)
            started[i] = start_node(stack, disks[i], key, i % 3, started[i][1])
            eventually(lambda: placed(copies=True), 60)

        # Deleted pages leave the old and the new nodes.
        count = [len(shards(i)) for i in range(6)]
        for name in list(data):
            last.delete_object(**BUCKET, Key=name)

        def empty():
            left = [len(shards(i)) for i in range(6)]
            assert not any(left), (left, count)

        eventually(empty, 90)
    print(f"Three nodes became six during {rounds} rounds of requests without a failure. "
          f"The data moved in {moved:.0f} s, {len(data)} objects intact")


if __name__ == "__main__":
    main()
