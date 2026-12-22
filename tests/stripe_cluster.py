"""Run a real three-member etcd cluster, independent shard servers and S3 gateways."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import ssl
import sys
import subprocess
import tempfile
import time
from unittest.mock import patch
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from recovery import release, secret, server
from sealed_parts import setup
from stripe_network import start_node, stop


def ports(n):
    with ExitStack() as stack:
        socks = [stack.enter_context(socket.socket()) for _ in range(n)]
        for sock in socks:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in socks]


def kill(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def eventually(fn, seconds=25):
    until = time.monotonic() + seconds
    while True:
        try:
            return fn()
        except (AssertionError, OSError, ClientError):
            if time.monotonic() > until:
                raise
            time.sleep(0.2)


def tls_material(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)

    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=Stripe CA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-addext",
        "basicConstraints=critical,CA:true",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    for name in ("server", "client"):
        openssl(
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            f"/CN={name}",
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
        )
        (root / "ext").write_text(
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=clientAuth,serverAuth\nauthorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n"
        )
        openssl(
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
        )
    os.environ.update(
        CUTIE_ETCD_CA=str(root / "ca.pem"),
        CUTIE_ETCD_CERT=str(root / "client.pem"),
        CUTIE_ETCD_KEY=str(root / "client.key"),
    )
    ctx = ssl.create_default_context(cafile=root / "ca.pem")
    ctx.load_cert_chain(root / "client.pem", root / "client.key")
    return ctx


class Raft:
    def __init__(self, root, stack):
        self.root, self.stack = root, stack
        self.procs = {}
        self.ctx = tls_material(root)
        addresses = [f"http://127.0.0.1:{port}" for port in ports(6)]
        self.clients, self.peers = [a.replace("http:", "https:") for a in addresses[:3]], addresses[3:]
        for i in range(3):
            self.start(i)
        eventually(self.leader)

    def start(self, i):
        cluster = ",".join(f"m{n}={p}" for n, p in enumerate(self.peers))
        args = [
            os.environ.get("ETCD_BIN", "etcd"),
            "--name",
            f"m{i}",
            "--data-dir",
            str(self.root / f"member{i}"),
            "--listen-client-urls",
            self.clients[i],
            "--advertise-client-urls",
            self.clients[i],
            "--listen-peer-urls",
            self.peers[i],
            "--initial-advertise-peer-urls",
            self.peers[i],
            "--initial-cluster",
            cluster,
            "--initial-cluster-token",
            self.root.name,
            "--log-level",
            "error",
            "--auto-compaction-mode",
            "revision",
            "--auto-compaction-retention",
            "1000",
        ]
        args.extend(
            [
                "--client-cert-auth=true",
                "--trusted-ca-file",
                str(self.root / "ca.pem"),
                "--cert-file",
                str(self.root / "server.pem"),
                "--key-file",
                str(self.root / "server.key"),
            ]
        )
        self.procs[i] = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if not k.startswith(("ETCD_", "CUTIE_"))},
        )
        self.stack.callback(kill, self.procs[i])

    def leader(self):
        statuses = {}
        for i, p in self.procs.items():
            if p.poll() is None:
                with urlopen(
                    Request(self.clients[i] + "/v3/maintenance/status", data=b"{}"),
                    timeout=2,
                    context=self.ctx,
                ) as resp:
                    statuses[i] = json.load(resp)
        leaders = [i for i, v in statuses.items() if v.get("leader") == v["header"]["member_id"]]
        assert len(leaders) == 1 and len(statuses) >= 2
        assert all(v.get("leader") == statuses[leaders[0]]["leader"] for v in statuses.values())
        return leaders[0]


def verify_gc(root, clients, raft, nodes, addrs, stack, key):
    a, b = clients[:2]
    def control(operation, suffix, **fields):
        key = base64.b64encode(("/cutie/stripe-v1/test/gc/" + suffix).encode()).decode()
        payload = fields if operation == "txn" else dict(key=key, **fields)
        req = Request(raft.clients[0] + "/v3/kv/" + operation,
                      data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
        with urlopen(req, context=raft.ctx, timeout=5) as response:
            return json.load(response)

    def lease(operation, **fields):
        req = Request(raft.clients[0] + "/v3/lease/" + operation, data=json.dumps(fields).encode(),
                      headers={"Content-Type": "application/json"})
        with urlopen(req, context=raft.ctx, timeout=5) as response:
            return json.load(response)

    a.list_buckets()
    b.list_buckets()
    started = time.monotonic()
    pins = [row["ID"] for row in lease("leases").get("leases", [])]
    assert len(pins) >= 2, "each gateway needs a lease for its request markers"

    # Not leased: stands for a request in progress on another gateway.
    control("put", "pin/test", value="MQ==")
    bucket = "gc-test"
    a.create_bucket(Bucket=bucket)
    obj = dict(Bucket=bucket, Key="object")
    a.put_object(**obj, Body=b"first")
    b.copy_object(Bucket=bucket, Key="alias", CopySource=obj)
    a.put_object(**obj, Body=b"second")
    b.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status":"Enabled"})
    version = a.put_object(**obj, Body=b"historical")["VersionId"]
    b.put_object(**obj, Body=b"current")
    staged = dict(Bucket=bucket, Key="staged")
    upload = dict(**staged, UploadId=a.create_multipart_upload(**staged)["UploadId"])
    a.upload_part(**upload, PartNumber=1, Body=b"discard")
    etag = b.upload_part(**upload, PartNumber=1, Body=b"staged")["ETag"]

    def count(expected):
        for i in range(3):
            assert len(list((root / f"node-{i}").glob("*.shard"))) == expected

        assert not control("range", "sweep").get("kvs")
        if expected == 0:
            end = base64.b64encode(b"/cutie/stripe-v1/test/gc/index0").decode()
            assert not control("range", "index/", range_end=end).get("kvs")

    # A sweep that starts now must give up without deleting anything.
    attempt = control("range", "epoch").get("kvs")

    def attempted():
        assert control("range", "epoch").get("kvs") != attempt

    eventually(attempted)
    eventually(lambda: count(6))
    before = control("range", "epoch").get("kvs", [{"mod_revision": "0"}])[0]
    stop(nodes[2])
    control("deleterange", "pin/test")

    def partial():
        assert [len(list((root / f"node-{i}").glob("*.shard"))) for i in range(3)] == [5, 5, 6]
        assert not control("range", "sweep").get("kvs")

    eventually(partial)
    start_node(stack, root / "node-2", key, 2, addrs[2])
    eventually(lambda: count(5))
    # A delayed publication from before the sweep must lose its compare.
    epoch = control("range", "epoch")["kvs"][0]
    stale = dict(key=epoch["key"], target="MOD", result="EQUAL", mod_revision=before["mod_revision"])
    assert not control("txn", "", compare=[stale], success=[{"request_range": {"key": epoch["key"]}}]).get("succeeded")
    assert a.get_object(Bucket=bucket, Key="alias")["Body"].read() == b"first"
    assert b.get_object(**obj, VersionId=version)["Body"].read() == b"historical"
    assert a.get_object(**obj)["Body"].read() == b"current"
    a.complete_multipart_upload(**upload, MultipartUpload={"Parts":[dict(PartNumber=1, ETag=etag)]})
    assert b.get_object(**staged)["Body"].read() == b"staged"
    for row in b.list_object_versions(Bucket=bucket)["Versions"]:
        a.delete_object(Bucket=bucket, Key=row["Key"], VersionId=row["VersionId"])
    eventually(lambda: count(0))
    # Without versioning, every overwrite leaves garbage for a sweep.
    # No request may be refused meanwhile.
    b.delete_bucket(Bucket=bucket)
    bucket = "gc-busy"
    a.create_bucket(Bucket=bucket)
    epoch = control("range", "epoch")["kvs"][0]["mod_revision"]
    until, writes = time.monotonic() + 12, 0

    def overwrite(i):
        done = 0
        while time.monotonic() < until:
            body = os.urandom(70000)
            clients[i % 2].put_object(Bucket=bucket, Key=f"busy-{i}", Body=body)
            assert clients[1 - i % 2].get_object(Bucket=bucket, Key=f"busy-{i}")["Body"].read() == body
            done += 1
        return done

    with ThreadPoolExecutor(3) as pool:
        writes = sum(pool.map(overwrite, range(3)))
    assert control("range", "epoch")["kvs"][0]["mod_revision"] != epoch, "no sweep ran under load"
    # Only the last body of each key remains.
    eventually(lambda: count(3))
    # A gateway suspended past its lease must recover on the next request.
    for i in pins:
        lease("revoke", ID=i)
    for client in (a, b):
        client.put_object(Bucket=bucket, Key="new-lease", Body=b"available")
    started = time.monotonic()
    pins = [row["ID"] for row in lease("leases")["leases"]]
    # A collector killed while it holds the lock leaves a lease, not an outage.
    control("put", "sweep", value="MQ==", lease=lease("grant", TTL="4")["ID"])
    begin = time.monotonic()
    a.put_object(Bucket=bucket, Key="after-crash", Body=b"available")
    assert time.monotonic() - begin > 1
    for row in b.list_object_versions(Bucket=bucket)["Versions"]:
        a.delete_object(Bucket=bucket, Key=row["Key"], VersionId=row["VersionId"])
    # Without renewal these leases would have less than 40 seconds left.
    time.sleep(max(0, 22 - (time.monotonic() - started)))
    # Finished sweeps leave leases that are meant to run out.
    assert sum(int(lease("timetolive", ID=i)["TTL"]) > 40 for i in pins) >= 2
    print(f"{writes} write/read pairs crossed running sweeps without an error")
    b.delete_bucket(Bucket=bucket)
    print("Automatic Raft GC preserved aliases, versions and staged parts, then reclaimed every shard")


def verify_iam(clients, profile, raft):
    def connect(index, kind, issued=None):
        return boto3.client(kind, endpoint_url=clients[index].meta.endpoint_url,
                            verify=str(profile / "cert"), region_name="us-east-1",
                            aws_access_key_id=issued["AccessKeyId"] if issued else "test",
                            aws_secret_access_key=issued["SecretAccessKey"] if issued else secret,
                            config=Config(retries={"total_max_attempts": 1}))
    def denied(fn, **kw):
        try:
            fn(**kw)
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] in (400, 403), exc
            return
        raise AssertionError("unexpected authorization")

    iam = [connect(i, "iam") for i in range(3)]
    clients[0].create_bucket(Bucket="iam-source")
    obj = dict(Bucket="iam-source", Key="data")
    clients[0].put_object(**obj, Body=b"shared")
    user = dict(UserName="observer")
    uid = iam[0].create_user(**user)["User"]["UserId"]
    assert iam[1].get_user(**user)["User"]["UserId"] == uid
    key = iam[1].create_access_key(**user)["AccessKey"]
    reader = connect(2, "s3", key)
    assert reader.get_object(**obj)["Body"].read() == b"shared"
    denied(reader.put_object, **obj, Body=b"denied")
    denied(connect(1, "iam", key).list_users)
    denied(reader.list_objects_v2, Bucket="other-bucket")
    leader = eventually(raft.leader)
    kill(raft.procs[leader])
    eventually(raft.leader)
    assert reader.get_object(**obj)["Body"].read() == b"shared"
    iam[0].delete_access_key(**user, AccessKeyId=key["AccessKeyId"])
    denied(reader.get_object, **obj)
    assert not iam[2].list_access_keys(**user)["AccessKeyMetadata"]
    iam[1].delete_user(**user)
    assert not iam[0].list_users()["Users"]
    print("Distributed IAM issued, authorized and revoked across three TLS gateways after leader loss")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--segments", action="store_true")
    parser.add_argument(
        "--matrix", type=Path, help="Verify SDK operations on the disposable Raft cluster and write JSON"
    )
    parser.add_argument("--iam", action="store_true")
    parser.add_argument("--gc", action="store_true")
    args = parser.parse_args()
    if not __debug__ or not 0 <= args.seconds <= 86400:
        parser.error("Enable assertions and set --seconds between 0 and 86400")
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ), ExitStack() as stack:
        root = Path(work).resolve()
        profile = root / "tls"
        setup(profile)
        key = root / "shard-secret"
        key.write_bytes(os.urandom(32))
        raft = Raft(root, stack)
        # A CA certificate cannot serve as a TLS leaf for a rustls client.
        cfg = profile / "profile.json"
        cfg.write_text(
            json.dumps(
                dict(
                    json.loads(cfg.read_text()),
                    certificate=str(root / "server.pem"),
                    private_key=str(root / "server.key"),
                )
            )
        )
        shutil.copyfile(root / "ca.pem", profile / "cert")
        if args.gc:
            os.environ["CUTIE_STRIPE_GC_SECONDS"] = "0"
        nodes, addrs = zip(*(start_node(stack, root / f"node-{i}", key, i) for i in range(3)))
        os.environ.pop("CUTIE_VOLUMES", None)
        os.environ.update(
            CUTIE_ENGINE="stripe-v1",
            CUTIE_ETCD_NAMESPACE="test",
            CUTIE_NODE_KEY_FILE=str(key),
            CUTIE_STRIPE_NODES=json.dumps(addrs),
            CUTIE_ETCD_ENDPOINTS=json.dumps(raft.clients),
            CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        )
        if args.matrix:
            subprocess.run(
                [sys.executable, "tests/stripe_acceptance.py", "--output", args.matrix],
                env=dict(os.environ, CUTIE_TEST_RAFT="1", CUTIE_TEST_DISK=str(root / "node-0")),
                check=True,
            )
        if args.iam:
            wrap = root / "iam.key"
            wrap.write_bytes(os.urandom(32))
            wrap.chmod(0o600)
            os.environ.update(CUTIE_IAM_KEY_FILE=str(wrap), CUTIE_IAM_ACCOUNT_ID="123456789012",
                              CUTIE_IAM_BINDINGS=json.dumps({"observer": {"role": "reader", "buckets": ["iam-source"]}}))
        roots = [root / f"gateway{i}" for i in range(3)]
        clients, gateways = [], []
        log = stack.enter_context(open(root / "audit", "w"))
        for i, path in enumerate(roots):
            path.mkdir()
            env = dict(os.environ, CUTIE_DATA=str(path))
            subprocess.run(
                [release, "--join-stripes" if i else "--init-stripes"], env=env, check=True, timeout=20
            )
            if args.gc:
                os.environ["CUTIE_STRIPE_GC_SECONDS"] = "2" if i == 2 else "0"
            s3, proc = stack.enter_context(
                server(path, security=profile, error_log=log, read_timeout=35)
            )
            clients.append(s3)
            gateways.append(proc)
        if args.iam:
            verify_iam(clients, profile, raft)
            return
        if args.gc:
            verify_gc(root, clients, raft, nodes, addrs, stack, key)
            return
        router = subprocess.Popen(
            [release, "--stripe-router"],
            stdout=subprocess.PIPE,
            text=True,
            env=dict(
                os.environ,
                CUTIE_ROUTER_CA=str(profile / "cert"),
                CUTIE_ROUTER_BIND="127.0.0.1:0",
                CUTIE_GATEWAYS=json.dumps([s.meta.endpoint_url.split("//")[1] for s in clients]),
            ),
        )
        stack.callback(stop, router)
        address = router.stdout.readline().strip().split()[-1]
        routed = stack.enter_context(
            closing(
                boto3.client(
                    "s3",
                    endpoint_url="https://" + address,
                    verify=str(profile / "cert"),
                    region_name="us-east-1",
                    aws_access_key_id="test",
                    aws_secret_access_key=secret,
                    config=Config(signature_version="s3v4", retries={"max_attempts": 2}),
                )
            )
        )
        bucket = dict(Bucket="quorum-test")
        obj = dict(**bucket, Key="conditional")
        routed.create_bucket(**bucket)

        def race(i):
            body = os.urandom(70000)
            try:
                clients[i].put_object(**obj, Body=body, IfNoneMatch="*")
                return body
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] in (409, 412), exc

        with ThreadPoolExecutor(max_workers=3) as pool:
            (winner,) = filter(None, pool.map(race, range(3)))
        assert all(s.get_object(**obj)["Body"].read() == winner for s in clients)
        print("Three simultaneous conditional writes produced one winner", flush=True)
        routed.close()
        gateways[0].send_signal(signal.SIGSTOP)
        try:
            assert routed.get_object(**obj)["Body"].read() == winner
        finally:
            gateways[0].send_signal(signal.SIGCONT)
        print("TLS probe routed around an unresponsive gateway", flush=True)
        routed.close()
        leader = eventually(raft.leader)
        kill(raft.procs[leader])
        kill(gateways[0])
        stop(nodes[0])
        t = time.monotonic()
        assert eventually(raft.leader) != leader
        assert routed.get_object(**obj)["Body"].read() == winner
        routed.put_object(**obj, Body=b"degraded")
        assert clients[1].get_object(**obj)["Body"].read() == b"degraded"
        print(
            f"Leader, gateway and shard killed, new leader and S3 read/write verified in {time.monotonic() - t:.2f}s",
            flush=True,
        )
        second = raft.leader()
        kill(raft.procs[second])
        try:
            clients[2].put_object(**obj, Body=b"forbidden")
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] >= 500
        else:
            raise AssertionError("minority accepted a write")
        raft.start(leader)
        raft.start(second)
        eventually(raft.leader)
        start_node(stack, root / "replacement", key, 0, addrs[0])
        assert clients[2].get_object(**obj)["Body"].read() == b"degraded"
        assert list((root / "replacement").glob("*.shard"))
        print("Minority refused writes, restart and replacement node repair passed", flush=True)
        # Bring the original gateway back, then rotate the others one at a time.
        for i in range(3):
            kill(gateways[i])
            routed.close()
            assert routed.get_object(**obj)["Body"].read() == b"degraded"
            clients[i], gateways[i] = stack.enter_context(
                server(
                    roots[i],
                    security=profile,
                    error_log=log,
                    read_timeout=35,
                    port=int(clients[i].meta.endpoint_url.rsplit(":", 1)[1]),
                )
            )
            assert clients[i].get_object(**obj)["Body"].read() == b"degraded"
        print("Rolling gateway restarts with router reads verified", flush=True)
        start = time.monotonic()
        total = 0
        latencies = []
        while time.monotonic() - start < args.seconds:
            if total % 100 == 0:
                if shutil.disk_usage(root).free < 2**30:
                    raise RuntimeError("Less than 1 GiB available for cluster test")
                if total:
                    print(f"Verified {total} pairs in {time.monotonic() - start:.1f}s", flush=True)
            before = time.monotonic()
            target = dict(**bucket, Key=f"probe-{total % 16}")
            data = os.urandom(32768)
            clients[1 + total % 2].put_object(**target, Body=data)
            body = clients[2 - total % 2].get_object(**target)["Body"].read()
            assert hashlib.sha256(body).digest() == hashlib.sha256(data).digest()
            latencies.append(time.monotonic() - before)
            total += 1
            time.sleep(0.05)
        if total:
            print(
                f"{total} PUT/GET pairs in {time.monotonic() - start:.1f}s, p95 {sorted(latencies)[int(total * 0.95)] * 1000:.1f}ms"
            )
        if args.segments:
            big = dict(Bucket="large-catalog")
            clients[1].create_bucket(**big)
            for i in range(211):
                clients[1].put_object(
                    **big, Key=f"object-{i}", Body=b"", Metadata={"padding": "z" * 1800}
                )
            assert clients[2].list_objects_v2(**big)["KeyCount"] == 211
            assert clients[2].head_object(**big, Key="object-210")["Metadata"]["padding"] == "z" * 1800
            clients[2].delete_objects(
                **big, Delete={"Objects": [dict(Key=f"object-{i}") for i in range(211)]}
            )
            clients[2].delete_bucket(**big)
            print("Multi-segment encrypted catalog across 211 keys verified")
        # Join a fourth storage process without removing any historical address.
        _, extra = start_node(stack, root / "extra", key, 0)
        expanded = json.dumps([[addrs[0], extra], addrs[1], addrs[2]])
        for i in range(14):
            clients[1].put_object(**bucket, Key=f"move{i}", Body=os.urandom(65536))
        kill(gateways[0])
        subprocess.run(
            [release, "--expand-stripes"],
            check=True,
            timeout=30,
            env=dict(os.environ, CUTIE_DATA=str(roots[0]), CUTIE_NEXT_STRIPE_NODES=expanded),
        )
        try:
            clients[2].put_object(**obj, Body=b"stale")
        except ClientError:
            pass
        else:
            raise AssertionError("stale gateway committed after expansion")
        os.environ["CUTIE_STRIPE_NODES"] = expanded
        subprocess.run(
            [release, "--scrub-stripes"],
            check=True,
            timeout=30,
            env=dict(os.environ, CUTIE_DATA=str(roots[0])),
        )
        # Page IDs are random. The new member should receive roughly half
        # of the pages. Add more pages if all initial IDs chose node zero.

        current, _ = stack.enter_context(server(roots[0], security=profile, error_log=log))
        assert current.get_object(**obj)["Body"].read() == b"degraded"
        joined = root / "rejoined"
        joined.mkdir()
        subprocess.run(
            [release, "--join-stripes"],
            env=dict(os.environ, CUTIE_DATA=str(joined)),
            check=True,
            timeout=20,
        )
        peer, _ = stack.enter_context(server(joined, security=profile, error_log=log))
        assert peer.get_object(**obj)["Body"].read() == b"degraded"
        for n in range(64):
            if list((root / "extra").glob("*.shard")):
                break
            current.put_object(**bucket, Key="move0", Body=os.urandom(32768))
        assert list((root / "extra").glob("*.shard"))
        for i in range(14):
            current.delete_object(**bucket, Key=f"move{i}")
        print("Topology expansion committed, stale writer rejected and fourth node populated")
        current.delete_object(**obj)
        for i in range(min(16, total)):
            current.delete_object(**bucket, Key=f"probe-{i}")
        current.delete_bucket(**bucket)
        assert not current.list_buckets().get("Buckets")
        assert all(sorted(p.name for p in r.iterdir()) == ["stripe-v1"] for r in roots)
        print("Cross-gateway deletion and no local catalog verified")


if __name__ == "__main__":
    main()
