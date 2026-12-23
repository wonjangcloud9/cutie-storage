"""Run a gateway and three independent shard processes over loopback TCP."""

from contextlib import ExitStack
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch

from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=10)
    process.stdout.close()


def start_node(stack, directory, key, index, address="127.0.0.1:0"):
    directory.mkdir(exist_ok=True)
    env = dict(
        os.environ,
        CUTIE_NODE_BIND=address,
        CUTIE_DATA=str(directory),
        CUTIE_NODE_KEY_FILE=str(key),
        CUTIE_NODE_INDEX=str(index),
    )
    proc = subprocess.Popen([release, "--stripe-node"], env=env, text=True, stdout=subprocess.PIPE)
    stack.callback(stop, proc)
    line = proc.stdout.readline().strip()
    assert line.startswith(f"Stripe node {index} listening "), line
    return proc, line.split()[-1]


class Relay:
    """Forward TCP to one shard node. Counts connections and can cut them."""

    def __init__(self, target, delay=0.0):
        self.target, self.delay, self.accepted, self.pairs = target, delay, 0, []
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=128)
        self.address = "127.0.0.1:%d" % self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self.join, args=(near,), daemon=True).start()

    def join(self, near):
        # A handshake costs one round trip before the first byte can leave.
        time.sleep(2 * self.delay)
        host, port = self.target.rsplit(":", 1)
        far = socket.create_connection((host, int(port)))
        self.pairs.append((near, far))
        for s in (near, far):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=self.pump, args=(near, far), daemon=True).start()
        self.pump(far, near)

    def pump(self, source, sink):
        try:
            while data := source.recv(1 << 20):
                if self.delay:
                    time.sleep(self.delay)
                sink.sendall(data)
        except OSError:
            pass
        for s in (source, sink):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cut(self):
        for pair in self.pairs:
            for s in pair:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.pairs.clear()


def reuse(stack, root, key, profile):
    """Requests share connections, and a lost connection costs no shard."""
    disks = [root / f"reuse-{i}" for i in range(3)]
    relays = [Relay(start_node(stack, d, key, i)[1]) for i, d in enumerate(disks)]
    catalog = root / "reuse-catalog"
    catalog.mkdir()
    env = dict(CUTIE_DATA=str(catalog), CUTIE_STRIPE_NODES=json.dumps([r.address for r in relays]))
    with patch.dict(os.environ, env):
        subprocess.run([release, "--init-stripes"], check=True, capture_output=True, timeout=45)
        with server(catalog, security=profile) as (s3, _):
            obj = dict(Bucket="reuse", Key="k")
            s3.create_bucket(Bucket="reuse")
            for i in range(30):
                s3.put_object(**obj, Body=b"%d" % i)
                assert s3.get_object(**obj)["Body"].read() == b"%d" % i
            assert all(r.accepted <= 4 for r in relays), [r.accepted for r in relays]
            for i in range(5):
                for relay in relays:
                    relay.cut()
                s3.put_object(**obj, Body=b"after cut %d" % i)
                for relay in relays:
                    relay.cut()
                assert s3.get_object(**obj)["Body"].read() == b"after cut %d" % i
    assert [len(list(d.glob("*.shard"))) for d in disks] == [35, 35, 35]


def rebuild(stack, root, key, profile):
    """A lost disk comes back complete, whatever else is beyond repair."""
    disks = [root / f"rebuild-{i}" for i in range(3)]
    nodes, addresses = zip(*(start_node(stack, d, key, i) for i, d in enumerate(disks)))
    catalog = root / "rebuild-catalog"
    catalog.mkdir()
    listing = lambda d: {f.name: f.read_bytes() for f in d.glob("*.shard")}

    def scrub():
        return subprocess.run([release, "--scrub-stripes"], capture_output=True, text=True, timeout=60)

    with patch.dict(os.environ, CUTIE_DATA=str(catalog), CUTIE_STRIPE_NODES=json.dumps(addresses)):
        subprocess.run([release, "--init-stripes"], check=True, capture_output=True, timeout=45)
        with server(catalog, security=profile) as (s3, _):
            bucket = dict(Bucket="rebuild")
            s3.create_bucket(**bucket)
            s3.put_object(**bucket, Key="0-first", Body=b"beyond repair")
            doomed = set(listing(disks[0]))
            large = os.urandom(21 * 1024**2 + 7)
            s3.put_object(**bucket, Key="1-large", Body=large)
            for i in range(80):
                s3.put_object(**bucket, Key=f"2-small-{i:02}", Body=b"%d" % i)
            s3.copy_object(**bucket, Key="3-alias", CopySource=dict(**bucket, Key="1-large"))
        before = listing(disks[1])
        assert len(before) == 87 and len(doomed) == 1
        stop(nodes[1])
        for f in disks[1].iterdir():
            f.unlink()
        start_node(stack, disks[1], key, 1, addresses[1])
        done = scrub()
        assert done.returncode == 0 and "repaired=87" in done.stdout, done
        assert listing(disks[1]) == before
        # Two bad shards of the first object. Everything after it must heal.
        name = doomed.pop()
        (disks[0] / name).unlink()
        for f in disks[1].glob("*.shard"):
            f.unlink()
        done = scrub()
        assert done.returncode != 0 and "repaired=86" in done.stdout and "1 parts" in done.stderr, done
        del before[name]
        assert listing(disks[1]) == before
        with server(catalog, security=profile) as (s3, _):
            assert s3.get_object(**bucket, Key="3-alias")["Body"].read() == large
            denied(s3.get_object, **bucket, Key="0-first")


def denied(call, code="InternalError", **params):
    try:
        call(**params)
    except ClientError as e:
        assert e.response["Error"]["Code"] == code, e
    else:
        raise AssertionError("unexpected success without two authenticated nodes")


def soak(stack, s3, disk, key, address, process, duration):
    """Keep two roles up and cycle the third while four clients transfer data."""
    from concurrent.futures import ThreadPoolExecutor
    import random
    import shutil

    if not 1 <= duration <= 86400:
        raise ValueError("CUTIE_STRIPE_SOAK_SECONDS must be in 1..86400")
    begin = time.monotonic()
    deadline = begin + duration

    def client(worker):
        obj = dict(Bucket="network-data", Key=f"soak/{worker}")
        rng = random.Random(worker)
        total = count = 0
        slowest = 0.0
        while time.monotonic() < deadline:
            if shutil.disk_usage(disk).free < 1024**3:
                raise RuntimeError("insufficient temporary space, soak stopped")
            # Keep a bounded payload and fixed set of keys. Physical duplicate
            # shards persist until the test's temporary directory is removed.
            data = rng.randbytes(rng.choice([4096, 16384, 32768]))
            t = time.monotonic()
            s3.put_object(**obj, Body=data)
            actual = s3.get_object(**obj)["Body"].read()
            assert actual == data, (worker, count)
            slowest = max(slowest, time.monotonic() - t)
            total += len(data)
            count += 1
            time.sleep(0.1)
        return count, total, slowest

    outages = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(client, i) for i in range(4)]
        while time.monotonic() < deadline and not any(f.done() for f in jobs):
            stop(process)
            outages += 1
            time.sleep(min(2, max(0, deadline - time.monotonic())))
            process, _ = start_node(stack, disk, key, 2, address)
            time.sleep(min(4, max(0, deadline - time.monotonic())))
        stats = [job.result() for job in jobs]
    assert all(n > 0 for n, _, _ in stats)
    print(
        json.dumps(
            {
                "seconds": round(time.monotonic() - begin, 2),
                "workers": 4,
                "forced_shutdowns": outages,
                "put_get_pairs": sum(n for n, _, _ in stats),
                "verified_bytes": sum(b for _, b, _ in stats),
                "max_pair_seconds": round(max(t for _, _, t in stats), 4),
            }
        ),
        flush=True,
    )


def main():
    with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ), ExitStack() as stack:
        for variable in (
            "CUTIE_VOLUMES",
            "CUTIE_ETCD_ENDPOINTS",
            "CUTIE_ETCD_NAMESPACE",
            "CUTIE_STRIPE_REPAIR_SECONDS",
        ):
            os.environ.pop(variable, None)
        root = Path(folder).resolve()
        key = root / "shard-key"
        key.write_bytes(os.urandom(32))
        profile = root / "tls"
        setup(profile)
        catalog = root / "catalog"
        catalog.mkdir()
        disks = [root / f"disk-{i}" for i in range(3)]
        nodes, addresses = zip(*(start_node(stack, d, key, i) for i, d in enumerate(disks)))
        os.environ.update(
            CUTIE_ENGINE="stripe-v1",
            CUTIE_DATA=str(catalog),
            CUTIE_SECURITY_FILE=str(profile / "profile.json"),
            CUTIE_STRIPE_NODES=json.dumps(addresses),
            CUTIE_NODE_KEY_FILE=str(key),
        )

        def run(*args, fail=False, **changes):
            result = subprocess.run(
                [release, *args], env=dict(os.environ, **changes), capture_output=True, timeout=45
            )
            assert (result.returncode != 0) == fail, result.stderr[-500:]
            return result.stdout

        run("--init-stripes")
        # A network catalog cannot be opened as a local volume set.
        with patch.dict(os.environ):
            del os.environ["CUTIE_STRIPE_NODES"]
            run("--scrub-stripes", fail=True, CUTIE_VOLUMES=json.dumps(list(map(str, disks))))
        obj = dict(Bucket="network-data", Key="payload")
        data = os.urandom(4 * 1024 * 1024 + 24)
        with server(catalog, security=profile) as (s3, _):
            s3.create_bucket(Bucket=obj["Bucket"])
            s3.put_object(**obj, Body=data)
            for d in disks:
                files = list(d.glob("*.shard"))
                assert len(files) == 2
                assert all(data[:128] not in f.read_bytes() for f in files)
            # A GET reads and repairs data shards. Parity waits for the scan.
            largest = max(disks[0].glob("*.shard"), key=lambda f: f.stat().st_size)
            original = largest.read_bytes()
            largest.write_bytes(b"damaged")
            assert s3.get_object(**obj)["Body"].read() == data
            assert largest.read_bytes() == original
            parity = max(disks[2].glob("*.shard"), key=lambda f: f.stat().st_size)
            intact = parity.read_bytes()
            parity.write_bytes(b"damaged")
            assert s3.get_object(**obj)["Body"].read() == data
        assert b"repaired=1" in run("--scrub-stripes")
        assert parity.read_bytes() == intact
        with server(catalog, security=profile) as (s3, _):
            # A node that hangs must not hold up reads for its timeouts.
            nodes[0].send_signal(signal.SIGSTOP)
            begin = time.monotonic()
            for _ in range(5):
                assert s3.get_object(**obj)["Body"].read() == data
            spent = time.monotonic() - begin
            nodes[0].send_signal(signal.SIGCONT)
            assert spent < 3, spent
            # Lose a process, including all its files, then write at quorum.
            stop(nodes[0])
            run(
                "--stripe-node",
                fail=True,
                CUTIE_NODE_BIND="127.0.0.1:0",
                CUTIE_NODE_INDEX="1",
                CUTIE_DATA=str(disks[0]),
            )
            assert s3.get_object(**obj)["Body"].read() == data
            s3.put_object(**obj, Body=data[::-1])
            stop(nodes[1])
            denied(s3.put_object, "ServiceUnavailable", **obj, Body=b"not enough nodes")
            begin = time.monotonic()
            denied(s3.get_object, "ServiceUnavailable", **obj)
            assert time.monotonic() - begin < 5
            start_node(stack, disks[1], key, 1, addresses[1])
            assert s3.get_object(**obj)["Body"].read() == data[::-1]
        run("--scrub-stripes", fail=True)
        run("--gc-stripes", fail=True)
        replacement = root / "new-disk"
        with patch.dict(os.environ, CUTIE_STRIPE_REPAIR_SECONDS="1"):
            with server(catalog, security=profile) as (s3, _):
                start_node(stack, replacement, key, 0, addresses[0])
                # Rebuild without a client read on a fresh replacement node.
                for _ in range(150):
                    if len(list(replacement.glob("*.shard"))) == 2:
                        break
                    time.sleep(0.1)
                assert len(list(replacement.glob("*.shard"))) == 2
                stop(nodes[2])
                assert s3.get_object(**obj)["Body"].read() == data[::-1]
        restarted, _ = start_node(stack, disks[2], key, 2, addresses[2])
        assert b"repaired=0" in run("--scrub-stripes")
        # Add capacity to a role, forcing a live page onto the fourth
        # process. No copy is removed from its original location.
        extra = root / "fourth"
        _, added = start_node(stack, extra, key, 0)
        sample = next(replacement.glob("*.shard"))
        offset = int(sample.stem[32:40], 16) % 2
        pool = [addresses[0]]
        pool.insert(offset, added)
        expanded = [pool, *addresses[1:]]
        with patch.dict(os.environ, CUTIE_STRIPE_NODES=json.dumps(expanded)):
            run("--scrub-stripes")
            assert (extra / sample.name).read_bytes() == sample.read_bytes()
            assert b"repaired=0" in run("--scrub-stripes")
            with server(catalog, security=profile) as (s3, _):
                assert s3.get_object(**obj)["Body"].read() == data[::-1]
        wrong = root / "wrong-key"
        wrong.write_bytes(os.urandom(32))
        with patch.dict(os.environ, CUTIE_NODE_KEY_FILE=str(wrong)):
            with server(catalog, security=profile) as (s3, _):
                denied(s3.put_object, "ServiceUnavailable", **obj, Body=b"untrusted")
                denied(s3.get_object, **obj)
        with server(catalog, security=profile) as (s3, _):
            assert s3.get_object(**obj)["Body"].read() == data[::-1]
            if seconds := os.getenv("CUTIE_STRIPE_SOAK_SECONDS"):
                soak(stack, s3, disks[2], key, addresses[2], restarted, int(seconds))
        if os.getenv("CUTIE_STRIPE_SOAK_SECONDS"):
            run("--scrub-stripes")
            assert b"repaired=0" in run("--scrub-stripes")
        reuse(stack, root, key, profile)
        rebuild(stack, root, key, profile)
        print(
            "Three TCP nodes, corruption repair, degraded write, lost quorum, replacement, scale out and wrong key refusal passed"
        )


if __name__ == "__main__":
    main()
