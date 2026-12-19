"""Reuse connections, queue short bursts and time out only peers that stop making progress."""
from contextlib import ExitStack
from http.client import HTTPConnection
import hashlib
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.parse import urlsplit

from botocore.exceptions import ClientError
from local_store import start

MIB = 1024 * 1024
IDLE = 5
KEEPALIVE = 2
settings = dict(CUTIE_IDLE_SECONDS=str(IDLE), CUTIE_KEEPALIVE_SECONDS=str(KEEPALIVE),
                CUTIE_READ_SLOTS="2", CUTIE_QUEUE_MS="1500",
                CUTIE_CONNECTIONS="16", CUTIE_CONNECTIONS_PER_ADDRESS="6")


def raw(address, request=b""):
    sock = socket.create_connection(address, timeout=IDLE * 4)
    sock.sendall(request)
    return sock


def closed_within(sock, seconds):
    """True when the server ends the connection without sending a success response."""
    sock.settimeout(seconds)
    try:
        data = sock.recv(65536)
    except socket.timeout:
        return False
    except ConnectionError:
        return True
    return data == b"" or not data.startswith(b"HTTP/1.1 2")


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, settings):
    with start(Path(folder)) as (client, proc, _):
        url = urlsplit(client.meta.endpoint_url)
        address = (url.hostname, url.port)
        obj = dict(Bucket="transport-test", Key="data")
        body = os.urandom(8 * MIB)
        client.create_bucket(Bucket=obj["Bucket"])
        client.put_object(**obj, Body=body)

        # 1. One socket serves consecutive requests and nothing announces a close.
        conn = HTTPConnection(*address, timeout=10)
        for _ in range(3):
            conn.request("GET", "/_health")
            response = conn.getresponse()
            assert response.status == 200 and response.read() == b"ok"
            assert (response.getheader("connection") or "").lower() != "close"
        first = conn.sock.getsockname()
        conn.request("GET", "/" + obj["Bucket"] + "/missing")
        response = conn.getresponse()
        assert response.status == 403 and response.read()
        assert conn.sock.getsockname() == first
        conn.close()
        print("Four requests reused one connection")

        # 2. A slow but steady reader outlives the idle limit and receives every byte.
        started = time.monotonic()
        stream = client.get_object(**obj)["Body"]
        digest = hashlib.sha256()
        for chunk in stream.iter_chunks(64 * 1024):
            digest.update(chunk)
            time.sleep(0.09)
        elapsed = time.monotonic() - started
        assert digest.digest() == hashlib.sha256(body).digest()
        assert elapsed > IDLE * 2, elapsed
        print(f"Slow download finished after {elapsed:.1f} s with an idle limit of {IDLE} s")

        # 3. A reader that stops entirely loses the connection after the idle limit.
        client.put_object(Bucket=obj["Bucket"], Key="large", Body=b"z" * (32 * MIB))
        signed = urlsplit(client.generate_presigned_url(
            "get_object", Params=dict(Bucket=obj["Bucket"], Key="large"), ExpiresIn=600))
        sock = raw(address, f"GET {signed.path}?{signed.query} HTTP/1.1\r\nHost: {signed.netloc}\r\n\r\n".encode())
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        assert sock.recv(1024).startswith(b"HTTP/1.1 200")
        time.sleep(IDLE + 4)
        received = 0
        sock.settimeout(5)
        try:
            while chunk := sock.recv(MIB):
                received += len(chunk)
        except ConnectionError:
            pass
        sock.close()
        assert received < 32 * MIB, received
        # The abandoned stream returned its slot: both read slots are usable again.
        with ExitStack() as held:
            for _ in range(2):
                item = client.get_object(Bucket=obj["Bucket"], Key="large")["Body"]
                held.callback(item.close)
                assert item.read(1) == b"z"
        print(f"Stalled download closed after {received // MIB} of 32 MiB")

        # 4. An upload that stops mid-body is abandoned after the idle limit.
        put = urlsplit(client.generate_presigned_url(
            "put_object", Params=dict(Bucket=obj["Bucket"], Key="stalled"), ExpiresIn=600))
        sock = raw(address, (f"PUT {put.path}?{put.query} HTTP/1.1\r\nHost: {put.netloc}\r\n"
                             f"Content-Length: {MIB}\r\n\r\n").encode() + b"x" * 1000)
        started = time.monotonic()
        assert closed_within(sock, IDLE + 6)
        waited = time.monotonic() - started
        sock.close()
        assert IDLE - 1 <= waited, waited
        try:
            client.head_object(Bucket=obj["Bucket"], Key="stalled")
        except ClientError as exc:
            assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404
        else:
            raise AssertionError("stalled upload was stored")
        print(f"Stalled upload rejected after {waited:.1f} s and stored nothing")

        # 5. Silent sockets close: before any request and between kept-alive requests.
        silent = raw(address)
        started = time.monotonic()
        assert closed_within(silent, KEEPALIVE + 4)
        kept = raw(address, b"GET /_health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert kept.recv(4096).startswith(b"HTTP/1.1 200")
        assert closed_within(kept, KEEPALIVE + 4)
        silent.close()
        kept.close()
        print(f"Silent and idle kept-alive sockets closed within {time.monotonic() - started:.1f} s")

        # 6. A burst waits for a slot. Sustained overload still gets SlowDown.
        with ExitStack() as held:
            streams = []
            for _ in range(2):
                item = client.get_object(Bucket=obj["Bucket"], Key="large")["Body"]
                held.callback(item.close)
                assert item.read(1) == b"z"
                streams.append(item)
            started = time.monotonic()
            try:
                client.get_object(**obj)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "SlowDown", exc
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 503
                assert exc.response["ResponseMetadata"]["HTTPHeaders"]["retry-after"] == "1"
            else:
                raise AssertionError("read budget not enforced")
            refused = time.monotonic() - started
            assert refused >= 1.4, refused
            # HEAD uses another budget and is not queued behind downloads.
            assert client.head_object(**obj)["ContentLength"] == len(body)
            result = {}
            waiter = threading.Thread(
                target=lambda: result.update(size=len(client.get_object(**obj)["Body"].read())))
            started = time.monotonic()
            waiter.start()
            time.sleep(0.5)
            streams[0].close()
            waiter.join(10)
            queued = time.monotonic() - started
            assert result.get("size") == len(body), result
            assert 0.4 <= queued < 1.5, queued
        print(f"Third download refused after {refused:.1f} s, then served {queued:.1f} s after a slot was freed")

        # 7. One address cannot hold every connection slot.
        idle = [raw(address) for _ in range(6)]
        extra = raw(address, b"GET /_health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert closed_within(extra, 1)
        extra.close()
        idle.pop().close()
        deadline = time.monotonic() + 3
        while True:
            retry = raw(address, b"GET /_health HTTP/1.1\r\nHost: x\r\n\r\n")
            retry.settimeout(1)
            try:
                if retry.recv(4096).startswith(b"HTTP/1.1 200"):
                    break
            except (socket.timeout, ConnectionError):
                pass
            finally:
                retry.close()
            assert time.monotonic() < deadline
            time.sleep(0.05)
        for sock in idle:
            sock.close()
        print("Seventh connection from one address refused until one closed")

        # 8. Shutdown does not wait for idle kept-alive sockets.
        parked = HTTPConnection(*address, timeout=10)
        parked.request("GET", "/_health")
        assert parked.getresponse().read() == b"ok"
        started = time.monotonic()
        proc.terminate()
        assert proc.wait(timeout=10) == 0
        parked.close()
        print(f"Clean exit {time.monotonic() - started:.1f} s after SIGTERM with an idle connection open")
