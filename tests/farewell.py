"""A server that stops must not cut off clients that are busy.

Each client sends one request after another on a kept connection. When the
server stops, for example because an autoscaler removes it, every client gets a
response that announces the end, and no request goes unanswered."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).parent))
from recovery import server
from refused_body import GET, response
from sealed_parts import setup


def main():
    if not __debug__:
        raise SystemExit("Enable assertions")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        setup(root / "tls")
        context = ssl.create_default_context(cafile=root / "tls" / "cert")
        for attempt in range(4):
            data = root / str(attempt)
            data.mkdir()
            with server(data, security=root / "tls") as (client, process):
                port = int(client.meta.endpoint_url.rsplit(":", 1)[1])
                ready = threading.Barrier(33)

                def connect():
                    sock = socket.create_connection(("127.0.0.1", port), timeout=20)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    return context.wrap_socket(sock, server_hostname="127.0.0.1")

                def busy(n):
                    pause, served = random.Random(n), 0
                    with connect() as sock:
                        ready.wait(30)
                        while True:
                            sock.sendall(GET)
                            status, last = response(sock)
                            assert status == 200
                            served += 1
                            if last:
                                assert sock.recv(1) == b""
                                return served
                            time.sleep(pause.random() / 100)

                idle = connect()
                idle.sendall(GET)
                assert response(idle) == (200, False)
                with ThreadPoolExecutor(32) as pool:
                    jobs = [pool.submit(busy, n) for n in range(32)]
                    ready.wait(30)
                    time.sleep(0.5)
                    begin = time.monotonic()
                    process.terminate()
                    served = sum(job.result(timeout=30) for job in jobs)
                assert process.wait(timeout=20) == 0
                # A silent connection does not hold the server up.
                assert time.monotonic() - begin < 5
                assert idle.recv(1) == b""
                idle.close()
        # A connection that has been silent for a while closes at once.
        for attempt in range(6):
            data = root / f"silent{attempt}"
            data.mkdir()
            with server(data, security=root / "tls") as (client, process):
                client.list_buckets()
                time.sleep(1.5)
                begin = time.monotonic()
                process.terminate()
                assert process.wait(timeout=20) == 0
                assert time.monotonic() - begin < 0.9, "a silent connection held the server up"
        print(f"128 busy clients learned that the server stops, the last 32 after {served} requests")


if __name__ == "__main__":
    main()
