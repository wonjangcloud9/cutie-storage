"""A request refused before its body was read must not break the next one.

The rest of a short body is skipped. Otherwise the response says that the
connection ends, and arrives even if the client is still sending."""

from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).parent))
from recovery import server
from sealed_parts import setup

GET = b"GET /_health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"


def put(size, extra=b""):
    return b"PUT /b/k HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n%s\r\n" % (size, extra)


def response(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        more = sock.recv(65536)
        assert more, "closed without a response"
        data += more
    head, body = data.lower().split(b"\r\n\r\n", 1)
    fields = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:])
    while len(body) < int(fields[b"content-length"]):
        body += sock.recv(65536)
    return int(head.split()[1]), fields.get(b"connection") == b"close"


def check(connect):
    # The body arrives with the head, right after it, or in pieces after the response.
    for delay in (0, 0.02, 0.2):
        with connect() as sock:
            for _ in range(3):
                sock.sendall(put(300))
                time.sleep(delay)
                sock.sendall(b"x" * 300)
                assert response(sock) == (400, False), delay
                sock.sendall(GET)
                assert response(sock) == (200, False), delay
    # A client that waits for permission sends no body after a refusal.
    with connect() as sock:
        sock.sendall(put(300, b"Expect: 100-continue\r\n"))
        begin = time.monotonic()
        assert response(sock) == (400, True)
        assert time.monotonic() - begin < 0.4
        assert sock.recv(1) == b""
    # A large body is refused at once, and the client may send all of it.
    size = 48 * 1024**2
    with connect() as sock:
        sock.sendall(put(size))
        block = bytes(1024**2)
        for _ in range(size // len(block)):
            sock.sendall(block)
        assert response(sock) == (400, True)
        assert sock.recv(1) == b""
    # A client that never sends the rest does not hold its connection for long.
    with connect() as sock:
        sock.sendall(put(300))
        assert response(sock) == (400, True)
    with connect() as sock:
        sock.sendall(put(size) + bytes(1000))
        assert response(sock) == (400, True)
        begin = time.monotonic()
        while sock.recv(1024):
            pass
        assert time.monotonic() - begin < 8


def main():
    if not __debug__:
        raise SystemExit("Enable assertions")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        setup(root / "tls")
        for name, profile in (("http", None), ("https", root / "tls")):
            data = root / name
            data.mkdir()
            with server(data, security=profile) as (client, _):
                port = int(client.meta.endpoint_url.rsplit(":", 1)[1])
                context = ssl.create_default_context(cafile=root / "tls" / "cert")

                def connect():
                    sock = socket.create_connection(("127.0.0.1", port), timeout=20)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    return context.wrap_socket(sock, server_hostname="127.0.0.1") if profile else sock

                check(connect)
                print(f"Refused bodies left {name} connections in a known state", flush=True)


if __name__ == "__main__":
    main()
