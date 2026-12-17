"""Process death and transport loss using only the synthetic keys in promotion.py."""

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path


def crash(step, command):
    sys.path.insert(0, str(Path(command[0]).parent))
    import promotion_authority

    original = os.fsync
    calls = 0

    def interrupt(fd):
        nonlocal calls
        calls += 1
        if calls == abs(step):
            if step > 0:
                original(fd)
                os._exit(71)
            raise OSError("simulated sync failure")
        original(fd)

    os.fsync = interrupt
    sys.argv = command
    try:
        promotion_authority.main()
    except OSError:
        sys.exit(72)
    raise AssertionError("fault injection missed")


def exchange(command, data=b"", expect=0):
    result = subprocess.run(command, input=data, capture_output=True, timeout=15, check=False)
    assert result.returncode == expect, (result.returncode, result.stderr)
    if expect:
        assert not result.stdout, "signature escaped on failure"
    return result.stdout


def exercise(root, command, public, snapshot):
    py, tool, action, *options = command
    assert action == "authorize"

    def opts(flag):
        return options[options.index(flag) + 1]

    original = Path(opts("--ledger"))
    openssl = opts("--openssl")
    audit = [py, tool, "verify", "--public-key-hex", public, "--openssl", openssl]
    nonce = secrets.token_hex(32)
    request = dict(
        protocol="cutie-promotion-v1",
        stream="site",
        previous_writer="primary",
        writer="standby",
        writer_generation=2,
        snapshot_generation=2,
        snapshot_sha256=snapshot,
        nonce=nonce,
    )
    raw = (json.dumps(request, separators=(",", ":"), sort_keys=True) + "\n").encode()

    def prepare(label):
        pair = [root / (label + suffix) for suffix in ("-ledger", "-mirror")]
        args = list(command)
        for flag, dest in zip(("--ledger", "--mirror"), pair, strict=True):
            shutil.copytree(original, dest)
            args[args.index(flag) + 1] = str(dest)
        return *pair, args

    filename = "00000000000000000002.json"
    for step in (-1, -2, -3, -4, 1, 2, 3, 4):
        ledger, mirror, cmd = prepare(f"sync-{step}")
        exchange([py, __file__, str(step), *cmd[1:]], raw, 71 if step > 0 else 72)
        exchange(cmd, raw, 1)
        receipt = ledger / filename
        pin = hashlib.sha256(receipt.read_bytes()).hexdigest()
        check = [*audit, "--ledger", ledger, "--ledger-sha256", pin, "--mirror", mirror]
        if abs(step) <= 2:
            # Fail closed even if the authority is now configured with the advanced head.
            assert not (mirror / filename).exists()
            exchange(check, expect=1)
        else:
            assert (mirror / filename).read_bytes() == receipt.read_bytes()
            assert json.loads(exchange(check))["generation"] == 2
            receipt.unlink()
            # Simulate restoring just one directory and retaining stale operator arguments.
            exchange(cmd, raw, 1)
            assert not receipt.exists()
    print("Two ledgers: eight fsync interruptions, stale retries and unilateral rollback refused")

    ledger, mirror, cmd = prepare("disconnect")
    # A FIN on the response side can leave both durable approvals without a receiver.
    client, peer = socket.socketpair()
    with client, peer:
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        client.close()
        with subprocess.Popen(cmd, stdin=peer, stdout=peer, stderr=subprocess.DEVNULL) as proc:
            peer.close()
            assert proc.wait(timeout=15) != 0
    receipt = ledger / filename
    pin = hashlib.sha256(receipt.read_bytes()).hexdigest()
    assert receipt.read_bytes() == (mirror / filename).read_bytes()
    exchange(cmd, raw, 1)
    copy = [
        py,
        tool,
        "copy-ledger",
        "--ledger",
        ledger,
        "--public-key-hex",
        public,
        "--openssl",
        openssl,
        "--ledger-sha256",
    ]
    replacement = root / "verified-mirror"
    exchange([*copy, "0" * 64, "--mirror", replacement], expect=1)
    assert not replacement.exists()
    exchange([*copy, pin, "--mirror", ledger / "nested"], expect=1)
    assert not (ledger / "nested").exists()
    exchange([*copy, pin, "--mirror", replacement])
    exchange([*copy, pin, "--mirror", replacement], expect=1)
    check = [*audit, "--ledger", ledger, "--ledger-sha256", pin, "--mirror", replacement]
    assert json.loads(exchange(check))["generation"] == 2
    (replacement / filename).write_bytes(b"{")
    exchange(check, expect=1)
    exchange([*copy, pin, "--mirror", replacement], expect=1)
    assert (replacement / filename).read_bytes() == b"{"
    print("Disconnected socket consumed the grant. Pinned copy, nested path and torn record checks passed")


if __name__ == "__main__":
    crash(int(sys.argv[1]), sys.argv[2:])
