"""A stopped writer can contain acknowledged changes after the last successful restore drill."""

import fcntl
import hashlib
import json
import os
import secrets
import shutil
import subprocess

from recovery import server


def exercise_source(root, command, live, profile, scratch, vault, pin, obj, held, session):
    challenge = {
        "protocol": "cutie-promotion-v1",
        "stream": "site",
        "previous_writer": "primary",
        "writer": "standby",
        "writer_generation": 2,
        "snapshot_generation": 2,
        "snapshot_sha256": pin,
        "nonce": secrets.token_hex(32),
    }
    raw = (json.dumps(challenge, sort_keys=True, separators=(",", ":")) + "\n").encode()
    index = command.index("--require-stopped-source")
    ledgers = [root / "ledger", root / "mirror"]

    def reject(args):
        result = subprocess.run(args, input=raw, capture_output=True, check=False, timeout=15)
        assert result.returncode == 1 and not result.stdout, result
        assert not list(scratch.iterdir())
        for ledger in ledgers:
            assert sorted(p.name for p in ledger.iterdir()) == ["00000000000000000001.json"]

    def replace(offset, value):
        args = command.copy()
        args[index + offset] = str(value)
        return args

    def capacity(reserve, code):
        args = [
            *command[:2],
            "plan-source",
            "--source",
            live,
            "--scratch",
            scratch,
            "--reserve-mib",
            str(reserve),
        ]
        reply = subprocess.run(args, capture_output=True, check=False, timeout=10)
        assert reply.returncode == code and not list(scratch.iterdir())
        plan = json.loads(reply.stdout)
        assert plan["estimated_required_bytes"] == plan["payload_bytes"] + (4 + reserve) * 1024**2
        assert plan["shortfall_bytes"] == max(0, plan["estimated_required_bytes"] - plan["free_bytes"])
        assert plan["sufficient"] == (code == 0)
        return plan

    db = live / "cutie.db"
    assert capacity(1, 0)["source_bytes"] == db.stat().st_size
    assert capacity(2**40, 3)["shortfall_bytes"] > 0
    original = hashlib.sha256(db.read_bytes()).hexdigest()
    reject(command[: command.index("--require-drill")] + command[index:])
    reject(replace(6, 2**50))
    reject(replace(5, live))
    reject(replace(2, command[index + 3]))
    reject(replace(3, profile))
    reject(replace(4, "relative"))
    alt = root / "linked"
    alt.symlink_to(live)
    reject(replace(1, alt))
    hardlink = root / "alias"
    os.link(db, hardlink)
    reject(command)
    hardlink.unlink()
    for ext in ("db-wal", "db-shm", "db-journal", "snapshot", "encrypting"):
        path = live / ("cutie." + ext)
        path.touch(exist_ok=False)
        reject(command)
        path.unlink()
    wal, shm = live / "cutie.db-wal", live / "cutie.db-shm"
    shm.write_bytes(b"index")
    wal.write_bytes(b"uncheckpointed")
    assert capacity(1, 0)["wal_bytes"] == wal.stat().st_size
    reject(command)
    wal.unlink()
    shm.unlink()
    fd = os.open(live, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert capacity(1, 0)["wal_bytes"] == 0
        reject(command)
    finally:
        os.close(fd)
    print("Keyless scratch estimate, WAL, insufficient reserve and locked source checks passed")
    for change in ("put", "delete", "hold", "part"):
        dest = root / ("late-" + change)
        shutil.copytree(live, dest)
        with server(dest, security=profile.parent, error_log=subprocess.DEVNULL) as (s3, _):
            if change == "put":
                s3.put_object(**obj, Body=b"acknowledged")
            elif change == "delete":
                s3.delete_object(**obj)
            elif change == "hold":
                s3.put_object_legal_hold(**obj, VersionId=held, LegalHold={"Status": "OFF"})
            else:
                s3.upload_part(**session, PartNumber=1, Body=b"replaced")
        assert sorted(p.name for p in dest.iterdir()) == ["cutie.db"]
        reject(replace(1, dest))
    # The test fence overwrites one supplied file before returning its positive reply.
    side = live / "cutie.db-wal"
    reject([*command, str(side)])
    assert side.read_bytes() == b"proof removed during fencing"
    side.unlink()
    tip = vault / "0000000000000002" / "cutie.db"
    saved = tip.read_bytes()
    reject([*command, str(tip)])
    assert tip.read_bytes() != saved
    tip.write_bytes(saved)
    for ledger in ledgers:
        first = ledger / "00000000000000000001.json"
        previous = first.read_bytes()
        reject([*command, str(first)])
        assert first.read_bytes() != previous
        first.write_bytes(previous)
        reject([*command, str(ledger)])
        assert first.read_bytes() == previous
        assert list(ledger.with_suffix(".old").iterdir()) == [ledger.with_suffix(".old") / first.name]
    separate_verifier(root, command, raw, pin)
    print("Changed approval records and replaced ledger directories refused before publication")
    assert hashlib.sha256(db.read_bytes()).hexdigest() == original
    assert sorted(p.name for p in live.iterdir()) == ["cutie.db"]
    print(
        "Planned handoff refused late PUT, delete marker, hold, part and in-fence changes without a grant"
    )


def separate_verifier(root, command, raw, pin):
    """Simulate a pinned remote command with its own copy of the receiver archive."""
    import shlex
    from pathlib import Path

    def opt(name):
        return command[command.index(name) + 1]

    def exchange(args, message, success):
        reply = subprocess.run(args, input=message, capture_output=True, timeout=20, check=False)
        assert reply.returncode == (0 if success else 1), reply.stderr
        assert len(reply.stdout) == (64 if success else 0)
        return reply.stdout

    openssl = opt("--openssl")
    private = root / "inspector"
    subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", private], check=True)
    private.chmod(0o600)

    def public(path):
        return subprocess.check_output([openssl, "pkey", "-in", path, "-pubout", "-outform", "DER"])[
            -32:
        ].hex()

    inspector = public(private)
    copy = root / "remote-archive"
    shutil.copytree(opt("--root"), copy)
    index = command.index("--require-stopped-source")
    fence = command.index("--fence-check")
    attest = [
        *command[:2],
        "attest-source",
        "--stream",
        "site",
        "--root",
        str(copy),
        "--key-file",
        opt("--key-file"),
        "--openssl",
        openssl,
        "--signing-key",
        str(private),
        "--generation",
        "2",
        "--sha256",
        pin,
        *command[command.index("--require-drill") : fence],
    ]
    expected = {
        "protocol": "cutie-stopped-source-v1",
        "stream": "site",
        "nonce": secrets.token_hex(32),
        "snapshot_generation": 2,
        "snapshot_sha256": pin,
        "grant_sha256": hashlib.sha256(raw).hexdigest(),
    }

    def packet(**options):
        return (
            json.dumps(dict(expected, **options), sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()

    exchange(attest, raw, False)
    for data in (
        packet(stream="other"),
        packet(snapshot_generation=1),
        packet(snapshot_sha256="0" * 64),
        packet(nonce="0" * 64),
        packet(protocol="cutie-promotion-v1"),
        packet() + b" ",
    ):
        exchange(attest, data, False)
    signed = exchange(attest, packet(), True)
    wrong = list(attest)
    wrong[wrong.index("--require-stopped-source") + 1] = str(root / "late-hold")
    exchange(wrong, packet(), False)
    helper = root / "site-verify"
    recorded = root / "recorded-signature"
    recorded.write_bytes(signed)
    helper.write_text("#!/bin/sh\ncat >/dev/null\nexec cat " + shlex.quote(str(recorded)) + "\n")
    helper.chmod(0o700)
    delegated = [*command[:index], "--require-source-proof", str(helper), inspector, *command[fence:]]
    assert opt("--require-stopped-source") not in delegated
    for flag in ("--ledger", "--mirror"):
        path = root / ("delegated" + flag)
        shutil.copytree(opt(flag), path)
        delegated[delegated.index(flag) + 1] = str(path)
    exchange(delegated, raw, False)
    helper.write_text("#!/bin/sh\nexec " + shlex.join(attest) + "\n")
    for key in (public(opt("--signing-key")), secrets.token_hex(32)):
        modified = list(delegated)
        modified[modified.index(inspector)] = key
        exchange(modified, raw, False)
    # Lose a real reply and return it on the next attempt for the same writer request.
    helper.write_text("#!/bin/sh\n" + shlex.join(attest) + " >" + shlex.quote(str(recorded)) + "\nexit 9\n")
    exchange(delegated, raw, False)
    assert len(recorded.read_bytes()) == 64 and recorded.read_bytes() != signed
    helper.write_text("#!/bin/sh\ncat >/dev/null\nexec cat " + shlex.quote(str(recorded)) + "\n")
    exchange(delegated, raw, False)
    helper.write_text("#!/bin/sh\nexec " + shlex.join(attest) + "\n")
    dest = root / "receipts"
    dest.mkdir(mode=0o700)
    receipt = dest / "source.json"
    i = delegated.index("--fence-check")
    delegated[i:i] = ["--save-source-receipt", str(receipt)]
    receipt.write_bytes(b"existing receipt")
    exchange(delegated, raw, False)
    assert receipt.read_bytes() == b"existing receipt"
    receipt.unlink()
    proof = exchange(delegated, raw, True)
    assert proof != signed
    exchange(delegated, raw, False)
    for flag in ("--ledger", "--mirror"):
        file = Path(delegated[delegated.index(flag) + 1]) / "00000000000000000002.json"
        assert json.loads(file.read_bytes())["proof"] == proof.hex()
    witness = public(opt("--signing-key"))
    private.unlink()
    ledger, mirror = [Path(delegated[delegated.index(f) + 1]) for f in ("--ledger", "--mirror")]
    head = hashlib.sha256((ledger / "00000000000000000002.json").read_bytes()).hexdigest()
    audit = [
        *command[:2],
        "verify",
        "--ledger",
        ledger,
        "--mirror",
        mirror,
        "--public-key-hex",
        witness,
        "--ledger-sha256",
        head,
        "--openssl",
        openssl,
        "--source-receipt",
        receipt,
        inspector,
    ]
    stored = receipt.read_bytes()
    assert proof.hex().encode() not in stored

    def check(saved, valid):
        result = subprocess.run(
            [*audit, hashlib.sha256(saved).hexdigest()], check=False, capture_output=True, timeout=10
        )
        if valid:
            assert (
                result.returncode == 0
                and json.loads(result.stdout)["source_grant_sha256"] == expected["grant_sha256"]
            )
        else:
            assert result.returncode == 1 and not result.stdout

    check(stored, True)
    receipt.write_bytes(stored.replace(b'"snapshot_generation":2', b'"snapshot_generation":3'))
    check(stored, False)
    check(receipt.read_bytes(), False)
    receipt.write_bytes(stored)
    audit[audit.index(ledger)] = root / "ledger"
    audit[audit.index(mirror)] = root / "mirror"
    audit[audit.index(head)] = opt("--prior-sha256")
    check(stored, False)
    print("Pinned source receipt verified without inspector key, tamper and unrelated ledger refused")
    print(
        "Independent source signature passed, stale nonce, lost reply, key reuse and foreign grants refused"
    )
