"""One-shot promotion of a disconnected test container using a host-only witness."""

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*command, data=None):
    return subprocess.check_output(command, input=data, timeout=30)


def drill(docker, image, flags, credentials, env, cleanup, install, old, standby, payload, pin):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        openssl = shutil.which("openssl")
        ledger, signing, transport = root / "ledger", root / "signing", root / "transport"
        run(openssl, "genpkey", "-algorithm", "Ed25519", "-out", signing)
        signing.chmod(0o600)
        authority = [sys.executable, "tools/promotion_authority.py"]
        common = [
            "--ledger",
            ledger,
            "--mirror",
            root / "mirror",
            "--openssl",
            openssl,
            "--stream",
            "drill",
            "--signing-key",
            signing,
        ]
        initial = json.loads(run(*authority, "init", *common, "--writer", "one", "--writer-generation", "1"))
        # The encrypted transfer was already restored and checked by the Linux image.
        # Build the witness's isolated copy from an authenticated full transfer.
        vault = root / "vault"
        vault.mkdir(mode=0o700)
        (vault / ".lock").touch(mode=0o600)
        generation = vault / "0000000000000001"
        generation.mkdir(mode=0o700)
        db = generation / "cutie.db"
        for path, content in [(db, payload), (transport, secrets.token_bytes(32))]:
            path.write_bytes(content)
            path.chmod(0o600)
        scratch = root / "plan"
        scratch.mkdir(mode=0o700)
        estimate = json.loads(run(*authority, "plan-source", "--source", generation,
                                  "--scratch", scratch, "--reserve-mib", "1"))
        assert estimate["source_bytes"] == len(payload) and estimate["wal_bytes"] == 0
        assert estimate["sufficient"] and not list(scratch.iterdir())
        packet = run(
            sys.executable,
            "tools/standby.py",
            "--key-file",
            transport,
            "--stream",
            "drill",
            "send",
            db,
            "--generation",
            "1",
            "--sha256",
            pin,
        )
        assert packet.endswith(payload)
        manifest = generation / "cutie.snapshot"
        manifest.write_bytes(packet[: -len(payload)])
        manifest.chmod(0o600)

        # No signing credentials, host mounts, Docker socket or transfer key in the candidate.
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-keyout",
                root / "private",
                "-out",
                root / "cert",
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        for name in ("cert", "private"):
            install(standby, name, (root / name).read_bytes())
        bridge = """umask 077
test -z "${CUTIE_SECRET_KEY:-}"
cat > /data/pending
mv /data/pending /data/request
while ! test -f /data/approved; do sleep .1; done
cat /data/approved"""
        promotion = dict(
            command=["/bin/bash", "-ec", bridge],
            public_key_hex=initial["public"],
            previous_writer="one",
            stream="drill",
            snapshot_generation=1,
            snapshot_sha256=pin,
            timeout_seconds=45,
        )
        guard = dict(
            directory="/data/guard",
            data_directory="/data/recovered",
            writer="two",
            generation=2,
            promotion=promotion,
        )
        config = dict(
            certificate="/data/cert",
            private_key="/data/private",
            db_key_file="/data/dr",
            users=[],
            protected_buckets=[],
            hybrid_only=True,
            writer_guard=guard,
        )
        install(standby, "promotion.json", json.dumps(config).encode())
        mount = ["-v", f"{standby}:/data"]
        docker(
            "run",
            "--rm",
            *flags,
            *mount,
            "--entrypoint",
            "/bin/bash",
            image,
            "-ec",
            "mkdir -m700 /data/guard",
        )
        install(standby, "guard/writer.json", b'{"writer":"two","generation":2}')
        cid = (
            docker(
                "run",
                "-d",
                *flags,
                *credentials,
                *mount,
                "-e",
                "CUTIE_DATA=/data/recovered",
                "-e",
                "CUTIE_SECURITY_FILE=/data/promotion.json",
                image,
                env=env,
            )
            .decode()
            .strip()
        )
        cleanup.callback(docker, "rm", "-f", cid)
        request = docker(
            "exec",
            cid,
            "/bin/bash",
            "-ec",
            "until test -f /data/request; do sleep .1; done; "
            "if (echo >/dev/tcp/127.0.0.1/9000) 2>/dev/null; then exit 1; fi; cat /data/request",
        )
        # Test-only stand-in for the operator's external isolation check.
        source = json.loads(docker("inspect", old))[0]
        assert not source["State"]["Running"] and source["HostConfig"]["RestartPolicy"]["Name"] == "no"
        receipt = hashlib.sha256(request).hexdigest()
        probe = (
            "import hashlib,sys; h=hashlib.sha256(sys.stdin.buffer.read()).hexdigest();"
            "sys.exit(1) if h!=sys.argv[1] else print('FENCED',h)"
        )
        issue = [
            *authority,
            "authorize",
            *common,
            "--writer",
            "two",
            "--writer-generation",
            "2",
            "--prior-sha256",
            initial["ledger_sha256"],
            "--generation",
            "1",
            "--sha256",
            pin,
            "--root",
            vault,
            "--key-file",
            transport,
            "--fence-check",
            sys.executable,
            "-c",
            probe,
            receipt,
        ]
        # An unexpected partial transfer appeared while waiting for the fence.
        pending = vault / ".incoming-resume"
        interrupted = [*issue[:-2],
                       "from pathlib import Path; import sys; Path(sys.argv[2]).mkdir();" + probe,
                       receipt, str(pending)]
        refused = subprocess.run(interrupted, input=request, capture_output=True, timeout=20, check=False)
        assert refused.returncode == 1 and not refused.stdout
        pending.rmdir()
        assert json.loads(run(*authority, "status", "--ledger", ledger)) == initial
        print("Offline scratch estimate and post-fence incomplete transfer refusal passed")
        proof = run(*issue, data=request)
        docker(
            "exec",
            "-i",
            cid,
            "/bin/bash",
            "-ec",
            "umask 077; cat >/data/reply; mv /data/reply /data/approved; "
            "until (echo >/dev/tcp/127.0.0.1/9000) 2>/dev/null; do sleep .1; done",
            data=proof,
        )
        docker("stop", cid)
        status = json.loads(run(*authority, "status", "--ledger", ledger))
        assert status["writer"] == "two" and status["snapshot_sha256"] == pin
        run(
            *authority,
            "verify",
            "--ledger",
            ledger,
            "--openssl",
            openssl,
            "--public-key-hex",
            initial["public"],
            "--mirror",
            root / "mirror",
            "--ledger-sha256",
            status["ledger_sha256"],
        )
        print("Isolated Linux writer stayed closed until host signature, public receipt verified")
