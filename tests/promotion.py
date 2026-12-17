"""Cold handoff on isolated stores with a cooperative test fence, never production hardware."""

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch


def run(args, **kwargs):
    return subprocess.check_output(args, timeout=25, **kwargs)


py = sys.executable
guard_tool = [py, str(Path("tools/writer_guard.py").resolve())]
if __name__ == "__main__" and sys.argv[1:]:
    request = sys.stdin.buffer.read()
    assert not os.getenv("CUTIE_SECRET_KEY")
    if sys.argv[1] == "lose":
        assert len(run(sys.argv[2:], input=request)) == 64
        sys.exit(9)
    if sys.argv[1] == "record":
        proof = run(sys.argv[3:], input=request)
        Path(sys.argv[2]).write_bytes(proof)
        sys.stdout.buffer.write(proof)
    else:
        # Local test double only. A real site must independently fence all prior hosts.
        assert sys.argv[1] == "probe"
        assert json.loads(run([*guard_tool, sys.argv[2], "check"])) == dict(
            writer="isolated", generation=int(sys.argv[3])
        )
        if len(sys.argv) == 5:
            target = Path(sys.argv[4])
            if target.is_dir():
                moved = target.with_suffix(".old")
                target.rename(moved)
                shutil.copytree(moved, target)
            else:
                target.write_bytes(b"proof removed during fencing")
        print("FENCED", hashlib.sha256(request).hexdigest())
    sys.exit(0)

import boto3
from botocore.exceptions import ClientError
from sealed_parts import setup
from sealed_version import call

from recovery import release, secret, server


def guard(path, database, writer, generation):
    return dict(directory=str(path), data_directory=str(database), writer=writer, generation=generation)


def configure(folder, template, grant):
    folder.mkdir(exist_ok=True)
    shutil.copyfile(template / "cert", folder / "cert")
    config = json.loads((template / "profile.json").read_text())
    config["writer_guard"] = grant
    (folder / "profile.json").write_text(json.dumps(config))


def refuse(database, security, executable=release):
    env = dict(
        os.environ,
        CUTIE_BIND="127.0.0.1:0",
        CUTIE_ACCESS_KEY="test",
        CUTIE_SECRET_KEY=secret,
        CUTIE_DATA=str(database),
        CUTIE_SECURITY_FILE=str(security / "profile.json"),
    )
    result = subprocess.run([executable], env=env, capture_output=True, check=False, timeout=10)
    assert result.returncode and b"HTTPS " not in result.stdout, result
    return result.stderr


def main(root):
    os.environ["CUTIE_SEAL_BODIES"] = "1"
    openssl = shutil.which("openssl")
    signing = root / "signing"
    run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", signing])
    signing.chmod(0o600)
    ledger = root / "ledger"
    authority = [py, str(Path("tools/promotion_authority.py").resolve())]
    mirror = root / "mirror"
    common = [
        "--mirror",
        str(mirror),
        "--ledger",
        str(ledger),
        "--stream",
        "site",
        "--openssl",
        openssl,
        "--signing-key",
        str(signing),
    ]
    initial = json.loads(
        run([*authority, "init", *common, "--writer", "primary", "--writer-generation", "1"])
    )

    def status():
        return json.loads(run([*authority, "status", "--ledger", ledger]))

    live, vault = root / "live", root / "vault"
    src, backup = setup(root / "source"), setup(root / "backup")
    passwords = {name: secrets.token_hex(32) for name in ("ayano", "risa")}
    rotated = setup(root / "new-key")
    for config in (src, backup, rotated):
        profile = config.parent / "profile.json"
        contents = json.loads(profile.read_bytes())
        for user, password in passwords.items():
            file = config.parent / user
            file.write_text(password)
            contents["users"].append(
                dict(name=user, access_key=user, secret_file=str(file), role="writer", buckets=["records"])
            )
        profile.write_text(json.dumps(contents))

    def writer(admin, folder, name):
        return closing(
            boto3.client(
                "s3",
                endpoint_url=admin.meta.endpoint_url,
                region_name="us-east-1",
                verify=str(folder / "cert"),
                aws_access_key_id=name,
                aws_secret_access_key=passwords[name],
            )
        )

    source_lock = root / "primary-lock"
    run([*guard_tool, source_lock, "init", "primary"])
    source_profile = root / "locked"
    configure(source_profile, src.parent, guard(source_lock, live, "primary", 1))
    vault.mkdir(mode=0o700)
    key = root / "transport"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    transfer = [py, "tools/standby.py", "--stream", "site", "--key-file", key]
    helper = [py, str(Path(__file__).resolve())]
    probe = [*helper, "probe", str(source_lock), "2"]
    evidence = [py, "tools/recovery_drill.py", *transfer[2:]]
    capture, tested = root / "capture.json", root / "restore.json"
    digests = []
    files = []

    def export(data, config, target=backup):
        number = str(len(files) + 1)
        dest = root / ("snapshot" + number)
        parent = [files[-1], digests[-1]] if files and target == backup else []
        mode = "--snapshot" if target == backup else "--rotate-key"
        db = dest / "cutie.db"
        delta = ["--previous", digests[-1]] if files else []
        if parent:
            delta.extend(["--base", files[-1]])
        if number == "2":
            capture.write_bytes(
                run(
                    [
                        *evidence,
                        "capture",
                        "--binary",
                        release,
                        "--source",
                        data / "cutie.db",
                        "--source-profile",
                        config,
                        "--dest",
                        dest,
                        "--generation",
                        number,
                        *delta,
                    ],
                    env=dict(os.environ, CUTIE_SECURITY_FILE=str(target)),
                )
            )
            capture.chmod(0o600)
            digest = json.loads(capture.read_bytes())["snapshot_sha256"]
        else:
            digest = call(dest, target, mode, data / "cutie.db", config, *parent)["snapshot_sha256"]
        packet = run([*transfer, "send", db, "--generation", number, "--sha256", digest, *delta])
        run(
            [*transfer, "receive", "--root", vault, "--binary", release, "--max-bytes", str(2**26)],
            input=packet,
            env=dict(os.environ, CUTIE_SECURITY_FILE=str(target)),
        )
        if number == "2":
            tested.write_bytes(
                run(
                    [
                        *evidence,
                        "drill",
                        "--binary",
                        release,
                        "--root",
                        vault,
                        "--dest",
                        root / "trial",
                        "--capture-file",
                        capture,
                        "--generation",
                        number,
                        "--sha256",
                        digest,
                    ],
                    env=dict(os.environ, CUTIE_SECURITY_FILE=str(target)),
                )
            )
            tested.chmod(0o600)
        files.append(db)
        digests.append(digest)

    scratch = root / "scratch"
    scratch.mkdir(mode=0o700)
    planned = ["--require-stopped-source", str(live), str(src), str(backup), str(release), str(scratch), "1"]

    def promotion(number, writer="standby", epoch=2, previous="primary", fence=probe):
        pin = digests[number - 1]
        command = [
            *authority,
            "authorize",
            *common,
            "--prior-sha256",
            status()["ledger_sha256"],
            "--root",
            str(vault),
            "--key-file",
            str(key),
            "--generation",
            str(number),
            "--sha256",
            pin,
            "--writer",
            writer,
            "--writer-generation",
            str(epoch),
            *(["--require-drill", str(capture), str(tested), "900", "600", "60"] if number == 2 else []),
            *(planned if number == 2 else []),
            "--fence-check",
            *fence,
        ]
        return dict(
            command=command,
            stream="site",
            previous_writer=previous,
            snapshot_generation=number,
            snapshot_sha256=pin,
            public_key_hex=initial["public"],
            timeout_seconds=8,
        )

    def candidate(label, number):
        data, lock = root / label, root / (label + "-guard")
        call(data, backup, "--restore-snapshot", files[number - 1], digests[number - 1])
        run([*guard_tool, lock, "init", "primary"])
        run([*guard_tool, lock, "transfer", "primary", "1", "standby"])
        grant = guard(lock, data, "standby", 2)
        grant["promotion"] = promotion(number)
        folder = root / (label + "-profile")
        configure(folder, backup.parent, grant)
        return data, folder, grant

    obj = dict(Bucket="records", Key="held")
    pending = dict(Bucket="records", Key="inbox/pending")
    statement = dict(
        Effect="Deny",
        Principal="*",
        Action="s3:PutObject",
        Resource="arn:aws:s3:::records/inbox/*",
        Condition={"Null": {"s3:x-amz-server-side-encryption": "true"}},
    )
    policy = json.dumps(dict(Version="2012-10-17", Statement=[statement]))
    previous = os.getenv("CUTIE_PRE_PROMOTION_BIN")
    with (
        patch("recovery.release", previous or release),
        server(live, security=src.parent, error_log=subprocess.DEVNULL) as (client, _),
    ):
        client.create_bucket(Bucket="records", ObjectLockEnabledForBucket=True)
    live.chmod(0o700)
    with server(live, security=source_profile, error_log=subprocess.DEVNULL) as (client, _):
        held = client.put_object(**obj, Body=b"retained", ServerSideEncryption="AES256")["VersionId"]
        client.put_object_legal_hold(**obj, VersionId=held, LegalHold={"Status": "ON"})
        export(live, src)
        client.put_object(**obj, Body=b"new")
        client.put_bucket_policy(Bucket="records", Policy=policy)
        with writer(client, source_profile, "ayano") as owner:
            upload = owner.create_multipart_upload(**pending, ServerSideEncryption="AES256")
            session = dict(**pending, UploadId=upload["UploadId"])
            part = owner.upload_part(**session, PartNumber=1, Body=b"pending")
        export(live, src)
        data, folder, grant = candidate("one", 2)
        assert b"refused or unavailable" in refuse(data, folder)
        with server(
            files[-1].parent, security=folder, snapshot=digests[-1], error_log=subprocess.DEVNULL
        ) as (reader, _):
            assert reader.get_object(**obj)["Body"].read() == b"new"
            try:
                reader.put_object(**obj, Body=b"blocked")
            except ClientError as error:
                assert error.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("read-only copy accepted a write")
    assert b"refused or unavailable" in refuse(data, folder)
    run([*guard_tool, source_lock, "transfer", "primary", "1", "isolated"])
    assert b"writer not authorized" in refuse(live, source_profile)
    stale, old, _ = candidate("old", 1)
    assert b"refused or unavailable" in refuse(stale, old)
    if previous:
        assert b"promotion" in refuse(data, folder, previous)
    original_key = (backup.parent / "key").read_bytes()
    (backup.parent / "key").write_bytes(os.urandom(32))
    assert b"promotion authority" not in refuse(data, folder)
    (backup.parent / "key").write_bytes(original_key)
    side = data / "cutie.db-wal"
    side.touch()
    assert b"cold restore" in refuse(data, folder)
    side.unlink()
    original = grant["promotion"]
    command = original["command"]
    from planned_handoff import exercise_source

    exercise_source(root, command, live, src, scratch, vault, digests[-1], obj, held, session)
    assert status() == initial
    for change in (
        None,
        dict(stream="other"),
        dict(snapshot_generation=1),
        dict(snapshot_sha256=digests[0]),
        dict(previous_writer="other"),
        dict(timeout_seconds=0),
        dict(command=["relative"]),
        dict(command=[py, "-c", "import time;time.sleep(5)"], timeout_seconds=1),
        dict(command=[py, "-c", "import sys; print('x'*63);sys.exit(1)"]),
        dict(command=[py, "-c", "print('x'*63)"]),
        dict(command=[py, "-c", "print('x'*64)"]),
        dict(command=[*command[: -len(probe)], py, "-c", "print('FENCED')"]),
        dict(command=[*command[: -len(probe)], py, "-c", "exit(1)"]),
    ):
        modified = dict(original, **change) if change is not None else None
        configure(folder, backup.parent, dict(grant, promotion=modified))
        refuse(data, folder)
    configure(folder, backup.parent, grant)
    partial = vault / ".incoming-resume"
    partial.mkdir(mode=0o700)
    assert b"refused or unavailable" in refuse(data, folder)
    assert status() == initial
    partial.rmdir()
    evidence_bytes = tested.read_bytes()
    configure(folder, backup.parent, dict(grant, promotion=dict(original, command=[*command, str(tested)])))
    assert b"refused or unavailable" in refuse(data, folder)
    assert tested.read_bytes() == b"proof removed during fencing"
    assert status() == initial
    configure(folder, backup.parent, grant)
    tested.write_bytes(capture.read_bytes())
    assert b"refused or unavailable" in refuse(data, folder)
    tested.write_bytes(evidence_bytes)
    stale_command = list(command)
    stale_command[stale_command.index("--require-drill") + 3] = "1"
    assert json.loads(evidence_bytes)["started_ns"] > 0
    time.sleep(1.05)
    configure(folder, backup.parent, dict(grant, promotion=dict(original, command=stale_command)))
    assert b"refused or unavailable" in refuse(data, folder)
    configure(folder, backup.parent, grant)
    assert status() == initial
    print("Stale and swapped restore proofs blocked promotion without advancing the ledgers")
    first = vault / "0000000000000001" / "cutie.db"
    saved = first.read_bytes()
    first.write_bytes(bytes(len(saved)))
    assert b"refused or unavailable" in refuse(data, folder)
    first.write_bytes(saved)
    signing.chmod(0o644)
    assert b"refused or unavailable" in refuse(data, folder)
    signing.chmod(0o600)
    from witness_faults import exercise

    exercise(root, command, initial["public"], digests[-1])
    assert status() == initial
    assert hashlib.sha256((data / "cutie.db").read_bytes()).hexdigest() == digests[-1]

    def attempt(pair):
        path, security = pair
        try:
            with (
                (security / "log").open("wb") as log,
                server(path, security=security, error_log=log) as (s3, _),
            ):
                assert s3.get_object(**obj)["Body"].read() == b"new"
                version = dict(**obj, VersionId=held)
                assert s3.get_object(**version)["Body"].read() == b"retained"
                assert s3.head_object(**version)["ServerSideEncryption"] == "AES256"
                try:
                    s3.delete_object(**version)
                except ClientError as error:
                    assert error.response["Error"]["Code"] == "AccessDenied"
                else:
                    raise AssertionError("lost legal hold")
                with writer(s3, security, "risa") as other_writer:
                    for op, params in [
                        (other_writer.abort_multipart_upload, session),
                        (other_writer.get_part, dict(session, PartNumber=1)),
                        (other_writer.put_object, dict(pending, Body=b"unprotected")),
                    ]:
                        try:
                            op(**params)
                        except ClientError as error:
                            assert error.response["Error"]["Code"] == (
                                "NoSuchUpload"
                                if op == other_writer.abort_multipart_upload
                                else "AccessDenied"
                            ), error
                        else:
                            raise AssertionError(op.__name__)
                assert s3.get_part(**session, PartNumber=1)["Body"].read() == b"pending"
                with writer(s3, security, "ayano") as owner:
                    # Versioned GetPart is restricted to the administrator.
                    try:
                        owner.get_part(**session, PartNumber=1)
                    except ClientError as error:
                        assert error.response["Error"]["Code"] == "AccessDenied"
                    else:
                        raise AssertionError("versioned part disclosure")
                    assert owner.list_parts(**session)["Parts"][0]["ETag"] == part["ETag"]
                    owner.complete_multipart_upload(
                        **session, MultipartUpload={"Parts": [dict(PartNumber=1, ETag=part["ETag"])]}
                    )
                result = s3.get_object(**pending)
                assert result["Body"].read() == b"pending" and result["ServerSideEncryption"] == "AES256"
                return True
        except RuntimeError:
            assert b"refused or unavailable" in (security / "log").read_bytes(), (
                security / "log"
            ).read_bytes()
            return False

    other, second, grant2 = candidate("two", 2)
    proof = root / "proof"
    for config, target in [(grant, folder), (grant2, second)]:
        config["promotion"]["command"] = [*helper, "record", str(proof), *command]
        configure(target, backup.parent, config)
    pairs = [(data, folder), (other, second)]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(attempt, pairs))
    assert sorted(results) == [False, True], results
    audit_lines = (pairs[results.index(True)][1] / "log").read_text()
    assert not any(password in audit_lines for password in passwords.values())
    denied = {
        json.loads(line)["request"]["operation"]
        for line in audit_lines.splitlines()
        if line.startswith("{") and json.loads(line)["status"] in {403, 404}
    }
    assert {"AbortMultipartUpload", "GetPart", "PutObject", "DeleteObject"} <= denied, denied
    granted = status()
    assert granted["ledger_sha256"] != initial["ledger_sha256"]
    assert granted == dict(
        initial,
        ledger_sha256=granted["ledger_sha256"],
        writer="standby",
        generation=2,
        snapshot_generation=2,
        snapshot_sha256=digests[1],
    )
    assert b"refused or unavailable" in refuse(*pairs[results.index(False)])
    refuse(*pairs[results.index(True)])
    # An actual signature captured from the winner must fail for a fresh nonce.
    remaining, loser = pairs[results.index(False)]
    config = [grant, grant2][results.index(False)]
    config["promotion"]["command"] = [shutil.which("cat"), str(proof)]
    configure(loser, backup.parent, config)
    assert b"invalid promotion signature" in refuse(remaining, loser)

    winner, _ = pairs[results.index(True)]
    active_guard = Path([grant, grant2][results.index(True)]["directory"])
    export(winner, backup)
    returned = root / "returned"
    call(returned, backup, "--restore-snapshot", files[-1], digests[-1])
    run([*guard_tool, source_lock, "transfer", "isolated", "2", "primary"])
    new_grant = guard(source_lock, returned, "primary", 3)
    fence = [*helper, "probe", str(active_guard), "3"]
    new_grant["promotion"] = promotion(3, "primary", 3, "standby", fence)
    next_profile = root / "return-profile"
    configure(next_profile, backup.parent, new_grant)
    assert b"refused or unavailable" in refuse(returned, next_profile)
    run([*guard_tool, active_guard, "transfer", "standby", "2", "isolated"])
    receipt = ledger / "00000000000000000002.json"
    saved = receipt.read_bytes()
    assert hashlib.sha256(saved).hexdigest() == granted["ledger_sha256"]
    assert bytes.fromhex(json.loads(saved)["proof"]) == proof.read_bytes()
    receipt.write_bytes(saved.replace(b'"proof": "', b'"proof": "aa'))
    assert b"refused or unavailable" in refuse(returned, next_profile)
    receipt.write_bytes(saved)
    assert status() == granted
    with server(returned, security=next_profile, error_log=subprocess.DEVNULL) as (s3, process):
        assert s3.get_object(**pending)["Body"].read() == b"pending"
        assert s3.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"] == "ON"
        s3.put_object(**obj, Body=b"returned")
        assert s3.get_object(**obj)["Body"].read() == b"returned"
        process.kill()
        process.wait(timeout=10)
    assert b"promotion" in refuse(returned, next_profile)
    final = status()
    assert final["ledger_sha256"] != granted["ledger_sha256"]
    assert final == dict(
        initial,
        ledger_sha256=final["ledger_sha256"],
        writer="primary",
        generation=3,
        snapshot_generation=3,
        snapshot_sha256=digests[-1],
    )
    audit = [
        *authority,
        "verify",
        "--ledger",
        ledger,
        "--openssl",
        openssl,
        "--public-key-hex",
        initial["public"],
        "--ledger-sha256",
    ]
    # Capture the committed write after process loss, then lose a real approval response.
    export(returned, backup)
    with server(
        files[-1].parent, security=next_profile, error_log=subprocess.DEVNULL, snapshot=digests[-1]
    ) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == b"returned"
        assert s3.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"] == "ON"
    run([*guard_tool, source_lock, "transfer", "primary", "3", "isolated"])
    run([*guard_tool, active_guard, "transfer", "isolated", "3", "standby"])
    retry = root / "retry"
    call(retry, backup, "--restore-snapshot", files[-1], digests[-1])
    retry_profile = root / "retry-profile"
    retry_grant = guard(active_guard, retry, "standby", 4)
    offer = promotion(4, epoch=4, fence=[*helper, "probe", str(source_lock), "4"])
    retry_grant["promotion"] = dict(offer, command=[*helper, "lose", *offer["command"]])
    configure(retry_profile, backup.parent, retry_grant)
    assert b"refused or unavailable" in refuse(retry, retry_profile)
    consumed = status()
    assert consumed["generation"] == 4 and consumed["snapshot_sha256"] == digests[-1]
    retry_grant["promotion"] = offer
    configure(retry_profile, backup.parent, retry_grant)
    assert b"refused or unavailable" in refuse(retry, retry_profile)
    assert hashlib.sha256((retry / "cutie.db").read_bytes()).hexdigest() == digests[-1]
    assert status() == consumed
    print("Crash after acknowledged write preserved version and hold. Lost reply consumed the epoch.")
    # A consumed approval may have escaped. Isolate the candidate before
    # authorizing a different writer from an independently reconciled full copy.
    run([*guard_tool, active_guard, "transfer", "standby", "4", "isolated"])
    run([*guard_tool, source_lock, "transfer", "isolated", "4", "primary"])
    export(retry, backup, target=rotated)
    recovered = root / "recovered"
    call(recovered, rotated, "--restore-snapshot", files[-1], digests[-1])
    call(recovered, backup, "--check-all", fail=True)
    recovered_guard = guard(source_lock, recovered, "primary", 5)
    recovered_guard["promotion"] = promotion(
        5, "primary", 5, "standby", [*helper, "probe", str(active_guard), "5"]
    )
    recovered_profile = root / "recovered-profile"
    configure(recovered_profile, rotated.parent, recovered_guard)
    with server(recovered, security=recovered_profile, error_log=subprocess.DEVNULL) as (s3, _):
        assert s3.get_object(**obj)["Body"].read() == b"returned"
        assert s3.get_object(**pending)["Body"].read() == b"pending"
        assert s3.get_object_legal_hold(**obj, VersionId=held)["LegalHold"]["Status"] == "ON"
        with writer(s3, recovered_profile, "ayano") as owner:
            owner.put_object(**pending, Body=b"resumed", ServerSideEncryption="AES256")
            assert owner.get_object(**pending)["Body"].read() == b"resumed"
    resumed = status()
    assert resumed["generation"] == 5 and resumed["snapshot_sha256"] == digests[-1]
    print("Fenced the unconfirmed writer, verified a rekeyed full copy and resumed at epoch five")
    assert json.loads(run([*audit, resumed["ledger_sha256"], "--mirror", mirror])) == resumed
    signing.unlink()
    assert json.loads(run([*audit, resumed["ledger_sha256"]])) == resumed
    (ledger / "00000000000000000005.json").unlink()
    assert subprocess.run(
        [*audit, resumed["ledger_sha256"]], capture_output=True, check=False, timeout=5
    ).returncode
    assert json.loads(run([*audit, consumed["ledger_sha256"]])) == consumed
    (ledger / "00000000000000000004.json").unlink()
    assert subprocess.run(
        [*audit, consumed["ledger_sha256"]], capture_output=True, check=False, timeout=5
    ).returncode
    assert json.loads(run([*audit, final["ledger_sha256"]])) == final
    last = ledger / "00000000000000000003.json"
    raw = last.read_bytes()
    last.unlink()
    assert subprocess.run(
        [*audit, final["ledger_sha256"]], capture_output=True, check=False, timeout=5
    ).returncode
    assert json.loads(run([*audit, granted["ledger_sha256"]])) == granted
    # Even if a forged file hash is supplied, the public signature still has to match.
    fake = raw.replace(json.loads(raw)["proof"].encode(), b"0" * 128)
    last.write_bytes(fake)
    last.chmod(0o600)
    assert subprocess.run(
        [*audit, hashlib.sha256(fake).hexdigest()], capture_output=True, check=False, timeout=5
    ).returncode
    print("Public receipt verification passed without signing key, rollback and forged grant denied")
    print(
        "Cold handoff and return passed: full/delta, blocked primary, stale tip, tamper, one of two grants, replay, WORM and AES256 resume"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp).resolve())
