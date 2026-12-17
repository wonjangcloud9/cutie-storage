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
    separate_verifier(root, command, raw, pin, profile)
    print("Changed approval records and replaced ledger directories refused before publication")
    assert hashlib.sha256(db.read_bytes()).hexdigest() == original
    assert sorted(p.name for p in live.iterdir()) == ["cutie.db"]
    print(
        "Planned handoff refused late PUT, delete marker, hold, part and in-fence changes without a grant"
    )


def retained_evidence(root, profile, sources):
    """Recover exact historical versions of both ledgers and inspector receipts over HTTPS."""
    from botocore.exceptions import ClientError

    database = root / "independent-vault"
    database.mkdir(mode=0o700)
    restored = root / "restored-evidence"
    restored.mkdir(mode=0o700)
    bucket = "records"
    versions = {}
    with server(database, security=profile.parent, error_log=subprocess.DEVNULL) as (client, _):
        client.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
        for label, directory in sources.items():
            (restored / label).mkdir(mode=0o700)
            for path in directory.iterdir():
                key = label + "/" + path.name
                ref = dict(Bucket=bucket, Key=key)
                saved = client.put_object(
                    **ref,
                    Body=path.read_bytes(),
                    ServerSideEncryption="AES256",
                    ObjectLockLegalHoldStatus="ON",
                )
                versions[key] = saved["VersionId"]
                client.put_object(**ref, Body=b"wrong latest", ServerSideEncryption="AES256")
                assert client.delete_object(**ref)["DeleteMarker"]
    with server(database, security=profile.parent, error_log=subprocess.DEVNULL) as (client, _):
        for key, version in versions.items():
            ref = dict(Bucket=bucket, Key=key, VersionId=version)
            try:
                client.delete_object(**ref)
            except ClientError as error:
                assert error.response["Error"]["Code"] == "AccessDenied"
            else:
                raise AssertionError("held evidence deleted")
            item = client.get_object(**ref)
            assert item["VersionId"] == version and item["ServerSideEncryption"] == "AES256"
            assert client.get_object_legal_hold(**ref)["LegalHold"]["Status"] == "ON"
            path = restored / key
            path.write_bytes(item["Body"].read())
            path.chmod(0o600)
    assert len(versions) == 8
    return restored


def check_auditor(client, profile, credentials, target, version):
    from contextlib import closing

    import boto3
    from botocore.exceptions import ClientError

    with closing(
        boto3.client(
            "s3",
            endpoint_url=client.meta.endpoint_url,
            verify=str(profile.parent / "cert"),
            region_name="us-east-1",
            aws_access_key_id=credentials["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=credentials["AWS_SECRET_ACCESS_KEY"],
        )
    ) as user:
        ref = dict(target, VersionId=version)
        for call, options in (
            (user.list_object_versions, {"Bucket": target["Bucket"]}),
            (user.get_object, target),
            (user.get_object_legal_hold, target),
            (user.get_object_retention, target),
            (user.get_object_retention, dict(ref, VersionId="null")),
            (user.get_object_retention, dict(ref, Key="receipts/source.json")),
            (user.get_object_retention, dict(ref, Bucket="no-lock")),
            (user.get_object, dict(ref, Bucket="no-lock")),
            (user.get_object, dict(ref, Key="receipts/source.json")),
            (user.get_object_legal_hold, dict(ref, Key="cutie-evidence/v1/invalid.json")),
            (user.get_object, dict(ref, VersionId="null")),
            (user.put_object, dict(target, Body=b"forbidden")),
            (user.delete_object, ref),
            (user.put_object_legal_hold, dict(ref, LegalHold={"Status": "OFF"})),
        ):
            try:
                call(**options)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "AccessDenied", exc.response["Error"]["Code"]
            else:
                raise AssertionError(call.__name__)


def check_publisher(client, profile, credentials, bucket):
    import base64
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing

    import boto3
    from botocore.exceptions import ClientError

    body = secrets.token_bytes(96)
    sha = hashlib.sha256(body)
    key = f"cutie-evidence/v1/{sha.hexdigest()}.json"
    ref = {"Bucket": bucket, "Key": key}
    params = dict(
        ref,
        Body=body,
        ChecksumSHA256=base64.b64encode(sha.digest()).decode(),
        ObjectLockLegalHoldStatus="ON",
        ServerSideEncryption="AES256",
        IfNoneMatch="*",
    )

    def attempt(call, **options):
        try:
            return call(**options)
        except ClientError as error:
            return error.response["Error"]["Code"]

    with closing(
        boto3.client(
            "s3",
            endpoint_url=client.meta.endpoint_url,
            verify=str(profile.parent / "cert"),
            region_name="us-east-1",
            aws_access_key_id=credentials["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=credentials["AWS_SECRET_ACCESS_KEY"],
        )
    ) as user:
        for field in ("ChecksumSHA256", "ServerSideEncryption", "IfNoneMatch", "ObjectLockLegalHoldStatus"):
            stripped = params.copy()
            del stripped[field]
            assert attempt(user.put_object, **stripped) == "AccessDenied", field
        for changes in (
            {"Key": "other"},
            {"Bucket": "no-lock"},
            {"ObjectLockLegalHoldStatus": "OFF"},
            {"Metadata": {"label": "untrusted"}},
            {"Tagging": "label=value"},
        ):
            assert attempt(user.put_object, **dict(params, **changes)) == "AccessDenied"
        assert (
            attempt(user.put_object, **dict(params, Key=f"cutie-evidence/v1/{secrets.token_hex(32)}.json"))
            == "BadDigest"
        )
        assert attempt(user.put_object, **dict(params, Body=b"changed")) == "BadDigest"
        assert not client.list_object_versions(Bucket=bucket, Prefix=key).get("Versions")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(user.put_object, **params), range(2)))
        assert results.count("PreconditionFailed") == 1, results
        version = next(r["VersionId"] for r in results if isinstance(r, dict))
        pinned = dict(ref, VersionId=version)
        client.put_object(Bucket=bucket, Key=key + ".other", Body=b"private")
        assert client.delete_object(**ref)["DeleteMarker"]
        assert attempt(user.put_object, **params) == "PreconditionFailed"
        scoped = user.list_object_versions(Bucket=bucket, Prefix=key)
        assert [v["VersionId"] for v in scoped["Versions"]] == [version]
        assert len(scoped["DeleteMarkers"]) == 1 and not scoped["IsTruncated"]
        for call, options in (
            (user.get_object, ref),
            (user.list_object_versions, {"Bucket": bucket}),
            (user.list_object_versions, {"Bucket": bucket, "Prefix": "cutie-evidence/v1/"}),
            (user.list_object_versions, {"Bucket": bucket, "Prefix": key, "KeyMarker": "other"}),
            (user.get_object, dict(pinned, Key="other")),
            (user.delete_object, ref),
            (user.delete_object, pinned),
            (user.put_object_legal_hold, dict(pinned, LegalHold={"Status": "OFF"})),
            (user.put_object_tagging, dict(pinned, Tagging={"TagSet": [{"Key": "a", "Value": "b"}]})),
            (user.create_multipart_upload, ref),
            (user.copy_object, dict(ref, CopySource=pinned)),
        ):
            assert attempt(call, **options) == "AccessDenied", call.__name__
        assert user.get_object(**pinned)["Body"].read() == body
        assert user.get_object_legal_hold(**pinned)["LegalHold"]["Status"] == "ON"
    print(
        "Evidence publisher admitted one concurrent PUT, denied changed digest, marker reuse, broad listing and mutations"
    )


def check_evidence_limits(root, security, config, publisher):
    import base64
    import ssl
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing
    from urllib.request import Request, urlopen

    import boto3
    from botocore.exceptions import ClientError
    from sealed_version import call
    from sealed_version import profile as new_key

    from recovery import release, secret

    database = root / "limited-vault"
    profile = security / "profile.json"
    original = profile.read_bytes()
    bucket = "records"

    def configure(versions, size):
        profile.write_text(
            json.dumps(dict(config, evidence_limits=dict(max_versions=versions, max_bytes=size)))
        )

    def probe(size, ok):
        result = subprocess.run(
            [release, "--check-evidence", bucket, str(size)],
            check=False,
            env=dict(os.environ, CUTIE_DATA=str(database), CUTIE_SECURITY_FILE=str(profile)),
            capture_output=True,
            timeout=10,
        )
        assert (result.returncode == 0) == ok, result.stderr
        report = json.loads(result.stdout)
        assert report["sufficient"] == report["parallel_sufficient"] == ok
        assert report["evidence"]["within_limits"] == ok
        return report["evidence"]

    def signer(client):
        return closing(
            boto3.client(
                "s3",
                endpoint_url=client.meta.endpoint_url,
                verify=str(security / "cert"),
                region_name="us-east-1",
                aws_access_key_id=publisher["AWS_ACCESS_KEY_ID"],
                aws_secret_access_key=publisher["AWS_SECRET_ACCESS_KEY"],
            )
        )

    def put(body):
        sha = hashlib.sha256(body)
        try:
            return user.put_object(
                Bucket=bucket,
                Key=f"cutie-evidence/v1/{sha.hexdigest()}.json",
                Body=body,
                ChecksumSHA256=base64.b64encode(sha.digest()).decode(),
                ObjectLockLegalHoldStatus="ON",
                ServerSideEncryption="AES256",
                IfNoneMatch="*",
            )["VersionId"]
        except ClientError as error:
            return error.response["Error"]["Code"]

    first, second, third = (secrets.token_bytes(96) for _ in range(3))
    try:
        configure(3, 192)
        with (
            server(database, security=security, error_log=subprocess.DEVNULL) as (client, _),
            signer(client) as user,
        ):
            client.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
            ref = dict(Bucket=bucket, Key=f"cutie-evidence/v1/{hashlib.sha256(first).hexdigest()}.json")
            original_id = put(first)
            assert client.delete_object(**ref)["DeleteMarker"]
            usage = probe(96, True)
            assert usage["delete_markers"] == usage["remaining_versions"] == 1
            assert usage["remaining_bytes"] == usage["body_bytes"] == 96
            probe(97, False)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(put, (second, third)))
            assert results.count("InvalidRequest") == 1, results
            assert probe(1, False)["versions"] == 3
            assert put(first) == "PreconditionFailed"
            token = base64.b64encode(f"test:{secret}".encode()).decode()
            req = Request(
                client.meta.endpoint_url + "/_cutie/metrics", headers={"Authorization": "Basic " + token}
            )
            with urlopen(
                req, context=ssl.create_default_context(cafile=str(security / "cert")), timeout=5
            ) as response:
                assert b"cutie_evidence_limit_rejections_total 1\n" in response.read()

        # Recompute limits from a restored, independently keyed copy.
        backup_key = new_key(root / "quota-key")
        snapshot = root / "quota-snapshot"
        pin = call(snapshot, backup_key, "--snapshot", database / "cutie.db", profile)["snapshot_sha256"]
        database = root / "quota-restored"
        call(database, backup_key, "--restore-snapshot", snapshot / "cutie.db", pin)
        call(database, profile, "--check-evidence", bucket, "1", fail=True)
        config = dict(config, **json.loads(backup_key.read_bytes()))
        print("Rekeyed evidence snapshot restored and previous database key refused")

        for limits in ((3, 500), (5, 191), (4, 193)):
            configure(*limits)
            with (
                server(database, security=security, error_log=subprocess.DEVNULL) as (client, _),
                signer(client) as user,
            ):
                pinned = dict(ref, VersionId=original_id)
                assert user.get_object(**pinned)["Body"].read() == first
                assert user.get_object_legal_hold(**pinned)["LegalHold"]["Status"] == "ON"
                allowed = limits == (4, 193)
                assert probe(1, allowed)["body_bytes"] == 192
                result = put(b"x")
                if allowed:
                    assert probe(1, False)["body_bytes"] == 193
                else:
                    assert result == "InvalidRequest"
        invalid_rates = [
            dict(max_versions=1, max_bytes=1, puts_per_minute=v) for v in (0, None, -1, 1.5, 2**32)
        ]
        for invalid in (
            None,
            {},
            {"max_versions": 0, "max_bytes": 2},
            {"max_versions": 1, "max_bytes": 0},
            *invalid_rates,
            *(dict(max_versions=1, max_bytes=1, max_retention_days=v) for v in (0, None, -1, 1.5, 65536)),
        ):
            profile.write_text(json.dumps(dict(config, evidence_limits=invalid)))
            result = subprocess.run(
                [release, "--check-evidence", bucket, "1"],
                check=False,
                env=dict(os.environ, CUTIE_DATA=str(database), CUTIE_SECURITY_FILE=str(profile)),
                capture_output=True,
                timeout=10,
            )
            assert result.returncode and not result.stdout
    finally:
        profile.write_bytes(original)
    print("Evidence quotas preserved held history across marker, concurrent admission, resize and restart")


def pause_after_publish(command, credentials, change):
    """Let the independent admin client act after PUT and before the source recheck."""
    import select

    hook = """import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
import evidence_vault
sys.argv=sys.argv[1:]
original=evidence_vault.publish
def pause(*args, **kwargs):
    result=original(*args, **kwargs)
    os.write(1,b"!")
    assert os.read(0,1)==b"+"
    return result
evidence_vault.publish=pause
sys.exit(evidence_vault.main())
"""
    args = [command[0], "-c", hook, *command[1:]]
    with subprocess.Popen(args, env=credentials, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            assert select.select([process.stdout], [], [], 20)[0]
            assert process.stdout.read(1) == b"!"
            change()
            out, err = process.communicate(input=b"+", timeout=20)
        finally:
            if process.poll() is None:
                process.kill()
    return subprocess.CompletedProcess(args, process.returncode, out, err)


def mirror_vault(root, client, invoke, base, saved, auditor, invalid_version, audit_command):
    from datetime import UTC, datetime, timedelta

    from sealed_parts import setup

    # Independent TLS certificate, DB key and scoped identities for the second site.
    security = root / "replica-keys"
    setup(security)
    path = security / "profile.json"
    config = json.loads(path.read_bytes())
    for actor, role in (("risa", "evidence_publisher"), ("miyu", "evidence_reader")):
        secret = security / actor
        secret.write_text(secrets.token_hex(32))
        secret.chmod(0o600)
        config["users"].append(
            dict(
                name=actor,
                access_key=actor,
                secret_file=str(secret),
                role=role,
                buckets=["mirror", "unlocked", "retained", "changing"],
            )
        )
    config["evidence_limits"] = dict(max_versions=1, max_bytes=saved["bytes"], puts_per_minute=1)
    path.write_text(json.dumps(config))
    credentials = dict(
        auditor,
        CUTIE_REPLICA_ACCESS_KEY_ID="risa",
        CUTIE_REPLICA_SECRET_ACCESS_KEY=(security / "risa").read_text(),
    )
    credentials.pop("CUTIE_REPLICA_SESSION_TOKEN", None)
    source = [
        *base,
        "--endpoint",
        client.meta.endpoint_url,
        "--version-id",
        saved["version_id"],
    ]
    data = root / "receiver"
    with server(data, security=security, error_log=subprocess.DEVNULL) as (replica, _):
        replica.create_bucket(Bucket="mirror", ObjectLockEnabledForBucket=True)
        replica.create_bucket(Bucket="unlocked")
        replica.create_bucket(Bucket="retained", ObjectLockEnabledForBucket=True)
        replica.create_bucket(Bucket="changing", ObjectLockEnabledForBucket=True)
        options = [
            *source,
            "--replica-bucket",
            "mirror",
            "--replica-endpoint",
            replica.meta.endpoint_url,
            "--replica-ca",
            security / "cert",
        ]
        for extra in (
            ["--version-id", invalid_version],
            ["--inventory-sha256", secrets.token_hex(32)],
            ["--replica-endpoint", client.meta.endpoint_url],
            ["--replica-endpoint", "http://localhost"],
            ["--replica-bucket", "unlocked"],
        ):
            invoke("mirror", [*options, *extra], 1, credentials)
        invoke("mirror", options, 1, dict(credentials, CUTIE_REPLICA_SECRET_ACCESS_KEY=""))
        invoke(
            "mirror",
            options,
            1,
            dict(
                credentials,
                CUTIE_REPLICA_SECRET_ACCESS_KEY=auditor["AWS_SECRET_ACCESS_KEY"],
            ),
        )
        obj = dict(Bucket="records", Key=saved["key"])
        body = client.get_object(**obj, VersionId=saved["version_id"])["Body"].read()
        retained = client.put_object(
            **obj,
            Body=body,
            ServerSideEncryption="AES256",
            ObjectLockLegalHoldStatus="ON",
            ObjectLockMode="GOVERNANCE",
            ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=7),
        )
        invoke("mirror", [*options, "--version-id", retained["VersionId"]], 1, credentials)
        unheld = client.put_object(**obj, Body=body, ServerSideEncryption="AES256")
        invoke("mirror", [*options, "--version-id", unheld["VersionId"]], 1, credentials)
        deny = dict(
            Effect="Deny",
            Principal="*",
            Action="s3:GetObjectRetention",
            Resource="arn:aws:s3:::records/*",
        )
        client.put_bucket_policy(
            Bucket="records",
            Policy=json.dumps(dict(Version="2012-10-17", Statement=[deny])),
        )
        invoke("mirror", options, 1, credentials)
        client.delete_bucket_policy(Bucket="records")
        for bucket in ("mirror", "unlocked"):
            assert not replica.list_object_versions(Bucket=bucket).get("Versions")
        invoke("mirror", options, 71, credentials)
        assert len(replica.list_object_versions(Bucket="mirror")["Versions"]) == 1
        invoke("mirror", options, 75, credentials, stale=True)
        mirrored = invoke("mirror", options, credentials=credentials)
        assert mirrored == invoke("mirror", options, credentials=credentials)
        dest_id = mirrored.pop("replica_version_id")
        assert mirrored == saved
        versions = replica.list_object_versions(Bucket="mirror")["Versions"]
        assert [v["VersionId"] for v in versions] == [dest_id]
        dest = dict(Bucket="mirror", Key=saved["key"], VersionId=dest_id)
        assert replica.get_object(**dest)["Body"].read() == body
        assert replica.get_object_legal_hold(**dest)["LegalHold"]["Status"] == "ON"
        assert replica.delete_object(Bucket="mirror", Key=saved["key"])["DeleteMarker"]
        invoke(
            "mirror",
            options,
            1,
            dict(credentials, CUTIE_REPLICA_SESSION_TOKEN="invalid"),
        )
        assert invoke("mirror", options, credentials=credentials)["replica_version_id"] == dest_id
        copy = [
            *options,
            "--version-id",
            retained["VersionId"],
            "--copy-retention",
            "--audit-manifest",
        ]
        invoke("mirror", [*copy, "--replica-bucket", "retained"], 1, credentials)
        assert not replica.list_object_versions(Bucket="retained").get("Versions")
    config["evidence_limits"] = dict(max_versions=10, max_bytes=10 * saved["bytes"], max_retention_days=14)
    path.write_text(json.dumps(config))
    with server(data, security=security, error_log=subprocess.DEVNULL) as (replica, _):
        copy.extend(["--replica-endpoint", replica.meta.endpoint_url])
        invoke("mirror", copy, 1, credentials)  # existing, held but too short
        assert not replica.get_object_retention(**dest)["Retention"]
        copy.extend(["--replica-bucket", "retained"])
        rule = dict(DefaultRetention=dict(Mode="COMPLIANCE", Days=30))
        replica.put_object_lock_configuration(
            Bucket="retained",
            ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled", Rule=rule),
        )
        invoke("mirror", copy, 1, credentials)
        replica.put_object_lock_configuration(
            Bucket="retained", ObjectLockConfiguration=dict(ObjectLockEnabled="Enabled")
        )

        def add(site, bucket, mode, days):
            return site.put_object(
                Bucket=bucket,
                Key=saved["key"],
                Body=body,
                ServerSideEncryption="AES256",
                ObjectLockLegalHoldStatus="ON",
                ObjectLockMode=mode,
                ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=days),
            )["VersionId"]

        moving = add(client, "records", "COMPLIANCE", 3)
        race = [*copy, "--replica-bucket", "changing", "--version-id", moving]

        def extend_source():
            client.put_object_retention(**obj, VersionId=moving, Retention={
                "Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(UTC).replace(microsecond=123000) + timedelta(days=4)
            })

        invoke("mirror", race, 1, credentials, change=extend_source)
        invoke("mirror", race, 1, credentials)
        (unchanged,) = replica.list_object_versions(Bucket="changing")["Versions"]
        old = dict(Bucket="changing", Key=saved["key"], VersionId=unchanged["VersionId"])
        assert replica.get_object_legal_hold(**old)["LegalHold"]["Status"] == "ON"
        original = replica.get_object_retention(**old)["Retention"]
        later = client.get_object_retention(**obj, VersionId=moving)["Retention"]
        assert original["Mode"] == later["Mode"] == "COMPLIANCE"
        assert original["RetainUntilDate"] < later["RetainUntilDate"]
        replica.put_object_retention(**old, Retention=later)
        assert invoke("mirror", race, credentials=credentials)["replica_version_id"] == old["VersionId"]

        def release_source():
            client.put_object_legal_hold(**obj, VersionId=moving, LegalHold={"Status": "OFF"})

        invoke("mirror", race, 1, credentials, change=release_source)
        invoke("mirror", race, 1, credentials)
        assert len(replica.list_object_versions(Bucket="changing")["Versions"]) == 1
        assert replica.get_object_legal_hold(**old)["LegalHold"]["Status"] == "ON"
        print("Source extension and hold release during mirror refused, retained copy reconciled after admin extension")

        long_id = add(client, "records", "COMPLIANCE", 30)
        invoke("mirror", [*copy, "--version-id", long_id], 1, credentials)
        assert not replica.list_object_versions(Bucket="retained").get("Versions")
        mirrored = invoke("mirror", copy, credentials=credentials)
        assert mirrored == invoke("mirror", copy, credentials=credentials)
        doc = mirrored["audit_manifest"]
        first = doc["entries"][0]
        assert first["retention"]["mode"] == "GOVERNANCE"
        assert len(replica.list_object_versions(Bucket="retained")["Versions"]) == 1
        second = dict(
            first,
            version_id=add(client, "records", "COMPLIANCE", 8),
            replica_version_id=add(replica, "retained", "COMPLIANCE", 9),
        )
        doc["entries"].append(second)
        readers = dict(
            credentials,
            CUTIE_REPLICA_ACCESS_KEY_ID="miyu",
            CUTIE_REPLICA_SECRET_ACCESS_KEY=(security / "miyu").read_text(),
        )
        manifest = root / "set.json"

        def check(document, failures=0, *, only=False, invalid=False, wrong_pin=False, warn=False):
            manifest.write_text(json.dumps(document))
            manifest.chmod(0o600)
            pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
            args = [
                *audit_command,
                "--manifest",
                manifest,
                "--manifest-sha256",
                secrets.token_hex(32) if wrong_pin else pin,
                "--ca",
                base[3],
                "--replica-ca",
                security / "cert",
            ]
            if warn:
                args.extend(["--warn-days","10"])
            env = readers.copy()
            if only:
                args.append("--replica-only")
                for name in ("AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID"):
                    env.pop(name)
            result = subprocess.run(args, capture_output=True, env=env, check=False, timeout=30)
            assert result.returncode == (3 if warn else int(bool(failures or invalid or wrong_pin))), (
                result.stdout,
                result.stderr,
            )
            if invalid or wrong_pin:
                assert not result.stdout
                return
            result_doc = json.loads(result.stdout)
            assert result_doc["scope"] == ("replica" if only else "both")
            assert result_doc["review"] == (2 if warn else 0)
            assert result_doc["failed"] == failures and result_doc["verified"] == 2 - failures - result_doc["review"]
            if warn:
                assert result_doc["checks"][0]["warnings"] == ["source_retention_due", "replica_retention_due"]
            if failures:
                failed = [row for row in result_doc["checks"] if row["result"] == "failed"]
                assert all(row["site"] in ("source", "replica") and row["stage"] for row in failed)
            assert all(
                v.encode() not in result.stdout + result.stderr
                for v in (
                    saved["key"],
                    readers["CUTIE_REPLICA_SECRET_ACCESS_KEY"],
                    first["version_id"],
                )
            )

        check(doc)
        check(doc, warn=True)
        check(doc, wrong_pin=True)
        check(dict(doc, entries=[first, first]), invalid=True)
        check(
            dict(doc, entries=[dict(first, ledger_sha256=secrets.token_hex(32)), second]),
            1,
        )
        check(
            dict(
                doc,
                entries=[
                    first,
                    dict(
                        second,
                        replica_version_id=add(replica, "retained", "GOVERNANCE", 10),
                    ),
                ],
            ),
            1,
        )
    with server(data, security=security, error_log=subprocess.DEVNULL) as (replica, _):
        doc["replica"]["endpoint"] = replica.meta.endpoint_url
        doc["source"]["endpoint"] = "https://127.0.0.1:1"
        check(doc, only=True)
        replica.put_object_legal_hold(
            Bucket="retained",
            Key=saved["key"],
            VersionId=first["replica_version_id"],
            LegalHold={"Status": "OFF"},
        )
        check(doc, 1, only=True)
    print(
        "Retained mirror and pinned dual-site audit verified limits, defaults, retries, weaker mode, bad pins, isolated restart and released hold"
    )
    print(
        "Independent vault mirror verified one held version, interrupted reply, 503, retry, marker, retention and credential refusals"
    )
    return data, security, dest_id


def restore_mirror(root, replica, invoke, saved, env):
    data, security, version = replica
    credentials = dict(env, AWS_ACCESS_KEY_ID="miyu", AWS_SECRET_ACCESS_KEY=(security / "miyu").read_text())
    with server(data, security=security, error_log=subprocess.DEVNULL) as (reader, _):
        options = [
            "--bucket",
            "mirror",
            "--ca",
            security / "cert",
            "--endpoint",
            reader.meta.endpoint_url,
            "--sha256",
            saved["sha256"],
            "--version-id",
            version,
            "--reserve-mib",
            "0",
            "--destination",
            root / "mirror-recovered",
        ]
        assert invoke("restore", options, credentials=credentials) == dict(saved, version_id=version)
    print("Pinned mirror restore passed after receiver restart with source offline")


def exercise_vault(root, profile, audit, receipts, rotation, rot_pin):
    from pathlib import Path

    from recovery import secret

    tool = Path(audit[1]).with_name("evidence_vault.py")
    common = [
        *audit[7:-3],
        "--inspector-public-hex",
        audit[-1],
        "--from-writer-generation",
        "2",
        *rotation,
        *rot_pin,
    ]
    source = [*audit[3:7], "--receipts", receipts]
    env = dict(os.environ, AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY=secret)
    env.pop("AWS_SESSION_TOKEN", None)

    security = root / "evidence-reader-profile"
    security.mkdir(mode=0o700)
    config = json.loads((profile.parent / "profile.json").read_bytes())
    shutil.copyfile(profile.parent / "cert", security / "cert")
    reader_secret = security / "reader-key"
    reader_secret.write_text(secrets.token_hex(32))
    reader_secret.chmod(0o600)
    config["users"].append(
        {
            "name": "kana",
            "access_key": "kana",
            "secret_file": str(reader_secret),
            "role": "reader",
            "buckets": ["records"],
        }
    )
    auditor_secret = security / "auditor-key"
    auditor_secret.write_text(secrets.token_hex(32))
    auditor_secret.chmod(0o600)
    config["users"].append(
        {
            "name": "haruka",
            "access_key": "haruka",
            "secret_file": str(auditor_secret),
            "role": "evidence_reader",
            "buckets": ["records"],
        }
    )
    auditor = dict(
        env,
        AWS_ACCESS_KEY_ID="haruka",
        AWS_SECRET_ACCESS_KEY=auditor_secret.read_text(),
    )
    publisher_secret = security / "publisher-key"
    publisher_secret.write_text(secrets.token_hex(32))
    publisher_secret.chmod(0o600)
    config["users"].append(
        {
            "name": "emiri",
            "access_key": "emiri",
            "secret_file": str(publisher_secret),
            "role": "evidence_publisher",
            "buckets": ["records"],
        }
    )
    publisher = dict(
        env,
        AWS_ACCESS_KEY_ID="emiri",
        AWS_SECRET_ACCESS_KEY=publisher_secret.read_text(),
    )
    (security / "profile.json").write_text(json.dumps(config))
    reader = dict(env, AWS_ACCESS_KEY_ID="kana", AWS_SECRET_ACCESS_KEY=reader_secret.read_text())

    def invoke(mode, options, code=0, credentials=None, *, stale=False, change=None):
        command = [audit[0], tool, mode, *common, *options]
        if stale:
            # Simulate an empty first listing. All writes and subsequent reads
            # go to the real server, including the conditional 412 response.
            command = [
                audit[0],
                "-c",
                """import sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
import evidence_vault
sys.argv=sys.argv[1:]
original=evidence_vault.existing
def once(*args):
    evidence_vault.existing=original
    return None
evidence_vault.existing=once
sys.exit(evidence_vault.main())
""",
                *command[1:],
            ]
        if code == 71:
            command = [
                audit[0],
                "-c",
                """import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
import evidence_vault
sys.argv=sys.argv[1:]
original=evidence_vault.fetch
def interrupt(*args, **kwargs):
    if kwargs.get("mirror"):
        return original(*args, **kwargs)
    os._exit(71)
evidence_vault.fetch=interrupt
evidence_vault.main()
""",
                *command[1:],
            ]
        if credentials is None and mode in ("publish", "check"):
            credentials = publisher
        if change:
            result = pause_after_publish(command, credentials, change)
        else:
            result = subprocess.run(
                command, env=credentials or env, capture_output=True, timeout=30, check=False
            )
        if code == 75:
            assert result.stderr == b"Evidence PUT throttled. Back off and retry the same pinned plan.\n"
        if credentials:
            for field in ("CUTIE_REPLICA_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"):
                if credentials.get(field):
                    assert credentials[field].encode() not in result.stdout + result.stderr
        assert publisher_secret.read_bytes() not in result.stdout + result.stderr
        assert reader_secret.read_bytes() not in result.stdout + result.stderr
        assert auditor_secret.read_bytes() not in result.stdout + result.stderr
        assert result.returncode == code, (code, result.returncode, result.stderr)
        assert secret.encode() not in result.stdout + result.stderr
        if code:
            assert not result.stdout
            return
        return json.loads(result.stdout)

    check_evidence_limits(root, security, config, publisher)
    plan = invoke("plan", source)
    assert 0 < plan["bytes"] <= 8388608
    assert not plan["review_required"]
    bucket = "records"
    target = {"Bucket": bucket, "Key": plan["key"]}
    base = [
        "--bucket",
        bucket,
        "--ca",
        profile.parent / "cert",
        "--sha256",
        plan["sha256"],
    ]
    # A client that missed the successful version gets one throttled PUT.
    # A normal retry can still read and verify the original during backoff.
    limited = dict(
        config,
        evidence_limits=dict(max_versions=10, max_bytes=83886080, puts_per_minute=1),
    )
    (security / "profile.json").write_text(json.dumps(limited))
    try:
        with server(root / "throttled-vault", security=security, error_log=subprocess.DEVNULL) as (
            client,
            _,
        ):
            client.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
            options = [*source, *base, "--endpoint", client.meta.endpoint_url]
            saved = invoke("publish", options)
            invoke("publish", options, 75, stale=True)
            assert invoke("publish", options) == saved
            versions = client.list_object_versions(Bucket=bucket)["Versions"]
            assert [v["VersionId"] for v in versions] == [saved["version_id"]]
            print(
                "Vault CLI returned 75 on SlowDown and reconciled the pinned held version without rewriting"
            )
    finally:
        (security / "profile.json").write_text(json.dumps(config))
    database = root / "independent-vault"
    with server(database, security=security, error_log=subprocess.DEVNULL) as (
        client,
        _,
    ):
        options = [*source, *base, "--endpoint", client.meta.endpoint_url]
        invoke("publish", [*options, "--sha256", secrets.token_hex(32)], 1)
        invoke("publish", [*options, "--endpoint", "http://localhost"], 1)
        probe = [*base, "--endpoint", client.meta.endpoint_url, "--discover-version"]
        invoke("check", probe, 1)
        client.create_bucket(Bucket="no-lock")
        invoke("publish", [*options, "--bucket", "no-lock"], 1)
        assert not client.list_object_versions(Bucket="no-lock").get("Versions")
        check_publisher(client, profile, publisher, bucket)
        invoke("publish", options, 1, reader)
        assert not client.list_object_versions(Bucket=bucket, Prefix=plan["key"]).get("Versions")
        invoke("publish", options, 71)
        invoke("check", probe, 1, reader)
        recovered = invoke("check", probe)
        saved = invoke("publish", options)
        assert saved == recovered == invoke("publish", options)
        assert saved == invoke("publish", options, stale=True)
        version = saved["version_id"]
        assert len(client.list_object_versions(Bucket=bucket, Prefix=plan["key"])["Versions"]) == 1
        assert client.delete_object(**target)["DeleteMarker"]
        assert saved == invoke("publish", options)
        assert saved == invoke(
            "restore",
            [*probe, "--reserve-mib", "0", "--destination", root / "discovered"],
        )
        other = client.put_object(
            **target,
            Body=b"wrong latest",
            ServerSideEncryption="AES256",
            ObjectLockLegalHoldStatus="ON",
        )
        invoke("publish", options, 1)
        invoke("publish", options, 1, stale=True)
        print(
            "Stale publisher listing reconciled one held version after HTTP 412 and rejected ambiguous history"
        )
        invoke("check", probe, 1)
        assert saved == invoke("check", [*probe[:-1], "--version-id", version])
        assert len(client.list_object_versions(Bucket=bucket, Prefix=plan["key"])["Versions"]) == 2
    restored = root / "vault-restore"
    with server(database, security=security, error_log=subprocess.DEVNULL) as (
        client,
        _,
    ):
        options = [
            *base,
            "--endpoint",
            client.meta.endpoint_url,
            "--version-id",
            version,
            "--reserve-mib",
            "0",
            "--destination",
            restored,
        ]
        invoke("restore", [*options, "--version-id", other["VersionId"]], 1)
        invoke("restore", [*options, "--reserve-mib", str(10**12)], 1)
        invoke("restore", [*options, "--inventory-sha256", secrets.token_hex(32)], 1)
        assert not restored.exists()
        invoke("restore", options, 1, reader)
        assert not restored.exists()
        assert saved == invoke("restore", options, credentials=auditor)
        check_auditor(client, profile, auditor, target, version)
        print(
            "Evidence reader restored a pinned version, denied listing, writes, hold changes and unrelated data"
        )
        invoke("restore", options, 1)
        audit_command = [audit[0], tool.with_name("evidence_audit.py"), *common]
        for flag in ("--ledger-sha256", "--inventory-sha256"):
            pos = audit_command.index(flag)
            del audit_command[pos : pos + 2]
        replica = mirror_vault(
            root,
            client,
            invoke,
            base,
            saved,
            auditor,
            other["VersionId"],
            audit_command,
        )
        client.put_object_legal_hold(**target, VersionId=version, LegalHold={"Status": "OFF"})
        invoke("restore", [*options, "--destination", root / "released"], 1)
        assert not (root / "released").exists()
    restore_mirror(root, replica, invoke, saved, env)
    print(
        "Evidence vault recovered a lost PUT response without duplicate versions, resisted markers, wrong history and released holds"
    )
    return restored


def separate_verifier(root, command, raw, pin, profile):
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

    def interrupt(message):
        result = subprocess.run(
            [delegated[0], Path(__file__).with_name("witness_faults.py"), "2", *delegated[1:]],
            input=message,
            check=False,
            capture_output=True,
            timeout=20,
        )
        assert result.returncode == 71 and not result.stdout, result.stderr
        saved = receipt.read_bytes()
        receipt.unlink()
        return saved

    alternate = dict(json.loads(raw), nonce=secrets.token_hex(32))
    unpaired = interrupt((json.dumps(alternate, sort_keys=True, separators=(",", ":")) + "\n").encode())
    repeated = interrupt(raw)
    rotated_command = delegated.copy()
    boundary = rotated_command.index("--fence-check")
    rotated_command[boundary:boundary] = ["--rotate-inspector", "2", secrets.token_hex(32)]
    exchange(rotated_command, raw, False)
    assert not receipt.exists()
    rotated_command[rotated_command.index(inspector)] = secrets.token_hex(32)
    rotated_command[boundary + 2] = inspector
    proof = exchange(rotated_command, raw, True)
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

    def batch(options=(), code=3, output=None, source=dest, reserve=0):
        action = "copy-sources" if output else "audit-sources"
        args = [
            *audit[:2],
            action,
            *audit[3:-3],
            "--receipts",
            source,
            "--inspector-public-hex",
            inspector,
            "--from-writer-generation",
            "2",
            *options,
        ]
        if output:
            args += ["--destination", output, "--reserve-mib", str(reserve)]
        if code == 71:
            args = [args[0], Path(__file__).with_name("witness_faults.py"), "3", *args[1:]]
        r = subprocess.run(args, check=False, capture_output=True, timeout=15)
        assert r.returncode == code, (r.returncode, r.stderr)
        if code in (1, 71):
            assert not r.stdout
            return
        report = json.loads(r.stdout)
        assert report["review_required"] == (code == 3)
        assert report["copy_verified"] == bool(output)
        prior = os.getenv("CUTIE_PRE_INSPECTOR_TOOL")
        if prior and code == 0 and not output and "--rotate-inspector" not in options:
            old_report = subprocess.check_output([args[0], prior, *args[2:]], timeout=15)
            assert json.loads(old_report) == report
            print("Previous single-inspector inventory pin and public report matched")
        return report

    first = batch()
    assert first["covered"] == [2] and first["receipt_count"] == 1 and not first["pinned"]
    pinned = ["--inventory-sha256", first["inventory_sha256"]]
    backup = root / "proof-backup"
    batch(pinned, 1, backup, reserve=10**12)
    assert not backup.exists()
    batch(["--inspector-public-hex", witness], 1)
    batch(["--inspector-public-hex", secrets.token_hex(32)], 1)
    batch(["--from-writer-generation", "3"], 1)
    batch(pinned, 0, backup)
    batch(pinned, 1, backup)
    batch(pinned, 1, dest / "nested")
    batch(pinned, 1, ledger / "nested")
    batch(pinned, 0, source=backup)
    interrupted = dest / "interrupted"
    receipt.rename(interrupted)
    batch(pinned, 1)
    interrupted.rename(receipt)
    os.link(receipt, interrupted)
    batch(code=1)
    interrupted.unlink()
    interrupted.symlink_to(receipt)
    batch(code=1)
    interrupted.unlink()
    interrupted.write_bytes(stored)
    interrupted.chmod(0o600)
    batch(code=1)
    interrupted.write_bytes(b"{")
    batch(code=1)
    interrupted.write_bytes(unpaired)
    receipt.unlink()
    missing = batch()
    assert missing["missing"] == [2] and not missing["covered"]
    receipt.write_bytes(stored)
    receipt.chmod(0o600)
    retry = dest / "retry"
    retry.write_bytes(repeated)
    retry.chmod(0o600)
    batch(pinned, 1)
    mixed = batch()
    assert mixed["multiple"] == [2] and mixed["covered"] == [2]
    assert mixed["unpaired_receipt_sha256"] == [hashlib.sha256(unpaired).hexdigest()]
    pin_set = ["--inventory-sha256", mixed["inventory_sha256"]]
    partial = root / "partial-receipts"
    batch(pin_set, 71, partial)
    assert len(list(partial.iterdir())) == 1
    batch(pin_set, 1, source=partial)
    batch(pin_set, 1, partial)
    retained = root / "retained"
    batch(pin_set, 3, retained)
    assert batch(pin_set, source=retained)["receipt_count"] == 3
    (retained / "interrupted").unlink()
    batch(pin_set, 1, source=retained)
    latest = mirror / "00000000000000000002.json"
    latest.rename(root / "isolated")
    batch(pin_set, 1)
    (root / "isolated").rename(latest)
    batch(pin_set)
    print(
        "Source inventory recovered after interrupted receipts, missing, repeated and unpaired evidence distinguished"
    )

    # Build a second signed grant in isolated copies. Snapshot 4 intentionally
    # differs from writer generation 3. No live writer is advanced here.
    def sign_record(key, fields):
        body = (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode()
        message = root / "synthetic-message"
        message.write_bytes(body)
        signature = subprocess.check_output(
            [openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message]
        )
        return hashlib.sha256(body).hexdigest(), signature.hex()

    new_private = root / "next-inspector"
    subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", new_private], check=True)
    next_public = public(new_private)
    rotated = root / "rotated"
    shutil.copytree(backup, rotated)
    previous = json.loads(latest.read_bytes())
    fields = dict(writer="primary", snapshot_generation=4, snapshot_sha256=secrets.token_hex(32))
    challenge = dict(
        previous["challenge"],
        **fields,
        previous_writer="standby",
        writer_generation=3,
        nonce=secrets.token_hex(32),
    )
    grant_hash, signature = sign_record(opt("--signing-key"), challenge)
    record = dict(
        state=dict(previous["state"], **fields, generation=3),
        prior_sha256=head,
        challenge=challenge,
        proof=signature,
    )
    line = (json.dumps(record, sort_keys=True) + "\n").encode()
    original = audit.copy()
    for path in (ledger, mirror):
        copied = root / ("rotated-" + path.name)
        shutil.copytree(path, copied)
        new_file = copied / "00000000000000000003.json"
        new_file.write_bytes(line)
        new_file.chmod(0o600)
        audit[audit.index(path)] = copied
    audit[audit.index(head)] = hashlib.sha256(line).hexdigest()
    request = dict(
        expected, grant_sha256=grant_hash, snapshot_generation=4, snapshot_sha256=fields["snapshot_sha256"]
    )
    _, sig = sign_record(new_private, request)
    new_private.unlink()
    new_receipt = rotated / "new"
    new_receipt.write_bytes(
        (
            json.dumps(dict(request=request, signature=sig), sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
    )
    new_receipt.chmod(0o600)
    rotation = ["--rotate-inspector", "4", next_public]
    for options in (
        [],
        ["--inspector-public-hex", next_public],
        ["--rotate-inspector", "5", next_public],
        ["--rotate-inspector", "2", next_public],
        rotation + rotation,
        rotation + ["--rotate-inspector", "6", inspector],
        ["--rotate-inspector", "4", witness],
        rotation + ["--rotate-inspector", "3", secrets.token_hex(32)],
    ):
        batch(options, 1, source=rotated)
    report = batch(rotation, source=rotated)
    assert report["covered"] == [2, 3] and report["receipt_count"] == 2
    rot_pin = ["--inventory-sha256", report["inventory_sha256"]]
    recovered = root / "recovered-rotated"
    batch(rotation + rot_pin, 0, recovered, rotated)
    batch(rotation + rot_pin, 0, source=recovered)
    # Both signatures still validate with this earlier boundary, but the
    # independent inventory must detect the altered schedule.
    shifted = ["--rotate-inspector", "3", next_public]
    assert batch(shifted, source=rotated)["covered"] == [2, 3]
    batch(shifted + rot_pin, 1, source=rotated)
    single = [*audit[:-2], new_receipt, inspector, hashlib.sha256(new_receipt.read_bytes()).hexdigest()]
    assert json.loads(subprocess.check_output([*single, *rotation]))["source_grant_sha256"] == grant_hash
    assert subprocess.run(single, capture_output=True, check=False).returncode == 1
    paths = {label: audit[audit.index("--" + label) + 1] for label in ("ledger", "mirror")}
    restored = retained_evidence(root, profile, dict(paths, receipts=rotated))
    for label, directory in paths.items():
        audit[audit.index(directory)] = restored / label
    batch(rotation + rot_pin, 0, source=restored / "receipts")
    print("Eight held evidence versions restored via HTTPS after overwrite, delete markers and restart")
    vault = exercise_vault(root, profile, audit, restored / "receipts", rotation, rot_pin)
    for label in paths:
        audit[audit.index(restored / label)] = vault / label
    batch(rotation + rot_pin, 0, source=vault / "receipts")
    audit[:] = original
    print(
        "Inspector rotation verified across two signed grants, offline copy and altered boundaries checked"
    )
    audit[audit.index(ledger)] = root / "ledger"
    audit[audit.index(mirror)] = root / "mirror"
    audit[audit.index(head)] = opt("--prior-sha256")
    check(stored, False)
    before = batch()
    assert before["grant_count"] == 0 and len(before["unpaired_receipt_sha256"]) == 3
    batch(["--inventory-sha256", before["inventory_sha256"]])
    print("Pinned source receipt verified without inspector key, tamper and unrelated ledger refused")
    print(
        "Independent source signature passed, stale nonce, lost reply, key reuse and foreign grants refused"
    )
