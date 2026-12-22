"""Run previously uncollected Ceph cases against disposable loopback servers."""

import configparser
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import ExitStack, contextmanager

from botocore.loaders import create_loader

ROOT = Path(__file__).resolve().parents[1]


KEY_IDS = [
    f"arn:aws:kms:us-east-1:123456789012:key/{n:08d}-1111-1111-1111-111111111111"
    for n in (1, 2)
]


def logging_model(base):
    # Extend only the wire model. Keep upstream test functions and asserts intact.
    model = create_loader().load_service_model("s3", "service-2")
    shapes = model["shapes"]
    shapes.update(CephText={"type": "string"}, CephInt={"type": "integer"})
    shapes["LoggingEnabled"]["members"].update(
        LoggingType={"shape": "CephText"},
        ObjectRollTime={"shape": "CephInt"},
        RecordsBatchSize={"shape": "CephInt"},
        Filter={"shape": "NotificationConfigurationFilter"},
    )
    shapes["FlushInput"] = dict(
        type="structure",
        required=["Bucket"],
        members={
            "Bucket": dict(
                shape="BucketName",
                contextParam={"name": "Bucket"},
                location="uri",
                locationName="Bucket",
            )
        },
    )
    shapes["FlushOutput"] = dict(
        type="structure", members={"FlushedLoggingObject": dict(shape="CephText")}
    )
    model["operations"]["PutBucketLogging"]["output"] = dict(shape="FlushOutput")
    model["operations"]["PostBucketLogging"] = dict(
        name="PostBucketLogging",
        http=dict(method="POST", requestUri="/{Bucket}?logging"),
        input=dict(shape="FlushInput"),
        output=dict(shape="FlushOutput"),
    )
    path = base / "s3" / model["metadata"]["apiVersion"] / "service-2.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(model))


@contextmanager
def server(root, sealed=False, restart_env=None, stripe=False):
    root.mkdir()
    secret = secrets.token_hex(32)
    env = dict(
        PATH=os.environ["PATH"],
        HOME=str(root),
        CUTIE_BIND="127.0.0.1:0",
        CUTIE_DATA=str(root / "data"),
        CUTIE_ACCESS_KEY="conformance",
        CUTIE_SECRET_KEY=secret,
        CUTIE_LIFECYCLE_DAY_SECONDS="2",
        CUTIE_SWEEP_SECONDS="1",
        CUTIE_DEV_ACCOUNT_ID="123456789012",
        CUTIE_MINIO_COMPAT="1",
        CUTIE_COMPAT_PUBLIC="1",
        CUTIE_LEGACY_POST="1",
    )
    if sealed:
        for k in ("CUTIE_DEV_ACCOUNT_ID", "CUTIE_LEGACY_POST", "CUTIE_COMPAT_PUBLIC"):
            del env[k]
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                root / "private",
                "-out",
                root / "cert",
            ],
            check=True,
            stderr=subprocess.PIPE,
        )
        (root / "key").write_bytes(os.urandom(32))
        (root / "key").chmod(0o600)
        profile = dict(
            certificate=str(root / "cert"),
            private_key=str(root / "private"),
            db_key_file=str(root / "key"),
            users=[],
            protected_buckets=[],
            hybrid_only=False,
        )
        (root / "security.json").write_text(json.dumps(profile))
        providers = {}
        for i, arn in enumerate(KEY_IDS):
            path = root / f"kms-{i}"
            path.write_bytes(os.urandom(32))
            path.chmod(0o600)
            providers[arn] = ["/bin/cat", str(path)]
        (root / "kms.json").write_text(json.dumps(providers))
        (root / "kms.json").chmod(0o600)
        env["CUTIE_OBJECT_KMS_CONFIG"] = str(root / "kms.json")
        env.update(
            CUTIE_SECURITY_FILE=str(root / "security.json"),
            CUTIE_SEAL_BODIES="1",
            CUTIE_NEW_BUCKET_SSE_C="1",
        )
    else:
        env["CUTIE_DEV_OWNER"] = "conformance"
        env["CUTIE_CEPH_LOGS"] = "1"
        (root / "iam.key").write_bytes(os.urandom(32))
        (root / "iam.key").chmod(0o600)
        env["CUTIE_IAM_KEY_FILE"] = str(root / "iam.key")
        env["CUTIE_DEV_IAM_USERS"] = "1"
        env["CUTIE_DEV_GUEST_KEY"] = "alt"
        env["CUTIE_DEV_GUEST_EMAIL"] = "alt@example.invalid"
        env["CUTIE_DEV_GUEST_SECRET"] = secrets.token_hex(32)
        (root / "guest").write_text(env["CUTIE_DEV_GUEST_SECRET"])
    if stripe:
        volumes = [root / f"volume-{i}" for i in range(3)]
        for path in (root / "data", *volumes):
            path.mkdir()
        env.update(
            CUTIE_ENGINE="stripe-v1", CUTIE_VOLUMES=json.dumps(list(map(str, volumes)))
        )
        del env["CUTIE_SEAL_BODIES"]
        subprocess.run(
            [ROOT / "target/release/cutie-storage", "--init-stripes"],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    if restart_env is not None:
        restart_env.update(env)
    with launch(env) as cfg:
        yield cfg


@contextmanager
def launch(env):
    sealed = "CUTIE_SECURITY_FILE" in env
    secret = env["CUTIE_SECRET_KEY"]
    proc = subprocess.Popen(
        [ROOT / "target/release/cutie-storage"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        scheme = "HTTPS " if sealed else "HTTP "
        addr = next(
            line.split(scheme)[1].split()[0] for line in proc.stdout if scheme in line
        )
        yield dict(
            host="127.0.0.1",
            port=addr.split(":")[1],
            is_secure=str(sealed),
            access_key="conformance",
            secret_key=secret,
        )
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def main(suite, config, output, mode="extended"):
    if mode not in ("extended", "sealed", "compat", "transitions"):
        raise SystemExit("expected extended, sealed, transitions or compat")
    extended = mode in ("extended", "transitions")
    sealed = mode in ("sealed", "transitions")
    manifest = "ceph_extended" if extended else "ceph_failures"
    names = (ROOT / f"tests/{manifest}.txt").read_text().splitlines()
    assert len(set(names)) == len(names) == (94 if extended else 348)
    if extended:
        names = [
            n for n in names if (n == "test_lifecycle_transition_encrypted") == sealed
        ]
    if not extended:
        markers = (
            "_sse",
            "_enc[",
            "_encrypted",
            "_encryption",
            "_kms",
            "_enc_conflict",
        )
        names = [name for name in names if any(m in name for m in markers) == sealed]
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        root = Path(folder)
        if not sealed:
            logging_model(root)
            # A logger holds a reference to its destination. Tear down sources
            # before deleting destinations, irrespective of bucket name order.
            shutil.copytree(
                suite / "s3tests",
                root / "s3tests",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
            shutil.copyfile(suite / "pytest.ini", root / "pytest.ini")
            suite = root
            fixture = root / "s3tests/functional/__init__.py"
            needle = "def teardown():\n"
            text = fixture.read_text()
            assert text.count(needle) == 1
            fixture.write_text(
                text.replace(
                    needle,
                    needle
                    + """
    owner = get_client()
    for name in get_buckets_list(owner, prefix):
        if owner.get_bucket_logging(Bucket=name).get("LoggingEnabled"):
            owner.put_bucket_logging(Bucket=name, BucketLoggingStatus={})
""",
                )
            )
        primary = stack.enter_context(server(root / "primary", sealed))

        cfg = configparser.RawConfigParser()
        cfg.read(config)
        cfg["DEFAULT"].update({k: primary[k] for k in ("host", "port", "is_secure")})
        cfg["s3 main"].update(primary)
        if not sealed:
            cfg["s3 alt"].update(
                access_key="alt", secret_key=(root / "primary/guest").read_text()
            )
        if sealed:
            cfg["s3 main"].update(kms_keyid=KEY_IDS[0], kms_keyid2=KEY_IDS[1])
        if extended:
            cloud = stack.enter_context(server(root / "cloud"))
            cfg["s3 main"]["storage_classes"] = "STANDARD_IA,GLACIER"
            cfg["iam root"].update(primary)
            cfg["s3 cloud"] = dict(
                cloud,
                cloud_storage_class="CLOUDTIER",
                storage_class="STANDARD_IA",
                target_by_bucket="true",
                target_path="archive",
                target_by_bucket_prefix="archive-${bucket}",
                allow_read_through="true",
            )
        with (root / "suite.conf").open("w") as f:
            cfg.write(f)
        env = dict(
            PATH=os.environ["PATH"],
            HOME=folder,
            AWS_DATA_PATH=folder,
            TZ="UTC",
            AWS_EC2_METADATA_DISABLED="true",
            S3TEST_CONF=str(root / "suite.conf"),
        )
        if sealed:
            env["REQUESTS_CA_BUNDLE"] = str(root / "cert")
        raw_report = root / "results.xml"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "-q",
                "--tb=short",
                "--timeout=120",
                "--junitxml=" + str(raw_report),
                *["s3tests/functional/test_s3.py::" + name for name in names],
            ],
            cwd=suite,
            env=env,
            stdout=subprocess.DEVNULL,
        )
        if result.returncode not in (0, 1):
            raise SystemExit(result.returncode)
        report = ET.parse(raw_report)
        cases = list(report.iter("testcase"))
        # Do not export request bodies, response payloads or transient credentials.
        for case in cases:
            for child in list(case):
                if child.tag in ("error", "failure", "skipped"):
                    child.text = None
                    child.attrib.clear()
                else:
                    case.remove(child)
        report.write(output, encoding="utf-8", xml_declaration=True)
        failed = {c.get("name") for c in cases if len(c)}
        passed = {c.get("name") for c in cases} - failed
        summary = (
            f"{mode} — {len(passed)} passed, {len(failed)} failed, errored or skipped"
        )
        print(summary)
        if "GITHUB_STEP_SUMMARY" in os.environ:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                print("- " + summary, file=f)
        required = set((ROOT / "tests/ceph_required.txt").read_text().splitlines())
        selected = set(names)
        if extended:
            selected = set((ROOT / "tests/ceph_expanded.txt").read_text().splitlines())
            assert len(selected) == 117
            selected = {
                n
                for n in selected
                if (n.split("[")[0] == "test_lifecycle_transition_encrypted") == sealed
            }
            assert len(selected) == (24 if sealed else 93)
            assert {n.split("[")[0] for n in selected} == set(names)
        expected = required & selected
        if expected - passed:
            raise SystemExit(
                "Compatibility regressions: " + str(sorted(expected - passed))
            )
        ran = {
            c.get("name")
            for c in cases
            if all(c.find(k) is None for k in ("skipped", "error"))
        }
        print(
            "Executed",
            len(ran),
            "of",
            len(selected),
            "concrete cases",
        )
        if selected != ran or any(c.find("skipped") is not None for c in cases):
            raise SystemExit("Missing or skipped cases: " + str(sorted(selected - ran)))


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:4]), *sys.argv[4:])
