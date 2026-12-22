"""Compare Cutie with a real MinIO on the pinned ceph/s3-tests revision.

  minio_gap.py run SUITE OUT PROFILE...   run the suite against one or more servers
  minio_gap.py record XML...              rewrite tests/minio_baseline.txt from MinIO reports
  minio_gap.py gap [--check] XML...       compare Cutie reports with the recorded baseline
  minio_gap.py verify SUITE OUT           run only the baseline against Cutie, then gap --check
  minio_gap.py stripe SUITE OUT           run the baseline against the stripe-v1 engine

stripe fails when a case of tests/minio_stripe.txt does not pass any more. With
CUTIE_GAP_RECORD=1 it rewrites that list instead.

Profiles: minio-http, minio-alt (HTTP, second user with the readwrite policy),
minio-tls (HTTPS, KMS, second user), compat (Cutie over HTTP), sealed (Cutie
over HTTPS with body encryption), stripe (the stripe-v1 engine). Compat and sealed use the servers of
ceph_extended.py. MinIO needs MINIO_BIN, and MC_BIN to create the second user.
Every server listens on loopback with random keys and a temporary directory.
"""

import configparser
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests/minio_baseline.txt"
STRIPE = ROOT / "tests/minio_stripe.txt"
EXCEPTIONS = ROOT / "tests/minio_gap.txt"
SUITE_REF = "5b3987116eca0b4b8fa57d6b10f3db57bab196b6"
MINIO = "github.com/minio/minio@v0.0.0-20260212201848-7aac2a2c5b7c"
MINIO_KEY = "conformance-key"
# A test outside test_s3.py is recorded as file::name.
MODULES = "test_s3", "test_headers", "test_s3select", "test_sts", "test_iam", "test_sns"


def entries(path):
    lines = path.read_text().splitlines()
    return [v for v in lines if v and not v.startswith("#")]


def passed(path):
    """A node passes only when none of its records is a failure, error or skip."""
    seen = {}
    for case in ET.parse(path).iter("testcase"):
        bad = any(c.tag in ("error", "failure", "skipped") for c in case)
        name = case.get("name")
        module = (case.get("classname") or "").rsplit(".", 1)[-1]
        if module in MODULES[1:]:
            name = f"{module}.py::{name}"
        seen[name] = seen.get(name, True) and not bad
    return {name for name, ok in seen.items() if ok}


def copy_suite(suite, target):
    """Copy the suite with the cleanup changes of conformance.yml."""
    shutil.copytree(
        suite / "s3tests",
        target / "s3tests",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copyfile(suite / "pytest.ini", target / "pytest.ini")
    path = target / "s3tests/functional/__init__.py"
    text = path.read_text()
    if "_optional_cleanup" in text:
        return
    hook = "def setup_teardown(configfile):\n    setup()"
    assert text.count(hook) == 1, "unexpected fixture layout"
    text = text.replace(
        hook,
        "def setup_teardown(configfile):\n    global prefix\n"
        '    prefix = choose_bucket_prefix(template="cutie-{random}-")\n    setup()',
    )
    for user in ("alt", "tenant"):
        line = f"    nuke_prefixed_buckets(prefix=prefix, client={user}_client)\n"
        assert text.count(line) == 2, "unexpected cleanup layout"
        text = text.replace(line, f"    _optional_cleanup({user}_client)\n")
    text += """

def _optional_cleanup(client):
    try:
        nuke_prefixed_buckets(prefix=prefix, client=client)
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("InvalidAccessKeyId", "AccessDenied"):
            raise
"""
    path.write_text(text)


@contextmanager
def minio(root, tls=False, second=False):
    root.mkdir()
    secret, guest = secrets.token_hex(20), secrets.token_hex(20)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{s.getsockname()[1]}"
    env = dict(
        PATH=os.environ["PATH"],
        HOME=str(root),
        MINIO_ROOT_USER="conformance",
        MINIO_ROOT_PASSWORD=secret,
        MINIO_BROWSER="off",
        MINIO_UPDATE="off",
        MINIO_CI_CD="1",
    )
    certs = root / "certs"
    certs.mkdir()
    if tls:
        command = "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost"
        subprocess.run(
            [
                *command.split(),
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                certs / "private.key",
                "-out",
                certs / "public.crt",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        import base64

        env["MINIO_KMS_SECRET_KEY"] = (
            MINIO_KEY + ":" + base64.b64encode(os.urandom(32)).decode()
        )
    url = ("https://" if tls else "http://") + address
    with (root / "log").open("wb") as log:
        proc = subprocess.Popen(
            [os.environ["MINIO_BIN"], "server", "--quiet", "--certs-dir", certs]
            + ["--address", address, root / "data"],
            env=env,
            stdout=log,
            stderr=log,
        )
    try:
        context = ssl._create_unverified_context() if tls else None
        for _ in range(100):
            try:
                urllib.request.urlopen(
                    url + "/minio/health/cluster", timeout=2, context=context
                ).close()
                break
            except OSError:
                assert proc.poll() is None, (root / "log").read_text()
                time.sleep(0.2)
        cfg = dict(host="127.0.0.1", port=address.split(":")[1], is_secure=str(tls))
        cfg.update(access_key="conformance", secret_key=secret)
        if tls:
            cfg.update(kms_keyid=MINIO_KEY, kms_keyid2=MINIO_KEY)
        if second:

            def mc(*args):
                command = [os.environ["MC_BIN"], "--insecure", "--config-dir", root / "mc"]
                subprocess.run(
                    [*command, *args], check=True, env=env, stdout=subprocess.DEVNULL
                )

            mc("alias", "set", "local", url, "conformance", secret)
            mc("admin", "user", "add", "local", "altuser", guest)
            mc("admin", "policy", "attach", "local", "readwrite", "--user", "altuser")
            cfg["alt"] = ("altuser", guest)
        yield cfg
    finally:
        proc.terminate()
        proc.wait(timeout=20)


@contextmanager
def cutie(root, sealed, stripe=False):
    import ceph_extended

    with ceph_extended.server(root, sealed, stripe=stripe) as primary:
        cfg = dict(primary)
        if sealed:
            cfg.update(
                kms_keyid=ceph_extended.KEY_IDS[0], kms_keyid2=ceph_extended.KEY_IDS[1]
            )
        else:
            cfg["alt"] = ("alt", (root / "guest").read_text())
        yield cfg


def servers(name, root):
    return {
        "minio-http": lambda: minio(root),
        "minio-alt": lambda: minio(root, second=True),
        "minio-tls": lambda: minio(root, tls=True, second=True),
        "compat": lambda: cutie(root, False),
        "sealed": lambda: cutie(root, True),
        "stripe": lambda: cutie(root, True, True),
    }[name]()


def write_config(path, cfg):
    cfg = dict(cfg)
    alt = cfg.pop("alt", ("altunknownkey", "altunknownsecretaltunknownsecret"))
    parser = configparser.RawConfigParser()
    parser["DEFAULT"] = {k: cfg[k] for k in ("host", "port", "is_secure")}
    parser["DEFAULT"]["ssl_verify"] = "False"
    parser["fixtures"] = {"bucket prefix": "cutie-{random}-"}

    def user(section, name, key, secret, **extra):
        parser[section] = dict(
            display_name=name,
            user_id=name,
            email=name + "@example.invalid",
            access_key=key,
            secret_key=secret,
            **extra,
        )

    user("s3 main", "conformance", cfg.pop("access_key"), cfg.pop("secret_key"))
    parser["s3 main"].update(cfg, api_name="default", lc_debug_interval="2")
    # The only class besides STANDARD that MinIO accepts. Every server gets the
    # same value because the suite derives parametrized names from it.
    parser["s3 main"]["storage_classes"] = "REDUCED_REDUNDANCY"
    user("s3 alt", "alt", *alt)
    # Sections the suite reads for features outside this comparison.
    for section in ("s3 tenant", "iam", "iam root", "iam alt root"):
        name = section.replace(" ", "")
        user(section, name, name + "unknownkey", secrets.token_hex(20), tenant="tenant")
    with path.open("w") as f:
        parser.write(f)


def nodes(only):
    """Pytest arguments for some names, or for every file when none is given."""
    folder = "s3tests/functional/"
    if only:
        return [folder + ("" if ".py" in n else "test_s3.py::") + n for n in only]
    return [f"{folder}{name}.py" for name in MODULES]


def run(suite, out, profiles, only=()):
    for profile in profiles:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            copy_suite(suite, root)
            with servers(profile, root / "server") as cfg:
                write_config(root / "suite.conf", cfg)
                env = dict(
                    PATH=os.environ["PATH"],
                    HOME=folder,
                    TZ="UTC",
                    AWS_EC2_METADATA_DISABLED="true",
                    S3TEST_CONF=str(root / "suite.conf"),
                )
                if cfg["is_secure"] == "True":
                    cert = root / "server/cert"
                    if profile.startswith("minio"):
                        cert = root / "server/certs/public.crt"
                    env["REQUESTS_CA_BUNDLE"] = str(cert)
                if not profile.startswith("minio"):
                    # The same client wire model as ceph_extended.py.
                    import ceph_extended

                    if cfg["is_secure"] != "True":
                        ceph_extended.logging_model(root / "models")
                        env["AWS_DATA_PATH"] = str(root / "models")
                report = (out / f"{profile}.xml").resolve()
                command = "-m pytest -p no:cacheprovider -q --tb=short --timeout=120"
                with report.with_suffix(".log").open("w") as log:
                    result = subprocess.run(
                        [sys.executable, *command.split(), "-o", "junit_family=xunit2"]
                        + [f"--junitxml={report}", *nodes(only)],
                        cwd=root,
                        env=env,
                        stdout=log,
                    )
            if result.returncode not in (0, 1):
                raise SystemExit(result.returncode)
            print(profile, len(passed(report)), "passed", flush=True)


def record(reports):
    names = sorted(set().union(*map(passed, reports)))
    header = [
        "# ceph/s3-tests cases that a real MinIO passes. Other files than test_s3.py are named.",
        f"# MinIO: {MINIO}",
        f"# Suite: ceph/s3-tests {SUITE_REF}",
        "# Union of the minio-http, minio-alt and minio-tls profiles of tools/minio_gap.py.",
        "# Regenerate: tools/minio_gap.py run, then tools/minio_gap.py record.",
    ]
    BASELINE.write_text("\n".join(header + names) + "\n")
    print(len(names), "tests recorded")


def exceptions():
    """Reasons for the baseline tests that Cutie does not aim to pass."""
    return dict(line.split("\t", 1) for line in entries(EXCEPTIONS))


def gap(reports, check):
    baseline = set(entries(BASELINE))
    ours = {path: passed(path) for path in reports}
    everything = set().union(*ours.values())
    missing = sorted(baseline - everything)
    print(f"MinIO passes {len(baseline)}; Cutie passes {len(baseline & everything)}")
    for path, names in ours.items():
        print(f"  {Path(path).name}: {len(baseline & names)}")
    print(f"Gap: {len(missing)}")
    known = exceptions()
    for name in missing:
        print("  " + name + (": " + known[name] if name in known else ""))
    # An entry that passes now must leave the list, so that CI guards it.
    if check and set(known) & everything:
        raise SystemExit("Listed as a gap but passes: " + str(set(known) & everything))
    if check and set(missing) - set(known):
        raise SystemExit("Unexplained gap: " + ", ".join(sorted(set(missing) - set(known))))


def verify(suite, out):
    """One server for most cases, and the encrypted one for what is left."""
    names = entries(BASELINE)
    run(suite, out, ["compat"], names)
    reports = [out / "compat.xml"]
    rest = [n for n in names if n not in passed(reports[0])]
    if rest:
        run(suite, out, ["sealed"], rest)
        reports.append(out / "sealed.xml")
    gap(reports, True)


# This case lists a bucket right after an already expired rule was stored and
# expects that nothing has been removed yet.
RACES = {"test_lifecycle_expiration_date"}


def stripe(suite, out):
    """The stripe-v1 engine lacks whole features, so hold what it has reached."""
    names = entries(BASELINE)
    run(suite, out, ["stripe"], names)
    ours = passed(out / "stripe.xml") & set(names)
    # A case that races with the sweep of every second gets one more try.
    again = sorted((set(names) - ours) & RACES)
    if again:
        print("Repeating: " + ", ".join(again))
        (out / "again").mkdir(exist_ok=True)
        run(suite, out / "again", ["stripe"], again)
        ours |= passed(out / "again" / "stripe.xml") & set(names)
    print(f"MinIO passes {len(names)}; stripe-v1 passes {len(ours)}")
    if os.environ.get("CUTIE_GAP_RECORD") == "1":
        header = "# Cases of minio_baseline.txt that the stripe-v1 engine passes.\n"
        STRIPE.write_text(header + "\n".join(sorted(ours)) + "\n")
        return
    held = set(entries(STRIPE))
    if ours - held:
        print("Not recorded yet: " + ", ".join(sorted(ours - held)))
    if held - ours:
        raise SystemExit("stripe-v1 regressions: " + ", ".join(sorted(held - ours)))


if __name__ == "__main__":
    args = sys.argv[1:]
    # Names to repeat, separated by spaces, while working on one of them.
    chosen = os.environ.get("CUTIE_GAP_ONLY", "").split()
    if len(args) >= 4 and args[0] == "run":
        run(Path(args[1]).resolve(), Path(args[2]), args[3:], chosen)
    elif len(args) == 3 and args[0] == "verify":
        verify(Path(args[1]).resolve(), Path(args[2]))
    elif len(args) == 3 and args[0] == "stripe":
        stripe(Path(args[1]).resolve(), Path(args[2]))
    elif len(args) >= 2 and args[0] == "record":
        record(args[1:])
    elif len(args) >= 2 and args[0] == "gap":
        gap([a for a in args[1:] if a != "--check"], "--check" in args)
    else:
        raise SystemExit(__doc__)
