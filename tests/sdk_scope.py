"""Reuse Python's signed denial cases with the other SDKs and check their actual audit records."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from evidence_capacity import verify_publisher
from recovery import secret
from scope_denials import check
from sdk_gaps import verify_gaps


def verify_scope(language, successes, command):
    # Negative calls must never add coverage, even if the SDK returns a spurious 2xx.
    names = json.loads(subprocess.check_output(
        [sys.executable, "tools/s3_inventory.py", "--operations", language]))
    assert names and len(set(names)) == len(names)
    assert set(names) <= successes, (language, "missing successes", sorted(set(names) - successes))

    def run(endpoint, cert, access, password, token, cases):
        requests = []
        for name, limited, missing, expected in cases:
            for params, status, code in ((limited, 403, "AccessDenied"), (missing, *expected)):
                params = params.copy()
                if "CopySource" in params:
                    params["CopySource"] = "allowed/source"
                requests.append(dict(name=name, params=params, status=status, code=code))
        args, env = command(endpoint, cert)
        payload = dict(access=access, manager=password, token=token, admin=secret, cases=requests)
        result = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE, check=True, timeout=100,
                                input=json.dumps(payload, default=lambda data: data.decode("ascii")))
        lines = result.stdout.splitlines()
        assert len(lines) == len(requests)
        observed = {}
        for case, line in zip(requests, lines):
            name, status, code = line.split()
            assert name == case["name"] and int(status) == case["status"], (language, case["name"], line)
            if not name.startswith("Head"):
                assert code == case["code"], (language, name, code, case["code"])
            if status != "403":
                observed[name] = status
        return observed

    print(language, len(names), "operations observed in successful requests", flush=True)
    check(names, run)
    verify_gaps(language, command)
    verify_publisher(language, command)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "javascript"
        env = dict(os.environ, CUTIE_JS_REPORT=str(report))
        subprocess.run([sys.executable, "tests/virtual_host.py"], check=True, env=env, timeout=90)
        subprocess.run(["npm", "--prefix", "tests/js", "test"], check=True, env=env, timeout=120)
        successes = set(report.read_text().splitlines())
    verify_scope("JavaScript", successes, lambda endpoint, cert: (
        ["node", "tests/js/scope.mjs", endpoint], dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))))
