"""Require a successful Python SDK request for each pinned operation on stripe-v1."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import botocore.session

SUITES = (
    "stripe",
    "stripe_features",
    "stripe_identity",
    "stripe_reports",
    "stripe_events",
    "stripe_network",
    "stripe_tiering",
    "stripe_customer",
    "stripe_lifecycle",
)
# These start their own volumes or nodes.
LOCAL = ("stripe", "stripe_network", "stripe_customer")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output", type=Path, help="Write operation names and the successful test scripts"
    )
    args = parser.parse_args()
    model = botocore.session.get_session().get_service_model("s3")
    coverage = {op: [] for op in model.operation_names}
    if not __debug__ or os.environ.get("PYTHONOPTIMIZE"):
        sys.exit("Assertions must be enabled")
    with tempfile.TemporaryDirectory() as tmp:
        distributed = os.environ.get("CUTIE_TEST_RAFT") == "1"
        suites = [s for s in SUITES if not distributed or s not in LOCAL]
        for suite in suites:
            report = Path(tmp) / suite
            script = f"tests/{suite}.py"
            env = dict(os.environ, CUTIE_OBSERVE_STRIPE="1")
            if distributed:
                env["CUTIE_ETCD_NAMESPACE"] = "test-" + suite
            subprocess.run(
                [sys.executable, "tests/sdk_observer.py", script, report], check=True, env=env
            )
            for line in report.read_text().splitlines():
                operation, status = line.split()
                if status == "success":
                    coverage[operation].append(script)
    missing = [op for op, sources in coverage.items() if not sources]
    if args.output:
        with args.output.open("x") as f:
            json.dump(coverage, f, indent=2, sort_keys=True)
            f.write("\n")
    if missing:
        sys.exit(f"No successful stripe-v1 SDK response for {missing}")
    print(
        f"Successful stripe-v1 responses for {len(coverage)} S3 operations across {len(suites)} suites"
    )


if __name__ == "__main__":
    main()
