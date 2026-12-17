"""Compare mixed version histories against actual write receipts, including a split key."""

import argparse
import os
import runpy
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import boto3
from replicate_versions import login, profile

from recovery import server


def api(tool):
    with patch.object(sys, "path", [str(Path(tool).parent), *sys.path]):
        return runpy.run_path(str(tool))


class Count:
    def __init__(self, client, damage=None):
        self.client = client
        self.damage = damage
        self.bulk = self.single = 0

    def list_object_versions(self, **opts):
        response = self.client.list_object_versions(**opts)
        if opts["MaxKeys"] == 1:
            self.single += 1
            if self.damage == "changed":
                row = (response.get("Versions") or response["DeleteMarkers"])[0]
                row["VersionId"] = "different"
        else:
            self.bulk += 1
            if self.damage == "cursor":
                response["NextVersionIdMarker"] = "old"
            if self.damage == "latest":
                response["DeleteMarkers"][0]["IsLatest"] = False
            if self.damage == "duplicate":
                response["DeleteMarkers"][1]["VersionId"] = response["DeleteMarkers"][0]["VersionId"]
        return response


def exercise(root, previous):
    keys = root / "keys"
    secret = profile(keys, "replica_reader")
    bucket = "archive"
    expected = {}
    before = "docs/a"
    split = "docs/b 한글 + %"
    after = "docs/c"
    tool = api("tools/replicate_versions.py")
    with server(root / "src", security=keys, error_log=subprocess.DEVNULL) as (source, _):
        source.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)

        def write(key, marker):
            args = dict(Bucket=bucket, Key=key)
            result = source.delete_object(**args) if marker else source.put_object(**args, Body=b"small")
            expected.setdefault(key, []).append((result["VersionId"], marker))

        for _ in range(254):
            write(before, True)
        for marker in (False, True, False, True, False):
            write(split, marker)
        for _ in range(765):
            write(after, True)
        src = login(source, keys, "replica_reader", secret)
        with closing(
            boto3.client(
                "s3",
                endpoint_url=source.meta.endpoint_url,
                verify=str(keys / "cert"),
                region_name="us-east-1",
                aws_access_key_id=src["ACCESS_KEY_ID"],
                aws_secret_access_key=src["SECRET_ACCESS_KEY"],
                aws_session_token=src["SESSION_TOKEN"],
            )
        ) as client:

            def run(module):
                counted = Count(client)
                stamps = {}
                started = time.monotonic()
                rows = module["history"](counted, bucket, "docs/", stamps)
                elapsed = time.monotonic() - started
                assert (
                    len(stamps) == 1024
                    and {k: [(r["version"], r["marker"]) for r in group] for k, group in rows.items()}
                    == expected
                )
                print(
                    f"1024 receipts, {counted.bulk} bulk and {counted.single} single ListObjectVersions, {elapsed:.3f} seconds"
                )
                return rows, stamps, counted

            rows, stamps, counted = run(tool)
            assert counted.bulk == 4 and counted.single == 5
            if previous:
                old, dates, _ = run(api(previous))
                assert (old, dates) == (rows, stamps)
            for damage in ("changed", "cursor", "latest", "duplicate"):
                try:
                    tool["history"](Count(client, damage), bucket, "docs/")
                except tool["ReplayError"]:
                    pass
                else:
                    raise AssertionError(damage)
            write(after, True)
            try:
                tool["history"](client, bucket, "docs/")
            except tool["ReplayError"] as error:
                assert "excessive history" in str(error)
            else:
                raise AssertionError("history bound not enforced")
            print(
                "Mixed key across two pages, bad cursor, latest flag, duplicate, changed version and 1025-row rejection verified"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-tool")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CUTIE_SEAL_BODIES="1"):
        exercise(Path(tmp), args.previous_tool)
