"""Compare listing costs against a pre-checksum-listing server, using only fixture data."""

import argparse
from pathlib import Path
from shutil import copytree
from statistics import median
from subprocess import DEVNULL
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from sealed_parts import setup

import recovery

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "previous", type=Path, help="pre-change server executable (52cafde)"
)
args = parser.parse_args()
with TemporaryDirectory() as t:
    root = Path(t)
    prev = args.previous.resolve(strict=True)
    config = setup(root / "secured")
    bucket = {"Bucket": "collection"}
    with (
        patch("recovery.release", prev),
        recovery.server(root / "old", security=config.parent, error_log=DEVNULL) as (
            client,
            _,
        ),
    ):
        client.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        for k in range(1000):
            client.put_object(
                **bucket,
                Key=f"private/{k:04}",
                Body=k.to_bytes(4, "big"),
                ChecksumAlgorithm="SHA256",
            )
    results = {}
    # Reverse the order for the second pair. Discard one warm-up per request type.
    for n, (rev, exe) in enumerate(
        [
            ("old", prev),
            ("new", recovery.release),
            ("new", recovery.release),
            ("old", prev),
        ]
    ):
        with (
            patch("recovery.release", exe),
            recovery.server(
                copytree(root / "old", root / str(n)),
                security=config.parent,
                error_log=DEVNULL,
            ) as (client, _),
        ):
            for method, name in [
                (client.list_objects, "V1"),
                (client.list_objects_v2, "V2"),
                (client.list_object_versions, "versions"),
            ]:
                for step in range(6):
                    t0 = perf_counter()
                    r = method(**bucket, MaxKeys=1000)
                    elapsed = (perf_counter() - t0) * 1000
                    rows = r.get("Versions", r.get("Contents"))
                    assert len(rows) == 1000 and not r["IsTruncated"]
                    if rev == "new":
                        assert all(
                            entry["ChecksumAlgorithm"] == ["SHA256"]
                            and entry["ChecksumType"] == "FULL_OBJECT"
                            for entry in rows
                        )
                    else:
                        assert all(
                            "ChecksumAlgorithm" not in entry
                            and "ChecksumType" not in entry
                            for entry in rows
                        )
                    if step:
                        results.setdefault((rev, name), []).append(
                            (
                                elapsed,
                                int(
                                    r["ResponseMetadata"]["HTTPHeaders"][
                                        "content-length"
                                    ]
                                ),
                            )
                        )
    for (rev, name), values in results.items():
        print(
            "1000 rows",
            rev,
            name,
            "median ms",
            round(median(x[0] for x in values), 2),
            "bytes",
            values[0][1],
        )
