"""Execute the lifecycle rules of the default engine on stripe-v1, across a restart."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from unittest.mock import patch

from recovery import release, server
from sealed_parts import setup
import lifecycle_expiry as shared

with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, shared.settings):
    root = Path(folder).resolve()
    catalog, profile = root / "catalog", root / "tls"
    setup(profile)
    volumes = [root / str(n) for n in range(3)]
    for path in [catalog, *volumes]:
        path.mkdir()
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        CUTIE_VOLUMES=json.dumps(list(map(str, volumes))),
    )
    if os.environ.get("CUTIE_TEST_RAFT"):
        del os.environ["CUTIE_VOLUMES"]
    subprocess.run([release, "--init-stripes"], check=True, capture_output=True, timeout=40)
    rule = dict(Filter={"Prefix": ""}, Expiration={"Days": 1})
    b = dict(Bucket="later")
    with server(catalog, security=profile) as (s3, _):
        shared.exercise(s3)
        # A suspended bucket replaces the null version with a null marker.
        s3.create_bucket(**b)
        for status in ("Enabled", "Suspended"):
            s3.put_bucket_versioning(**b, VersioningConfiguration={"Status": status})
        s3.put_object(**b, Key="null", Body=b"old")
        shared.lifecycle(s3, "later", rule)
        shared.until(lambda: shared.versions(s3, "later", "null") == [("null", True)])
        s3.delete_bucket_lifecycle(**b)
        # More than one commit, with keys between them that must stay.
        for n in range(230):
            s3.put_object(**b, Key=f"many/{n:03}", Body=b"m", Tagging=f"keep={n % 23 == 0}")
        tag = {"Tag": {"Key": "keep", "Value": "False"}}
        shared.lifecycle(s3, "later", dict(rule, Filter=tag))
        kept = [f"many/{n:03}" for n in range(0, 230, 23)]
        shared.until(lambda: shared.keys(s3, "later") == kept)
        s3.delete_bucket_lifecycle(**b)
        s3.put_object(**b, Key="restart", Body=b"r")
        shared.lifecycle(s3, "later", dict(rule, Filter={"Prefix": "restart"}))
    time.sleep(2)
    with server(catalog, security=profile) as (s3, _):
        assert s3.get_bucket_lifecycle_configuration(**b)["Rules"][0]["Expiration"] == {"Days": 1}
        shared.until(lambda: shared.keys(s3, "later") == kept)
    print("Stripe lifecycle expiration, suspended versions, batches and restart passed")
