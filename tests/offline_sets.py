"""Cross-platform encrypted archive rotation using a locally preloaded Linux image."""

import argparse
import io
import json
import subprocess
import tarfile
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from offline import docker
from sealed_parts import OBJ, setup
from sealed_version import call, profile

from recovery import server


def run(root, stack, image, count):
    db = setup(root / "db")
    archive, delivery, renewal = [
        profile(root / n) for n in ("archive", "delivery", "renewal")
    ]
    live = root / "live"
    request = {"bucket": OBJ["Bucket"]}
    with server(live, security=db.parent, error_log=subprocess.DEVNULL) as (s3, _):
        s3.create_bucket(Bucket=OBJ["Bucket"], ObjectLockEnabledForBucket=True)
        held = s3.put_object(**OBJ, Body=b"held", ObjectLockLegalHoldStatus="ON")[
            "VersionId"
        ]
        for n in range(count - 1):
            s3.put_object(**OBJ, Body=n.to_bytes(4, "big"))
        s3.delete_object(**OBJ)
        snap = call(root / "snap", archive, "--snapshot", live / "cutie.db", db)
    source = [root / "snap/cutie.db", snap["snapshot_sha256"], archive]
    started = time.monotonic()
    group = call(
        root / "source",
        delivery,
        "--seal-bucket-versions",
        *source,
        selection=request,
        timeout=600,
    )
    print(
        f"Host sealed {count} versions in {time.monotonic() - started:.3f}s", flush=True
    )
    assert group["versions"] == count
    original = [root / "source/versions", group["manifest_sha256"]]
    volume = docker("volume", "create").decode().strip()
    stack.callback(docker, "volume", "rm", volume)
    flags = [
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v",
        volume + ":/data",
    ]
    shell = [*flags, "--entrypoint", "/bin/bash", image, "-ec"]
    # Transfer only the encrypted set and the two disposable delivery keys.
    packet = io.BytesIO()
    with tarfile.open(fileobj=packet, mode="w") as tar:
        tar.add(original[0], arcname="versions")
        for name in ("delivery", "renewal"):
            config = root / (name + ".json")
            config.write_text(json.dumps({"db_key_file": "/data/" + name}))
            tar.add(config, arcname=config.name)
            tar.add(root / name / "key", arcname=name)
    docker(*shell, "umask 077; cd /data; tar xf -", data=packet.getvalue())
    cli = [
        *flags,
        "-e",
        "CUTIE_SECURITY_FILE=/data/renewal.json",
        "-e",
        "CUTIE_DATA=/data/out",
        image,
    ]
    args = ["/data/versions", original[1], "/data/delivery.json"]
    started = time.monotonic()
    receipt = json.loads(docker(*cli, "--rekey-version-set", *args, timeout=600))
    print(
        f"Linux rekeyed {count} versions in {time.monotonic() - started:.3f}s",
        flush=True,
    )
    pin = receipt["manifest_sha256"]
    compare = "--verify-version-set-rotation"
    proof = json.loads(docker(*cli, compare, *args, "/data/out/versions", pin))
    assert (
        proof["verified"] and proof["versions"] == count and proof["bytes"] == count * 4
    )
    packet = io.BytesIO(docker(*shell, "cd /data/out; tar cf - versions"))
    with tarfile.open(fileobj=packet) as tar:
        tar.extractall(root / "received", filter="data")
    rotated = [root / "received/versions", pin]
    assert call(None, renewal, compare, *original, delivery, *rotated) == proof
    match = call(
        None, renewal, "--check-bucket-versions", *source, *rotated, selection=request
    )
    assert match["verified"] and match["body_versions"] == count
    target = dict(request, key=OBJ["Key"], version_id=held)
    result = call(
        root / "read", renewal, "--recover-from-set", *rotated, selection=target
    )
    assert result["legal_hold"] and (root / "read/body").read_bytes() == b"held"
    print(
        f"{count} versions rotated on isolated Linux, verified on both platforms, oldest held body recovered"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument(
        "--maximum",
        action="store_true",
        help="exercise all ten pages with 10,000 bodies",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder, ExitStack() as cleanup:
        run(
            Path(folder).resolve(), cleanup, args.image, 10000 if args.maximum else 1001
        )
