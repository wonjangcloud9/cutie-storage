"""Two versions of stripe-v1 share one cluster, as they do during a rolling upgrade.

  stripe_mixed.py --old BINARY

Gateways, shard nodes and collectors of the old binary run beside those of
CUTIE_BIN. Each continues what the other began, both collect garbage, and
nothing that is in use may disappear. tests/stripe_format.py names the oldest
commit that must pass."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from unittest.mock import patch

import recovery
from recovery import release, server
from sealed_parts import setup
from stripe_cluster import Raft, eventually
import stripe_network
from stripe_network import start_node, stop

MIB = 1024**2
BUCKET = dict(Bucket="mixed")


def use(binary):
    recovery.release = stripe_network.release = binary


def write(first, second, name, data):
    """Every kind of record, begun by one version and continued by the other."""
    def put(key, body, client=first, **extra):
        reply = client.put_object(**BUCKET, Key=key, Body=body, **extra)
        data[key, reply.get("VersionId")] = hashlib.sha256(body).hexdigest()

    for n in range(30):
        put(f"{name}/small/{n}", b"%d" % n, (first, second)[n % 2], Metadata={"n": str(n)}, Tagging="a=b")
    put(f"{name}/versions", b"first")
    put(f"{name}/versions", b"second", second)
    put(f"{name}/large", os.urandom(9 * MIB))
    second.put_object_tagging(**BUCKET, Key=f"{name}/large", Tagging={"TagSet": [{"Key": "by", "Value": "other"}]})
    copy = second.copy_object(**BUCKET, Key=f"{name}/copy", CopySource=f"mixed/{name}/large")
    data[f"{name}/copy", copy.get("VersionId")] = data[next(k for k in data if k[0] == f"{name}/large")]
    # The copy shares its pages with an object that goes away.
    put(f"{name}/source", os.urandom(6 * MIB))
    source = next(k for k in data if k[0] == f"{name}/source")
    copy = first.copy_object(**BUCKET, Key=f"{name}/survivor", CopySource=f"mixed/{name}/source")
    data[f"{name}/survivor", copy.get("VersionId")] = data.pop(source)
    second.delete_object(**BUCKET, Key=source[0], VersionId=source[1])

    obj = dict(**BUCKET, Key=f"{name}/parts")
    obj["UploadId"] = first.create_multipart_upload(**obj)["UploadId"]
    parts, whole = [], hashlib.sha256()
    for n, client in enumerate((first, second, first, second), 1):
        body = os.urandom(5 * MIB)
        parts.append(dict(PartNumber=n, ETag=client.upload_part(**obj, PartNumber=n, Body=body)["ETag"]))
        whole.update(body)
    listed = first.list_parts(**obj)["Parts"]
    assert [p["ETag"] for p in listed] == [p["ETag"] for p in parts]
    done = second.complete_multipart_upload(**obj, MultipartUpload={"Parts": parts})
    data[f"{name}/parts", done.get("VersionId")] = whole.hexdigest()


def begin(client, key):
    """An upload that waits while collectors of both versions pass."""
    obj = dict(**BUCKET, Key=key)
    obj["UploadId"] = client.create_multipart_upload(**obj)["UploadId"]
    body = os.urandom(5 * MIB)
    tag = client.upload_part(**obj, PartNumber=1, Body=body)["ETag"]
    return dict(**obj, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]}), hashlib.sha256(body).hexdigest()


def check(clients, data):
    for client in clients:
        for (key, version), digest in data.items():
            got = client.get_object(**BUCKET, Key=key, VersionId=version)["Body"].read()
            assert hashlib.sha256(got).hexdigest() == digest, (key, version)
        keys = {(v["Key"], v["VersionId"]) for p in client.get_paginator("list_object_versions").paginate(**BUCKET)
                for v in p.get("Versions", [])}
        assert keys == set(data), keys ^ set(data)
        assert client.head_object(**BUCKET, Key="old/small/3")["Metadata"] == {"n": "3"}
        for name in {key.split("/")[0] for key, _ in data} & {"old", "new"}:
            tags = client.get_object_tagging(**BUCKET, Key=f"{name}/large")["TagSet"]
            assert tags == [{"Key": "by", "Value": "other"}], tags


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--old", required=True, type=lambda p: str(Path(p).resolve()))
    args = parser.parse_args()
    if not __debug__:
        parser.error("Enable assertions")
    with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ), ExitStack() as stack:
        root = Path(folder).resolve()
        profile, key = root / "tls", root / "nodes.key"
        setup(profile)
        key.write_bytes(os.urandom(32))
        raft = Raft(root, stack)
        config = profile / "profile.json"
        config.write_text(json.dumps(dict(json.loads(config.read_text()), certificate=str(root / "server.pem"),
                                          private_key=str(root / "server.key"))))
        shutil.copyfile(root / "ca.pem", profile / "cert")
        os.environ["CUTIE_STRIPE_GC_SECONDS"] = "0"
        use(args.old)
        started = [start_node(stack, root / f"node-{i}", key, i) for i in range(3)]
        os.environ.update(
            CUTIE_ENGINE="stripe-v1", CUTIE_ETCD_NAMESPACE="mixed", CUTIE_NODE_KEY_FILE=str(key),
            CUTIE_STRIPE_NODES=json.dumps([address for _, address in started]),
            CUTIE_ETCD_ENDPOINTS=json.dumps(raft.clients), CUTIE_SECURITY_FILE=str(config))

        def gateway(binary, name, collect="0"):
            """A process with its own lifetime."""
            path = root / name
            path.mkdir()
            use(binary)
            subprocess.run([binary, "--attach-stripes"], env=dict(os.environ, CUTIE_DATA=str(path)),
                           check=True, timeout=30, capture_output=True)
            life = stack.enter_context(ExitStack())
            with patch.dict(os.environ, CUTIE_STRIPE_GC_SECONDS=collect, CUTIE_STRIPE_REPAIR_SECONDS="5"):
                return life.enter_context(server(path, security=profile, read_timeout=60))[0], life

        def garbage():
            shards = {f.stem for i in range(3) for f in (root / f"node-{i}").glob("*.shard")}
            return len(shards)

        def swept(client):
            """Wait until a collector has removed a deleted object."""
            count = garbage()
            reply = client.put_object(**BUCKET, Key="garbage", Body=os.urandom(5 * MIB))
            client.delete_object(**BUCKET, Key="garbage", VersionId=reply["VersionId"])
            assert garbage() > count

            def gone():
                assert garbage() <= count, (garbage(), count)

            eventually(gone, 60)

        old, old_life = gateway(args.old, "old")
        old.create_bucket(**BUCKET)
        old.put_bucket_versioning(**BUCKET, VersioningConfiguration={"Status": "Enabled"})
        new, new_life = gateway(str(release), "new")
        data = {}
        write(old, new, "old", data)
        write(new, old, "new", data)
        waiting = [begin(client, f"waiting/{n}") for n, client in enumerate((old, new))]
        check((old, new), data)

        # Replace the nodes one by one. Data written meanwhile is completed later.
        for i in range(3):
            stop(started[i][0])
            write(new, old, f"node{i}", data)
            use(str(release))
            started[i] = start_node(stack, root / f"node-{i}", key, i, started[i][1])
            _, life = gateway(str(release) if i else args.old, f"repair{i}")
            time.sleep(8)
            life.close()
            check((old, new), data)

        for name, binary in (("old", args.old), ("new", str(release))):
            _, life = gateway(binary, f"collect-{name}", collect="1")
            swept(new if name == "old" else old)
            life.close()
            check((old, new), data)
        for (upload, digest), client in zip(waiting, (new, old)):
            done = client.complete_multipart_upload(**upload)
            data[upload["Key"], done["VersionId"]] = digest
        check((old, new), data)
        old_life.close()
        new_life.close()
        last, _ = gateway(str(release), "last", collect="1")
        swept(last)
        check((last,), data)
    print(f"Two versions shared a cluster, {len(data)} objects intact after collections by both")


if __name__ == "__main__":
    main()
