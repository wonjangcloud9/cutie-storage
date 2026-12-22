"""SSE-C in stripe-v1 on three TCP nodes: only the client's key opens a body, and
the server repairs damaged shards without it."""
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from botocore.exceptions import ClientError
from recovery import release, server
from sealed_parts import setup
from stripe_network import start_node, stop

MIB = 1024**2
KEYS = [bytes([n]) * 32 for n in (65, 66)]
ALPHA, BETA = (dict(SSECustomerAlgorithm="AES256", SSECustomerKey=k) for k in KEYS)


ARNS = [f"arn:aws:kms:us-east-1:123456789012:key/{n * 8}-1111-1111-1111-111111111111" for n in "12"]


def source(key):
    return {"CopySource" + name: value for name, value in key.items()}


def code(call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as e:
        status = e.response["ResponseMetadata"]["HTTPStatusCode"]
        # HEAD has no body, so botocore reports the status as the code.
        return status
    raise AssertionError("request succeeded")


def exercise(s3, b="customer", large=9 * MIB + 5):
    """Returns the bodies that must still be readable, with their keys."""
    s3.create_bucket(Bucket=b)
    kept = {}

    def read(name, key, body, **extra):
        got = s3.get_object(Bucket=b, Key=name, **key, **extra)
        assert got["Body"].read() == body
        return got

    for name, body in (("empty", b""), ("small", b"private"), ("large", os.urandom(large))):
        put = s3.put_object(Bucket=b, Key=name, Body=body, **ALPHA)
        assert put["SSECustomerAlgorithm"] == "AES256" and "ServerSideEncryption" not in put
        assert put["SSECustomerKeyMD5"] == base64.b64encode(hashlib.md5(KEYS[0]).digest()).decode()
        assert read(name, ALPHA, body)["ETag"] == f'"{hashlib.md5(body).hexdigest()}"'
        assert s3.head_object(Bucket=b, Key=name, **ALPHA)["ContentLength"] == len(body)
        for call in (s3.get_object, s3.head_object):
            assert code(call, Bucket=b, Key=name) == 400
            assert code(call, Bucket=b, Key=name, **BETA) == 400
        kept[name] = (body, ALPHA)
    body = kept["large"][0]
    read("large", ALPHA, body[4 * MIB - 3 : 4 * MIB + 9], Range=f"bytes={4 * MIB - 3}-{4 * MIB + 8}")

    s3.put_object(Bucket=b, Key="plain", Body=b"open")
    assert code(s3.get_object, Bucket=b, Key="plain", **ALPHA) == 400
    kept["plain"] = (b"open", {})

    # Every combination of source and target key, and an in-place key change.
    for name, origin, old, new in (
        ("again", "large", ALPHA, BETA),
        ("opened", "large", ALPHA, {}),
        ("closed", "plain", {}, BETA),
        ("small", "small", ALPHA, BETA),
    ):
        copy = dict(Bucket=b, Key=name, CopySource=dict(Bucket=b, Key=origin), **new)
        if old:
            assert code(s3.copy_object, **copy) == 400
            assert code(s3.copy_object, **copy, **source(BETA)) == 400
        s3.copy_object(**copy, **source(old))
        kept[name] = (kept[origin][0], new)
        read(name, new, kept[name][0])
    assert code(s3.get_object, Bucket=b, Key="small", **ALPHA) == 400

    upload = dict(Bucket=b, Key="parts")
    started = s3.create_multipart_upload(**upload, **ALPHA)
    assert started["SSECustomerAlgorithm"] == "AES256"
    upload["UploadId"] = started["UploadId"]
    chunks = [os.urandom(6 * MIB), b"tail"]
    part = dict(**upload, PartNumber=1)
    assert code(s3.upload_part, **part, Body=chunks[0]) == 400
    assert code(s3.upload_part, **part, Body=chunks[0], **BETA) == 400
    tags = [s3.upload_part(**part, Body=chunks[0], **ALPHA)["ETag"]]
    copied = dict(**upload, PartNumber=2, CopySource=dict(Bucket=b, Key="large"),
                  CopySourceRange="bytes=0-6291455", **source(ALPHA))
    assert code(s3.upload_part_copy, **copied) == 400
    tags.append(s3.upload_part_copy(**copied, **ALPHA)["CopyPartResult"]["ETag"])
    tags.append(s3.upload_part(**upload, PartNumber=3, Body=chunks[1], **ALPHA)["ETag"])
    s3.complete_multipart_upload(**upload, MultipartUpload=dict(
        Parts=[dict(PartNumber=n, ETag=t) for n, t in enumerate(tags, 1)]))
    kept["parts"] = (chunks[0] + body[: 6 * MIB] + chunks[1], ALPHA)
    read("parts", ALPHA, kept["parts"][0])
    assert code(s3.get_object, Bucket=b, Key="parts", **BETA) == 400
    read("parts", ALPHA, chunks[1], PartNumber=3)

    # An upload without a key takes no part with one.
    upload = dict(Bucket=b, Key="mixed")
    upload["UploadId"] = s3.create_multipart_upload(**upload)["UploadId"]
    assert code(s3.upload_part, **upload, PartNumber=1, Body=b"x", **ALPHA) == 400
    s3.abort_multipart_upload(**upload)

    # Versions keep the key they were written with.
    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    first = s3.put_object(Bucket=b, Key="versions", Body=b"one", **ALPHA)["VersionId"]
    s3.put_object(Bucket=b, Key="versions", Body=b"two", **BETA)
    read("versions", ALPHA, b"one", VersionId=first)
    kept["versions"] = (b"two", BETA)

    # A bucket can refuse customer keys. Existing objects stay readable.
    default = [dict(ApplyServerSideEncryptionByDefault=dict(SSEAlgorithm="AES256"))]
    s3.put_bucket_encryption(Bucket=b, ServerSideEncryptionConfiguration=dict(Rules=default))
    assert code(s3.put_object, Bucket=b, Key="blocked", Body=b"x", **ALPHA) == 403
    assert code(s3.create_multipart_upload, Bucket=b, Key="blocked", **ALPHA) == 403
    assert code(s3.copy_object, Bucket=b, Key="blocked", CopySource=dict(Bucket=b, Key="plain"), **ALPHA) == 403
    read("large", ALPHA, body)
    default[0]["BlockedEncryptionTypes"] = dict(EncryptionType=["NONE"])
    s3.put_bucket_encryption(Bucket=b, ServerSideEncryptionConfiguration=dict(Rules=default))
    s3.put_object(Bucket=b, Key="blocked", Body=b"x", **ALPHA)
    return kept


def kms(s3, b="kms"):
    """Named and default KMS keys. Returns the bodies that must stay readable."""
    first, second = (dict(ServerSideEncryption="aws:kms", SSEKMSKeyId=arn) for arn in ARNS)
    s3.create_bucket(Bucket=b)
    kept = {}

    def holds(name, body, arn):
        got = s3.get_object(Bucket=b, Key=name)
        assert got["Body"].read() == body, name
        assert (got["ServerSideEncryption"], got.get("SSEKMSKeyId")) == (("aws:kms", arn) if arn else ("AES256", None)), got
        kept[name] = (body, {})

    body = os.urandom(5 * MIB + 9)
    s3.put_object(Bucket=b, Key="old", Body=b"before the default")
    put = s3.put_object(Bucket=b, Key="named", Body=body, **first)
    assert (put["ServerSideEncryption"], put["SSEKMSKeyId"]) == ("aws:kms", ARNS[0])
    holds("named", body, ARNS[0])
    unknown = dict(first, SSEKMSKeyId=ARNS[0].replace("1111-", "3333-"))
    assert code(s3.put_object, Bucket=b, Key="x", Body=b"x", **unknown) == 403
    for name, target, arn in (("rekeyed", second, ARNS[1]), ("released", {}, None)):
        s3.copy_object(Bucket=b, Key=name, CopySource=dict(Bucket=b, Key="named"), **target)
        holds(name, body, arn)

    def multipart(name, arn, **start):
        upload = dict(Bucket=b, Key=name)
        begun = s3.create_multipart_upload(**upload, **start)
        assert begun["SSEKMSKeyId"] == arn
        upload["UploadId"] = begun["UploadId"]
        tags = [s3.upload_part(**upload, PartNumber=1, Body=body)["ETag"],
                s3.upload_part_copy(**upload, PartNumber=2, CopySource=dict(Bucket=b, Key="named"))["CopyPartResult"]["ETag"]]
        done = s3.complete_multipart_upload(**upload, MultipartUpload=dict(
            Parts=[dict(PartNumber=n, ETag=t) for n, t in enumerate(tags, 1)]))
        assert done["SSEKMSKeyId"] == arn
        holds(name, body + body, arn)

    multipart("parts", ARNS[0], **first)
    pending = dict(Bucket=b, Key="pending")
    pending["UploadId"] = s3.create_multipart_upload(**pending)["UploadId"]
    rule = dict(ApplyServerSideEncryptionByDefault=dict(SSEAlgorithm="aws:kms", KMSMasterKeyID=ARNS[1]))
    default = dict(Bucket=b, ServerSideEncryptionConfiguration=dict(Rules=[rule]))
    assert code(s3.put_bucket_encryption, **default) == 409
    s3.abort_multipart_upload(**pending)
    s3.put_bucket_encryption(**default)
    shown = s3.get_bucket_encryption(Bucket=b)["ServerSideEncryptionConfiguration"]["Rules"][0]
    assert shown["ApplyServerSideEncryptionByDefault"] == rule["ApplyServerSideEncryptionByDefault"]
    s3.put_object(Bucket=b, Key="implied", Body=b"default")
    holds("implied", b"default", ARNS[1])
    s3.copy_object(Bucket=b, Key="moved", CopySource=dict(Bucket=b, Key="old"))
    holds("moved", b"before the default", ARNS[1])
    holds("old", b"before the default", None)
    multipart("default-parts", ARNS[1])
    for other in (first, dict(ServerSideEncryption="AES256"), ALPHA):
        assert code(s3.put_object, Bucket=b, Key="x", Body=b"x", **other) == 403
        assert code(s3.create_multipart_upload, Bucket=b, Key="x", **other) == 403
    versioning = dict(VersioningConfiguration={"Status": "Enabled"})
    assert code(s3.put_bucket_versioning, Bucket=b, **versioning) == 409
    s3.create_bucket(Bucket="history")
    s3.put_bucket_versioning(Bucket="history", **versioning)
    assert code(s3.put_object, Bucket="history", Key="x", Body=b"x", **first) == 409
    assert code(s3.put_bucket_encryption, **dict(default, Bucket="history")) == 409
    s3.delete_bucket_encryption(Bucket=b)
    s3.put_object(Bucket=b, Key="after", Body=b"none")
    holds("after", b"none", None)
    return kept


def verify(s3, kept, b="customer"):
    for name, (body, key) in kept.items():
        assert s3.get_object(Bucket=b, Key=name, **key)["Body"].read() == body, name
        if key:
            assert code(s3.get_object, Bucket=b, Key=name) == 400, name


def main():
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ), ExitStack() as stack:
        root = Path(work).resolve()
        profile, catalog, key = root / "tls", root / "catalog", root / "shard-key"
        setup(profile)
        key.write_bytes(os.urandom(32))
        catalog.mkdir()
        disks = [root / f"node-{i}" for i in range(3)]
        nodes, addrs = zip(*(start_node(stack, d, key, i) for i, d in enumerate(disks)))
        os.environ.update(
            CUTIE_ENGINE="stripe-v1", CUTIE_DATA=str(catalog), CUTIE_NODE_KEY_FILE=str(key),
            CUTIE_STRIPE_NODES=json.dumps(addrs), CUTIE_SECURITY_FILE=str(profile / "profile.json"),
            CUTIE_MINIO_COMPAT="1", CUTIE_NEW_BUCKET_SSE_C="1",
        )

        providers = {}
        for i, arn in enumerate(ARNS):
            path = root / f"kms-{i}"
            path.write_bytes(os.urandom(32))
            providers[arn] = ["/bin/cat", str(path)]
        (root / "kms.json").write_text(json.dumps(providers))
        for name in ("kms-0", "kms-1", "kms.json"):
            (root / name).chmod(0o600)
        os.environ["CUTIE_OBJECT_KMS_CONFIG"] = str(root / "kms.json")

        def run(command):
            return subprocess.run([release, command], capture_output=True, text=True, timeout=60)

        assert run("--init-stripes").returncode == 0
        log = root / "server.log"
        with log.open("wb") as out, server(catalog, security=profile, error_log=out) as (s3, _):
            kept = exercise(s3)
            managed = kms(s3)
        # Nothing the server keeps may reveal the client's key.
        traces = [form for k in KEYS for form in (
            k, k.hex().encode(), base64.b64encode(k), hashlib.md5(k).digest(),
            hashlib.md5(k).hexdigest().encode(), base64.b64encode(hashlib.md5(k).digest()))]
        files = [f for d in (*disks, catalog, log.parent) for f in d.rglob("*")
                 if f.is_file() and f.parent != profile]
        for f in files:
            data = f.read_bytes()
            assert not any(t in data for t in traces), f
        # The scan has no key. It must still find and repair a lost disk and a
        # damaged shard, and it must notice what it cannot repair.
        listing = lambda d: {f.name: f.read_bytes() for f in d.glob("*.shard")}
        clean = run("--scrub-stripes")
        assert clean.returncode == 0 and "repaired=0" in clean.stdout, clean
        before = [listing(d) for d in disks]
        for f in disks[1].glob("*.shard"):
            f.write_bytes(bytes(b ^ 1 for b in f.read_bytes()))
        healed = run("--scrub-stripes")
        assert healed.returncode == 0 and "repaired=0" not in healed.stdout, healed
        after = [listing(d) for d in disks]
        # A shard that no object uses stays damaged. Only an abandoned one may.
        assert after[0] == before[0] and after[2] == before[2]
        repaired = sum(after[1][n] == before[1][n] for n in before[1])
        assert f"repaired={repaired}" in healed.stdout, (repaired, healed)
        with server(catalog, security=profile) as (s3, _):
            verify(s3, kept)
            verify(s3, managed, "kms")
            # A read repairs around a lost node as well.
            stop(nodes[0])
            verify(s3, {n: kept[n] for n in ("small", "large", "parts")})
    print("SSE-C and SSE-KMS reads, copies, multipart, versions, bucket rules and repair without the client key passed")


if __name__ == "__main__":
    main()
