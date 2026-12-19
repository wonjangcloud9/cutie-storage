"""SSE-C on the default engine: customer keys wrap per-body keys and are never stored."""
import base64
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server

os.environ["CUTIE_SEAL_BODIES"] = "1"
os.environ["CUTIE_SCRUB_MIB_PER_MINUTE"] = "1048576"

KEY = os.urandom(32)
OTHER = os.urandom(32)
SSE = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=KEY)
WRONG = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=OTHER)


def fails(fn, **args):
    try:
        fn(**args)
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"{fn.__name__} was allowed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[])))
        small = b"secret report"
        large = os.urandom(3 * 1024 * 1024 + 17)
        md5 = base64.b64encode(hashlib.md5(KEY).digest()).decode()

        with (root / "log").open("w") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            s3.create_bucket(Bucket="vault")
            blocked = lambda: s3.get_bucket_encryption(Bucket="vault")["ServerSideEncryptionConfiguration"][
                "Rules"][0]["BlockedEncryptionTypes"]["EncryptionType"]
            assert blocked() == ["SSE-C"]
            assert fails(s3.put_object, Bucket="vault", Key="small", Body=small, **SSE) == ("AccessDenied", 403)
            rule = lambda kind: dict(ServerSideEncryptionConfiguration=dict(Rules=[dict(
                ApplyServerSideEncryptionByDefault=dict(SSEAlgorithm="AES256"),
                BlockedEncryptionTypes=dict(EncryptionType=[kind]))]))
            s3.put_bucket_encryption(Bucket="vault", **rule("NONE"))
            assert blocked() == ["NONE"]
            print("SSE-C writes were blocked by default and allowed with BlockedEncryptionTypes NONE")
            put = s3.put_object(Bucket="vault", Key="small", Body=small, **SSE)
            assert put["SSECustomerAlgorithm"] == "AES256" and put["SSECustomerKeyMD5"] == md5, put
            assert "ServerSideEncryption" not in put
            s3.put_object(Bucket="vault", Key="large", Body=large, **SSE)
            got = s3.get_object(Bucket="vault", Key="small", **SSE)
            assert got["Body"].read() == small and got["SSECustomerKeyMD5"] == md5
            assert s3.get_object(Bucket="vault", Key="large", **SSE)["Body"].read() == large
            ranged = s3.get_object(Bucket="vault", Key="large", Range="bytes=1048570-2097160", **SSE)
            assert ranged["Body"].read() == large[1048570:2097161]
            head = s3.head_object(Bucket="vault", Key="large", **SSE)
            assert head["ContentLength"] == len(large) and head["SSECustomerAlgorithm"] == "AES256"
            print("PUT, GET, ranged GET of 3 MiB and HEAD worked with the customer key")

            assert fails(s3.get_object, Bucket="vault", Key="small") == ("InvalidRequest", 400)
            assert fails(s3.head_object, Bucket="vault", Key="small")[1] == 400
            assert fails(s3.get_object, Bucket="vault", Key="small", **WRONG) == ("AccessDenied", 403)
            assert fails(s3.head_object, Bucket="vault", Key="large", **WRONG)[1] == 403
            s3.put_object(Bucket="vault", Key="plain", Body=b"open")
            assert fails(s3.get_object, Bucket="vault", Key="plain", **SSE) == ("InvalidRequest", 400)
            print("Missing and wrong keys were refused, and a key for a plain object was refused")

            # Given an explicit MD5, botocore sends both values as they are.
            bad_md5 = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=base64.b64encode(KEY).decode(),
                           SSECustomerKeyMD5=base64.b64encode(b"0" * 16).decode())
            result = fails(s3.put_object, Bucket="vault", Key="bad", Body=b"x", **bad_md5)
            assert result == ("InvalidArgument", 400), result
            short = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=base64.b64encode(KEY[:16]).decode(),
                         SSECustomerKeyMD5=base64.b64encode(hashlib.md5(KEY[:16]).digest()).decode())
            assert fails(s3.put_object, Bucket="vault", Key="bad", Body=b"x", **short) == ("InvalidArgument", 400)
            print("A key MD5 that does not match and a 128-bit key were refused")

            assert fails(s3.copy_object, Bucket="vault", Key="copy",
                         CopySource=dict(Bucket="vault", Key="small"))[0] == "InvalidRequest"
            assert fails(s3.create_multipart_upload, Bucket="vault", Key="mp", **SSE)[1] in (400, 403, 501)
            assert fails(s3.put_bucket_versioning, Bucket="vault",
                         VersioningConfiguration=dict(Status="Enabled"))[0] == "InvalidRequest"
            s3.create_bucket(Bucket="history")
            s3.put_bucket_encryption(Bucket="history", **rule("NONE"))
            s3.put_bucket_versioning(Bucket="history", VersioningConfiguration=dict(Status="Enabled"))
            assert fails(s3.put_object, Bucket="history", Key="k", Body=b"x", **SSE)[0] == "InvalidBucketState"
            print("Copy, multipart, enabling versioning and versioned buckets refused SSE-C objects")

            s3.put_object(Bucket="vault", Key="small", Body=b"replaced in clear")
            assert s3.get_object(Bucket="vault", Key="small")["Body"].read() == b"replaced in clear"
            s3.put_object(Bucket="vault", Key="small", Body=small, **SSE)
            print("An SSE-C object could be overwritten without its key, like S3")
            s3.put_bucket_encryption(Bucket="vault", **rule("SSE-C"))
            assert fails(s3.put_object, Bucket="vault", Key="later", Body=b"x", **SSE) == ("AccessDenied", 403)
            assert s3.get_object(Bucket="vault", Key="small", **SSE)["Body"].read() == small
            s3.put_bucket_encryption(Bucket="vault", **rule("NONE"))
            s3.delete_bucket_encryption(Bucket="vault")
            assert blocked() == ["SSE-C"]
            print("Blocking again stopped new SSE-C writes but kept existing objects readable")
            time.sleep(12)

        with (root / "log").open("a") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            assert s3.get_object(Bucket="vault", Key="large", **SSE)["Body"].read() == large
            assert fails(s3.get_object, Bucket="vault", Key="large", **WRONG)[1] == 403
            s3.delete_object(Bucket="vault", Key="large")
            assert fails(s3.head_object, Bucket="vault", Key="large", **SSE)[1] == 404
            print("After a restart the key still opened the object, and delete needed no key")

        log = (root / "log").read_text()
        assert "stored body does not match" not in log, "scrub must skip SSE-C bodies, not flag them"
        for secret in (base64.b64encode(KEY).decode(), KEY.hex(), md5):
            assert secret not in log
        print("Scrub did not flag SSE-C bodies, and logs hold neither the key nor its MD5")
