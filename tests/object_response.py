"""A local signed processor can answer exactly one live GET without replacing its source."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import secrets
import base64
import hashlib
import tempfile
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from recovery import secret, server
from sealed_parts import setup


def reject(code, fn, **kw):
    try:
        fn(**kw)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(code)


def exercise(root, directory, bucket):
    item = dict(Bucket=bucket,Key="original")
    token = secrets.token_hex(32)
    params = dict(RequestRoute=bucket, RequestToken=token, Body=b"transformed", StatusCode=200)
    with (root/"audit").open("wb") as audit, server(directory,security=root,error_log=audit) as (admin,_):
        def client():
            return boto3.client("s3",region_name="us-east-1",endpoint_url=admin.meta.endpoint_url,
                aws_access_key_id="test",aws_secret_access_key=secret,verify=str(root/"cert"),
                config=Config(inject_host_prefix=False,signature_version="s3v4",response_checksum_validation="when_required",
                              retries={"max_attempts":0}))
        admin.create_bucket(Bucket=bucket)
        admin.put_object(**item, Body=b"source")
        with closing(client()) as s3, closing(client()) as reader, ThreadPoolExecutor(1) as pool:
            def bind(request, **kw):
                request.headers["x-amz-cutie-transform-token"] = token
            reader.meta.events.register("before-sign.s3.GetObject",bind)
            reject("NoSuchRequest",s3.write_get_object_response,**params)
            pending=pool.submit(reader.get_object,**item, ChecksumMode="ENABLED")
            reject("NoSuchRequest",s3.write_get_object_response,**dict(params,RequestRoute="unrelated"))
            deadline=time.monotonic()+4
            while True:
                if pending.done():
                    pending.result()
                    raise AssertionError("GET completed before processor")
                try:
                    s3.write_get_object_response(**params)
                    break
                except ClientError as exc:
                    if exc.response["Error"]["Code"]!="NoSuchRequest" or time.monotonic()>deadline:
                        raise
                    time.sleep(.05)
            reply=pending.result(timeout=5)
            assert reply["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(b"transformed").digest()).decode()
            assert reply["Body"].read()==b"transformed" and "ETag" not in reply
            reject("NoSuchRequest",s3.write_get_object_response,**params)
            reject("InvalidRequest",reader.get_object,**item)
            assert admin.get_object(**item)["Body"].read()==b"source"
    assert token not in (root/"audit").read_text()
    print("Signed transform callback, wrong route, replay and original object preservation passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "keys"
        setup(root)
        exercise(root, root / "db", "reports")
