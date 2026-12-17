"""Private index configuration, ordinary key isolation and restart safety."""
from pathlib import Path
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import urlopen

from botocore.exceptions import ClientError
from local_store import start

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from website_index import get_index


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


bucket = "manuals"
config = {"IndexDocument": {"Suffix": "index.html"}}
with tempfile.TemporaryDirectory() as folder:
    with start(folder) as (s3, _, _):
        s3.create_bucket(Bucket=bucket)
        reject("NoSuchWebsiteConfiguration", s3.get_bucket_website, Bucket=bucket)
        s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=config)
        s3.put_object(Bucket=bucket, Key="guide/index.html", Body=b"private guide")
        reject("BadDigest", s3.put_bucket_website, Bucket=bucket,
               WebsiteConfiguration=config, ContentMD5="AAAAAAAAAAAAAAAAAAAAAA==")
        reject("InvalidArgument", s3.put_bucket_website, Bucket=bucket,
               WebsiteConfiguration={"IndexDocument": {"Suffix": "../secret"}})
        reject("MalformedXML", s3.put_bucket_website, Bucket=bucket,
               WebsiteConfiguration={"RedirectAllRequestsTo": {"HostName": "example.invalid"}})
    with start(folder) as (s3, _, _):
        assert s3.get_bucket_website(Bucket=bucket)["IndexDocument"] == config["IndexDocument"]
        for path in ("?website", "/guide/", "/guide/index.html"):
            try:
                with urlopen(f"{s3.meta.endpoint_url}/{bucket}{path}", timeout=5):
                    raise AssertionError("anonymous access to a private website")
            except HTTPError as exc:
                exc.close()
                assert exc.code == 403, exc
        reject("NoSuchKey", s3.get_object, Bucket=bucket, Key="guide/")
        with get_index(s3, bucket, "guide/")["Body"] as body:
            assert body.read() == b"private guide"
        s3.delete_bucket_website(Bucket=bucket)
        s3.delete_bucket_website(Bucket=bucket)
        reject("NoSuchWebsiteConfiguration", get_index, s3=s3, bucket=bucket, directory="guide/")
        with s3.get_object(Bucket=bucket, Key="guide/index.html")["Body"] as body:
            assert body.read() == b"private guide"
