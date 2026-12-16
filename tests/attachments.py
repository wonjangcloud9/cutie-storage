"""S3 attachment compatibility and integrity on disposable stores."""
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from botocore.exceptions import ClientError
from local_store import binary, start


def reject(code, action, **args):
    try:
        action(**args)
    except ClientError as error:
        assert error.response["Error"]["Code"] == code, error
    else:
        raise AssertionError(f"expected {code}")


def signed_source_required(url, source):
    # A regular presigned upload grants no copy permission.
    try:
        urlopen(Request(url, data=b"", method="PUT", headers={"x-amz-copy-source": source}), timeout=4)
    except HTTPError as error:
        assert error.code == 403, error
        error.close()
    else:
        raise AssertionError("unsigned copy header accepted")


def inconsistent(request, **kwargs):
    if "x-amz-sdk-checksum-algorithm" in request.headers:
        del request.headers["x-amz-sdk-checksum-algorithm"]
    request.headers["x-amz-sdk-checksum-algorithm"] = "SHA256"


def response_headers(s3, obj, version):
    expires = datetime(2030, 1, 1, tzinfo=timezone.utc)
    expected = dict(ContentDisposition='attachment; filename="view + 1.txt"', ContentType="text/plain",
                    ContentLanguage="fr", CacheControl="no-store", ContentEncoding="identity", Expires=expires)
    params = dict(**obj, VersionId=version["VersionId"], **{"Response" + k: v for k, v in expected.items()})
    for call in (s3.head_object, s3.get_object):
        result = call(**params)
        assert result["ETag"] == version["ETag"] and result["VersionId"] == version["VersionId"]
        assert all(result[k] == v for k, v in expected.items())
        if "Body" in result:
            assert result["Body"].read() == b"one"
    url = s3.generate_presigned_url("head_object", Params=params)
    with urlopen(Request(url, method="HEAD"), timeout=5) as response:
        assert response.headers["Content-Disposition"] == expected["ContentDisposition"]
        assert response.headers["Expires"] == "Tue, 01 Jan 2030 00:00:00 GMT"
    try:
        urlopen(Request(url.replace("no-store", "public"), method="HEAD"), timeout=5)
    except HTTPError as error:
        assert error.code == 403
        error.close()
    else:
        raise AssertionError("modified presigned response accepted")
    reject("400", s3.head_object, **obj, ResponseContentDisposition="bad\r\nX-Test: 1")
    stored = s3.head_object(**obj)
    assert all(stored[k] == v for k, v in headers.items())
    assert not any(k in stored for k in ("ContentLanguage", "ContentEncoding", "Expires"))


bucket = dict(Bucket="attachments")
obj = dict(**bucket, Key="doc")
headers = dict(CacheControl="private, max-age=30", ContentDisposition='attachment; filename="report.pdf"',
               ContentType="application/pdf", Metadata={"cache-control": "separate", "label": "invoice"})
with tempfile.TemporaryDirectory() as folder:
    with start(folder, Path(os.getenv("CUTIE_PRE_LAYOUT_BIN", binary))) as (s3, _, _):
        s3.create_bucket(**bucket)
        s3.put_object(**obj, Body=b"prior", Metadata={"label": "old"})
    with start(folder) as (s3, _, _):
        assert s3.head_object(**obj)["Metadata"] == {"label": "old"}
        assert s3.get_bucket_location(**bucket).get("LocationConstraint") is None
        assert s3.head_bucket(**bucket)["BucketRegion"] == "us-east-1"
        reject("NoSuchBucket", s3.get_bucket_location, Bucket="absent")
        for key in ["a", "b +/한글", "b +/second", "c", "z"]:
            s3.put_object(**bucket, Key=key, Body=b"x")
        page = s3.list_objects(**bucket, Delimiter="/", MaxKeys=2)
        assert page["IsTruncated"] and page["NextMarker"] == "b +/", page
        assert page["CommonPrefixes"] == [{"Prefix": "b +/"}]
        rest = s3.list_objects(**bucket, Delimiter="/", Marker=page["NextMarker"])
        assert [o["Key"] for o in rest["Contents"]] == ["c", "doc", "z"]
        assert not rest.get("CommonPrefixes")
        pages = list(s3.get_paginator("list_objects").paginate(**bucket, PaginationConfig={"PageSize": 2}))
        assert [o["Key"] for p in pages for o in p["Contents"]] == ["a", "b +/second", "b +/한글", "c", "doc", "z"]
        assert "NextMarker" not in pages[0]
        assert not s3.list_objects(**bucket, MaxKeys=0).get("Contents")
        s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        first = s3.put_object(**obj, Body=b"one", **headers)
        response_headers(s3, obj, first)
        copied = dict(**bucket, Key="copied")
        s3.copy_object(**copied, CopySource=obj)
        assert s3.head_object(**copied)["ContentDisposition"] == headers["ContentDisposition"]
        s3.copy_object(**copied, CopySource=obj, MetadataDirective="REPLACE", CacheControl="no-store")
        view = s3.head_object(**copied)
        assert view["CacheControl"] == "no-store" and "ContentDisposition" not in view and not view["Metadata"]
        allowed = s3.generate_presigned_url("copy_object", Params=dict(**copied, CopySource=obj))
        with urlopen(Request(allowed, data=b"", method="PUT",
                             headers={"x-amz-copy-source": "attachments/doc"}), timeout=4) as response:
            assert response.status == 200 and b"CopyObjectResult" in response.read()
        assert s3.get_object(**copied)["Body"].read() == b"one"
        signed_source_required(s3.generate_presigned_url("put_object", Params=obj), "attachments/a")
        assert s3.get_object(**obj)["Body"].read() == b"one"
        s3.meta.events.register("before-sign.s3.PutObject", inconsistent)
        reject("BadDigest", s3.put_object, **obj, Body=b"bad", ChecksumAlgorithm="CRC32")
        s3.meta.events.unregister("before-sign.s3.PutObject", inconsistent)
        assert s3.head_object(**obj)["VersionId"] == first["VersionId"]
        session = dict(**obj, UploadId=s3.create_multipart_upload(**obj, **headers, ChecksumAlgorithm="CRC32")["UploadId"])
        part = dict(**session, PartNumber=1)
        put = s3.upload_part(**part, Body=b"two", ChecksumAlgorithm="CRC32")
        signed_source_required(s3.generate_presigned_url("upload_part", Params=part), "attachments/a")
        s3.meta.events.register("before-sign.s3.UploadPart", inconsistent)
        reject("BadDigest", s3.upload_part, **part, Body=b"bad", ChecksumAlgorithm="CRC32")
        assert s3.list_parts(**session)["Parts"][0]["ETag"] == put["ETag"]
        s3.complete_multipart_upload(**session, MultipartUpload={"Parts": [
            dict(PartNumber=1, ETag=put["ETag"], ChecksumCRC32=put["ChecksumCRC32"])]})
    with start(folder) as (s3, _, _):
        for version, data in [({"VersionId": first["VersionId"]}, b"one"), ({}, b"two")]:
            for read in (s3.head_object, s3.get_object):
                result = read(**obj, **version)
                assert all(result[k] == v for k, v in headers.items()), result
                if "Body" in result:
                    assert result["Body"].read() == data
        assert s3.head_object(**obj, VersionId="null")["Metadata"] == {"label": "old"}
    print("V1 pagination, bucket location, headers, signed copy and checksum guards passed")
