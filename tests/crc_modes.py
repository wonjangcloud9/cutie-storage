"""Independent CRC32 and CRC32C reference for both multipart modes."""

import os
from unittest.mock import patch
from pathlib import Path
import tempfile
import zlib

from botocore.exceptions import ClientError
from crc_reference import crc32c, encode
from local_store import start


def listed(s3, obj, algorithm, mode):
    query = dict(Bucket=obj["Bucket"], Prefix=obj["Key"], OptionalObjectAttributes=["RestoreStatus"])
    for api in (s3.list_objects, s3.list_objects_v2, s3.list_object_versions):
        page = api(**query)
        item, = page.get("Contents", page.get("Versions"))
        assert item["Key"] == obj["Key"] and "RestoreStatus" not in item
        assert item["ChecksumAlgorithm"] == [algorithm] and item["ChecksumType"] == mode
        try:
            api(**dict(query, OptionalObjectAttributes=["Unknown"]))
        except ClientError as error:
            assert error.response["Error"]["Code"] == "InvalidArgument"
        else:
            raise AssertionError("unknown listing attribute accepted")


body = b"123456789"
assert crc32c(body) == 0xE3069283
bucket = dict(Bucket="archive")
blocks = [b"z" * (5 * 1024**2), body]
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "crc"
    with patch.dict(os.environ, AWS_REQUEST_CHECKSUM_CALCULATION="when_required"), start(path) as (s3, _, _):
        s3.create_bucket(**bucket)
        source = dict(**bucket, Key="automatic")
        target = dict(**bucket, Key="automatic-copy")
        automatic = s3.put_object(**source, Body=body)
        assert automatic["ChecksumCRC64NVME"] == "rosUhgp5mIg="
        upload = s3.create_multipart_upload(**target)
        session = dict(**target, UploadId=upload["UploadId"])
        part = s3.upload_part_copy(**session, PartNumber=7, CopySource=source)["CopyPartResult"]
        args = dict(**session, MultipartUpload={"Parts": [dict(PartNumber=7, ETag=part["ETag"])]})
        try:
            s3.complete_multipart_upload(**args, ChecksumCRC64NVME="AAAAAAAAAAA=")
        except ClientError as error:
            assert error.response["Error"]["Code"] == "BadDigest"
        else:
            raise AssertionError("ignored wrong complete checksum")
        result = s3.complete_multipart_upload(**args)
        assert result["ChecksumCRC64NVME"] == "rosUhgp5mIg=" and result["ChecksumType"] == "FULL_OBJECT"
        listed(s3, target, "CRC64NVME", "FULL_OBJECT")
        attrs = s3.get_object_attributes(**target, ObjectAttributes=["Checksum", "ObjectParts"])
        assert attrs["ObjectParts"]["Parts"][0]["ChecksumCRC64NVME"] == "rosUhgp5mIg="
        assert attrs["ObjectParts"]["Parts"][0]["PartNumber"] == 7
        assert (
            s3.copy_object(**bucket, Key="roundtrip", CopySource=target)["CopyObjectResult"][
                "ChecksumCRC64NVME"
            ]
            == "rosUhgp5mIg="
        )
    with start(path) as (s3, _, _):
        assert s3.head_object(**target, ChecksumMode="ENABLED")["ChecksumCRC64NVME"] == "rosUhgp5mIg="
        for name, digest in [("CRC32", zlib.crc32), ("CRC32C", crc32c)]:
            field = "Checksum" + name
            values = [digest(block) for block in blocks]
            composite = encode(digest(b"".join(v.to_bytes(4, "big") for v in values))) + "-2"
            full = encode(digest(b"".join(blocks)))
            for mode, expected in [("FULL_OBJECT", full), ("COMPOSITE", composite)]:
                obj = dict(**bucket, Key=name + mode)
                put = s3.put_object(**obj, Body=body, **{field: encode(values[1])})
                assert put[field] == encode(values[1])
                created = s3.create_multipart_upload(**obj, ChecksumAlgorithm=name, ChecksumType=mode)
                session = dict(**obj, UploadId=created["UploadId"])
                parts = []
                for number, (block, value) in enumerate(zip(blocks, values), 1):
                    result = s3.upload_part(
                        **session, PartNumber=number, Body=block, **{field: encode(value)}
                    )
                    assert result[field] == encode(value)
                    parts.append(dict(PartNumber=number, ETag=result["ETag"], **{field: encode(value)}))
                page = s3.list_parts(**session)
                assert page["ChecksumAlgorithm"] == name and page["ChecksumType"] == mode
                assert [p[field] for p in page["Parts"]] == list(map(encode, values))
                args = dict(**session, MultipartUpload={"Parts": parts}, ChecksumType=mode)
                try:
                    s3.complete_multipart_upload(**args, **{field: encode(0)})
                except ClientError as error:
                    assert error.response["Error"]["Code"] == "BadDigest"
                else:
                    raise AssertionError("published incorrect checksum")
                assert s3.get_object(**obj)["Body"].read() == body
                result = s3.complete_multipart_upload(**args, **{field: expected})
                listed(s3, obj, name, mode)
                assert result[field] == expected and result["ChecksumType"] == mode
                attrs = s3.get_object_attributes(**obj, ObjectAttributes=["Checksum", "ObjectParts"])
                assert attrs["Checksum"] == {field: expected, "ChecksumType": mode}
                assert [p[field] for p in attrs["ObjectParts"]["Parts"]] == list(map(encode, values))
                head = s3.head_object(**obj, ChecksumMode="ENABLED")
                assert head[field] == expected and head["ChecksumType"] == mode
                copy = s3.copy_object(**bucket, Key="copy", CopySource=obj)["CopyObjectResult"]
                assert copy[field] == full and copy["ChecksumType"] == "FULL_OBJECT"
        for name, value in [("CRC32C", encode(crc32c(body))), ("CRC64NVME", "rosUhgp5mIg=")]:
            field = "Checksum" + name
            note = dict(**obj, AnnotationName="note." + name)
            result = s3.put_object_annotation(**note, AnnotationPayload=body, **{field: value})
            assert result[field] == value
            try:
                s3.put_object_annotation(**note, AnnotationPayload=b"wrong", **{field: value})
            except ClientError as error:
                assert error.response["Error"]["Code"] == "BadDigest"
            else:
                raise AssertionError("accepted invalid annotation digest")
        dest = dict(**bucket, Key="with-notes")
        s3.copy_object(**dest, CopySource=obj)
    with start(path) as (s3, _, _):
        for name, value in [("CRC32C", encode(crc32c(body))), ("CRC64NVME", "rosUhgp5mIg=")]:
            got = s3.get_object_annotation(**dest, AnnotationName="note." + name, ChecksumMode="ENABLED")
            assert got["Checksum" + name] == value and got["AnnotationPayload"].read() == body
        field = "ChecksumCRC32C"
        result = s3.get_object(**obj, ChecksumMode="ENABLED")
        assert result[field] == expected and result["Body"].read() == b"".join(blocks)
print("CRC32 and CRC32C full/composite multipart, rollback, attributes and copy passed")
