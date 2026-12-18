"""Check authenticated metric counters and encrypted, transactional metadata exports."""

from base64 import b64encode
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from unittest.mock import patch
from urllib.request import Request, urlopen

from botocore.exceptions import ClientError
from object_response import exercise
from recovery import release, secret, server
from sealed_parts import setup


def reject(code, call, **params):
    try:
        call(**params)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(call)


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
    root = Path(folder).resolve()
    profile = root / "tls"
    setup(profile)
    catalog = root / "catalog"
    volumes = [root / str(i) for i in range(3)]
    for p in [catalog, *volumes]:
        p.mkdir()
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(profile / "profile.json"),
        CUTIE_VOLUMES=json.dumps(list(map(str, volumes))),
    )
    if os.environ.get("CUTIE_TEST_RAFT"):
        del os.environ["CUTIE_VOLUMES"]
    bucket = dict(Bucket="reports")
    obj = dict(**bucket, Key="transactions/one")
    rule = dict(**bucket, Id="transaction")
    prefix = {"Prefix": "transactions/"}
    subprocess.run([release, "--init-stripes"], check=True)
    exercise(profile, catalog, "responses")
    with server(catalog, security=profile) as (s3, _):
        s3.create_bucket(Bucket="basic-operations")
        basic = dict(Bucket="basic-operations", Key="temp")
        s3.head_bucket(Bucket=basic["Bucket"])
        session = dict(**basic, UploadId=s3.create_multipart_upload(**basic)["UploadId"])
        assert not s3.list_parts(**session).get("Parts")
        s3.abort_multipart_upload(**session)
        s3.put_object(**basic, Body=b"test")
        result = s3.delete_objects(Bucket=basic["Bucket"], Delete={"Objects": [{"Key": "temp"}]})
        assert result["Deleted"][0]["Key"] == "temp" and not result.get("Errors")
        s3.delete_bucket(Bucket=basic["Bucket"])
        s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
        legacy = dict(
            ID="old",
            Prefix="old/",
            Status="Disabled",
            AbortIncompleteMultipartUpload=dict(DaysAfterInitiation=7),
        )
        s3.put_bucket_lifecycle(**bucket, LifecycleConfiguration=dict(Rules=[legacy]))
        assert s3.get_bucket_lifecycle(**bucket)["Rules"] == [legacy]
        s3.put_bucket_metrics_configuration(
            **rule, MetricsConfiguration=dict(Id=rule["Id"], Filter=prefix)
        )
        assert s3.get_bucket_metrics_configuration(**rule)["MetricsConfiguration"]["Filter"] == prefix
        assert (
            s3.list_bucket_metrics_configurations(**bucket)["MetricsConfigurationList"][0]["Id"]
            == rule["Id"]
        )
        s3.put_bucket_analytics_configuration(
            **rule, AnalyticsConfiguration=dict(Id=rule["Id"], Filter=prefix, StorageClassAnalysis={})
        )
        assert (
            s3.get_bucket_analytics_configuration(**rule)["AnalyticsConfiguration"]["Filter"] == prefix
        )
        assert (
            s3.list_bucket_analytics_configurations(**bucket)["AnalyticsConfigurationList"][0]["Id"]
            == rule["Id"]
        )
        config = dict(JournalTableConfiguration=dict(RecordExpiration={"Expiration": "DISABLED"}))
        s3.create_bucket_metadata_configuration(**bucket, MetadataConfiguration=config)
        reject(
            "OperationAborted",
            s3.create_bucket_metadata_configuration,
            **bucket,
            MetadataConfiguration=config,
        )
        reject("NoSuchConfiguration", s3.delete_bucket_metadata_table_configuration, **bucket)
        enabled = {"ConfigurationState": "ENABLED"}
        s3.update_bucket_metadata_inventory_table_configuration(
            **bucket, InventoryTableConfiguration=enabled
        )
        s3.update_bucket_metadata_annotation_table_configuration(
            **bucket, AnnotationTableConfiguration=enabled
        )
        s3.update_bucket_metadata_journal_table_configuration(
            **bucket,
            JournalTableConfiguration={"RecordExpiration": {"Expiration": "ENABLED", "Days": 7}},
        )
        first = s3.put_object(**obj, Body=b"previous")["VersionId"]
        s3.put_object(**obj, Body=b"new")
        s3.put_object_annotation(**obj, AnnotationName="review", AnnotationPayload=b"confidential")
        reject("PreconditionFailed", s3.put_object, **obj, Body=b"conflict", IfNoneMatch="*")
        s3.delete_object(**obj, VersionId=first)
        headers = {"Authorization": "Basic " + b64encode(f"test:{secret}".encode()).decode()}
        request = Request(s3.meta.endpoint_url + "/_cutie/metrics", headers=headers)
        with urlopen(request, context=ssl.create_default_context(cafile=profile / "cert")) as response:
            metrics = response.read()
        assert b'filter_id="transaction",status="4xx"} 1' in metrics, metrics
    report = subprocess.check_output([release, "--stripe-report", bucket["Bucket"]])
    assert b"confidential" not in report
    rows = json.loads(report)
    assert [e["event"] for e in rows["journal"]] == ["CREATE", "CREATE", "DELETE"], rows
    assert rows["inventory"][0]["size"] == 3 and len(rows["inventory"]) == 1
    assert rows["annotations"][0]["name"] == "review"
    assert rows["analytics"]["transaction"] == {"objects": 1, "bytes": 3}
    with server(catalog, security=profile) as (s3, _):
        result = s3.get_bucket_metadata_configuration(**bucket)["GetBucketMetadataConfigurationResult"]
        assert (
            result["MetadataConfigurationResult"]["InventoryTableConfigurationResult"][
                "ConfigurationState"
            ]
            == "ENABLED"
        )
        s3.delete_bucket_metadata_configuration(**bucket)
        dest = dict(
            TableBucketArn="arn:aws:s3tables:us-east-1:000000000000:bucket/local", TableName="records"
        )
        s3.create_bucket_metadata_table_configuration(
            **bucket, MetadataTableConfiguration={"S3TablesDestination": dest}
        )
        assert (
            s3.get_bucket_metadata_table_configuration(**bucket)[
                "GetBucketMetadataTableConfigurationResult"
            ]["Status"]
            == "ACTIVE"
        )
        s3.delete_bucket_metadata_table_configuration(**bucket)
        s3.delete_bucket_metrics_configuration(**rule)
        s3.delete_bucket_analytics_configuration(**rule)
    print(
        "Transactional journal, encrypted analytics, metadata inventory, annotation redaction and filtered counters passed"
    )
