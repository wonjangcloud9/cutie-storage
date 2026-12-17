// Local DNS override for this test agent only. Preserve Host, SNI and certificate checks.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { Agent } from "node:https";
import { observe } from "./observe.mjs";
import { S3 } from "@aws-sdk/client-s3";

const { endpoint, credentials, part, admin } = JSON.parse(readFileSync(0, "utf8"));
const seen = new Set();
const agent = new Agent({
  lookup(host, options, done) {
    assert.ok(["archive.s3.cutie.test", "private.s3.cutie.test", "reports.s3.cutie.test"].includes(host));
    seen.add(host);
    if (options.all) done(null, [{ address: "127.0.0.1", family: 4 }]);
    else done(null, "127.0.0.1", 4);
  }
});
const s3 = new S3({ endpoint, credentials, region: "us-east-1", maxAttempts: 1,
  requestHandler: { httpsAgent: agent } });
observe(s3);
try {
  const response = await s3.getPart({ ...part, Range: "bytes=0-1" });
  assert.equal(await response.Body.transformToString(), "ne");
  assert.equal(response.MultipartUploadStatus, "COMPLETED");
  assert.equal(response.ContentRange, "bytes 0-1/3");
  await assert.rejects(s3.getPart({ ...part, Bucket: "private" }), { name: "AccessDenied" });
  await assert.rejects(s3.getPart({ ...part, PartNumber: 2 }), { name: "NoSuchPart" });
  assert.equal(seen.size, 2);
  await assert.rejects(s3.listBucketInventoryConfigurations({ Bucket: part.Bucket }), { name: "AccessDenied" });
  await assert.rejects(s3.listBucketMetricsConfigurations({ Bucket: part.Bucket }), { name: "AccessDenied" });
  await inventory();

} finally {
  s3.destroy();
  agent.destroy();
}

async function inventory() {
  const s3 = new S3({ endpoint, credentials: admin, region: "us-east-1", maxAttempts: 1,
    requestHandler: { httpsAgent: agent } });
  observe(s3);
  const Bucket = part.Bucket;
  const dest = "reports";
  const Id = "js";
  const config = { Id, IsEnabled: true, IncludedObjectVersions: "Current",
    Filter: { Prefix: "private/" }, OptionalFields: ["Size"],
    Destination: { S3BucketDestination: { Bucket: "arn:aws:s3:::reports", Format: "CSV" } },
    Schedule: { Frequency: "Daily" } };
  try {
    const encryptionRule = { ApplyServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } };
    await s3.putBucketEncryption({ Bucket, ServerSideEncryptionConfiguration: { Rules: [encryptionRule] } });
    const active = await s3.getBucketEncryption({ Bucket });
    assert.equal(active.ServerSideEncryptionConfiguration.Rules[0].BucketKeyEnabled, false);
    const savedObject = await s3.putObject({ Bucket, Key: "aes", Body: "encrypted", ServerSideEncryption: "AES256" });
    assert.equal(savedObject.ServerSideEncryption, "AES256");
    await s3.deleteBucketEncryption({ Bucket });
    const encryption = await s3.getBucketEncryption({ Bucket });
    assert.equal(encryption.ServerSideEncryptionConfiguration.Rules[0].BucketKeyEnabled, undefined);
    assert.equal(encryption.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm, "AES256");
    await s3.putBucketAccelerateConfiguration({ Bucket, AccelerateConfiguration: { Status: "Suspended" } });
    assert.equal((await s3.getBucketAccelerateConfiguration({ Bucket })).Status, "Suspended");
    await s3.putBucketRequestPayment({ Bucket, RequestPaymentConfiguration: { Payer: "BucketOwner" } });
    assert.equal((await s3.getBucketRequestPayment({ Bucket })).Payer, "BucketOwner");
    await s3.putBucketDefaultStorageClass({ Bucket, DefaultStorageClassConfiguration: { DefaultStorageClass: "STANDARD" } });
    assert.equal((await s3.getBucketDefaultStorageClass({ Bucket })).DefaultStorageClassConfiguration.DefaultStorageClass, "STANDARD");
    const IndexDocument = { Suffix: "index.html" };
    await s3.putBucketWebsite({ Bucket, WebsiteConfiguration: { IndexDocument } });
    assert.deepEqual((await s3.getBucketWebsite({ Bucket })).IndexDocument, IndexDocument);
    await s3.deleteBucketWebsite({ Bucket });
    await assert.rejects(s3.getBucketWebsite({ Bucket }), { name: "NoSuchWebsiteConfiguration" });
    const analytics = { Id, Filter: { Prefix: "private/" }, StorageClassAnalysis: {} };
    await s3.putBucketAnalyticsConfiguration({ Bucket, Id, AnalyticsConfiguration: analytics });
    assert.deepEqual((await s3.getBucketAnalyticsConfiguration({ Bucket, Id })).AnalyticsConfiguration, analytics);
    const page = await s3.listBucketAnalyticsConfigurations({ Bucket });
    assert.deepEqual(page.AnalyticsConfigurationList, [analytics]);
    await s3.deleteBucketAnalyticsConfiguration({ Bucket, Id });
    await assert.rejects(s3.getBucketAnalyticsConfiguration({ Bucket, Id }), { name: "NoSuchConfiguration" });
    const rule = { Id, Filter: { Prefix: "private/" } };
    await s3.putBucketMetricsConfiguration({ Bucket, Id, MetricsConfiguration: rule });
    const saved = await s3.getBucketMetricsConfiguration({ Bucket, Id });
    assert.deepEqual(saved.MetricsConfiguration, rule);
    const metrics = await s3.listBucketMetricsConfigurations({ Bucket });
    assert.deepEqual(metrics.MetricsConfigurationList, [rule]);
    await s3.deleteBucketMetricsConfiguration({ Bucket, Id });
    await assert.rejects(s3.getBucketMetricsConfiguration({ Bucket, Id }), { name: "NoSuchConfiguration" });
    await s3.createBucket({ Bucket: dest });
    await s3.putBucketInventoryConfiguration({ Bucket, Id, InventoryConfiguration: config });
    const get = await s3.getBucketInventoryConfiguration({ Bucket, Id });
    assert.deepEqual(get.InventoryConfiguration, config);
    const list = await s3.listBucketInventoryConfigurations({ Bucket });
    assert.deepEqual(list.InventoryConfigurationList, [config]);
    let key;
    for (let i = 0; i < 40; i++) {
      const { Contents } = await s3.listObjectsV2({ Bucket: dest, Prefix: Bucket + "/" + Id + "/data/" });
      if (Contents?.length === 1) {
        key = Contents[0].Key;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    assert.ok(key);
    const { Body } = await s3.getObject({ Bucket: dest, Key: key });
    const csv = gunzipSync(await Body.transformToByteArray()).toString("utf8");
    assert.equal(csv, '"archive","' + encodeURIComponent(part.Key).replaceAll("%2F", "/") + '","3"\n');
    await s3.deleteBucketInventoryConfiguration({ Bucket, Id });
    await assert.rejects(s3.getBucketInventoryConfiguration({ Bucket, Id }), { name: "NoSuchConfiguration" });
  } finally {
    s3.destroy();
  }
}
