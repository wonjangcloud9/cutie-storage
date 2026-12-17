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
    assert.ok(["archive.s3.cutie.test", "private.s3.cutie.test", "reports.s3.cutie.test", "restore-sdk.s3.cutie.test",
      "legacy-sdk.s3.cutie.test", "directory-sdk.s3.cutie.test", "s3.cutie.test"].includes(host));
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
    // Use a separate, unobserved client so adapter calls never count as native successes.
    const adapter = new S3({ endpoint, credentials: admin, region: "us-east-1", maxAttempts: 1,
      requestHandler: { httpsAgent: agent } });
    try {
      const legacy = "legacy-sdk";
      await adapter.createBucket({ Bucket: legacy });
      await legacyLifecycle(adapter, legacy);
      await legacyNotification(adapter, legacy);
    } finally {
      adapter.destroy();
    }
    await metadata(s3, Bucket);
    await tiering(s3, Bucket);
    await objectReads(s3, Bucket);
    const cold = { Bucket: "restore-sdk", Key: "doc" };
    assert.equal((await s3.headObject(cold)).ArchiveStatus, "ARCHIVE_ACCESS");
    await s3.restoreObject({ ...cold, RestoreRequest: {} });
    const restored = await s3.getObject(cold);
    assert.deepEqual(Buffer.from(await restored.Body.transformToByteArray()), Buffer.alloc(131072, "T"));
    assert.ok(!seen.has("s3.cutie.test"));
    await directory(s3);
  } finally {
    s3.destroy();
  }
}

async function metadata(s3, Bucket) {
  const JournalTableConfiguration = { RecordExpiration: { Expiration: "DISABLED" } };
  await s3.createBucketMetadataConfiguration({ Bucket, MetadataConfiguration: { JournalTableConfiguration } });
  const RecordExpiration = { Expiration: "ENABLED", Days: 30 };
  await s3.updateBucketMetadataJournalTableConfiguration({ Bucket, JournalTableConfiguration: { RecordExpiration } });
  await s3.updateBucketMetadataInventoryTableConfiguration({ Bucket, InventoryTableConfiguration: { ConfigurationState: "ENABLED" } });
  await s3.updateBucketMetadataAnnotationTableConfiguration({ Bucket, AnnotationTableConfiguration: { ConfigurationState: "ENABLED" } });
  const result = (await s3.getBucketMetadataConfiguration({ Bucket })).GetBucketMetadataConfigurationResult.MetadataConfigurationResult;
  assert.equal(result.JournalTableConfigurationResult.TableStatus, "ACTIVE");
  assert.deepEqual(result.JournalTableConfigurationResult.RecordExpiration, RecordExpiration);
  assert.equal(result.InventoryTableConfigurationResult.ConfigurationState, "ENABLED");
  assert.equal(result.AnnotationTableConfigurationResult.ConfigurationState, "ENABLED");
  await s3.deleteBucketMetadataConfiguration({ Bucket });
  const S3TablesDestination = { TableBucketArn: "arn:aws:s3tables:us-east-1:000000000000:bucket/local", TableName: "mytable" };
  await s3.createBucketMetadataTableConfiguration({ Bucket, MetadataTableConfiguration: { S3TablesDestination } });
  const table = (await s3.getBucketMetadataTableConfiguration({ Bucket })).GetBucketMetadataTableConfigurationResult;
  assert.equal(table.Status, "ACTIVE");
  assert.equal(table.MetadataTableConfigurationResult.S3TablesDestinationResult.TableName, "mytable");
  await s3.deleteBucketMetadataTableConfiguration({ Bucket });
}

async function tiering(s3, Bucket) {
  const Id = "report";
  const plan = { Id, Status: "Enabled", Tierings: [{ Days: 90, AccessTier: "ARCHIVE_ACCESS" }] };
  await s3.putBucketIntelligentTieringConfiguration({ Bucket, Id, IntelligentTieringConfiguration: plan });
  const saved = await s3.getBucketIntelligentTieringConfiguration({ Bucket, Id });
  assert.deepEqual(saved.IntelligentTieringConfiguration, plan);
  const page = await s3.listBucketIntelligentTieringConfigurations({ Bucket });
  assert.deepEqual(page.IntelligentTieringConfigurationList, [plan]);
  await s3.deleteBucketIntelligentTieringConfiguration({ Bucket, Id });
  await assert.rejects(s3.getBucketIntelligentTieringConfiguration({ Bucket, Id }), { name: "NoSuchConfiguration" });
}

async function objectReads(s3, Bucket) {
  const obj = { Bucket, Key: "select.csv" };
  const Body = "one,1\ntwo,2\n";
  await s3.putObject({ ...obj, Body });
  const ownership = ObjectOwnership => s3.putBucketOwnershipControls({ Bucket, OwnershipControls: { Rules: [{ ObjectOwnership }] } });
  await ownership("BucketOwnerPreferred");
  await s3.putBucketAcl({ Bucket, ACL: "private" });
  await s3.putObjectAcl({ ...obj, ACL: "private" });
  const acl = await s3.getBucketAcl({ Bucket });
  assert.deepEqual((await s3.getObjectAcl(obj)).Grants, acl.Grants);
  assert.equal(acl.Grants.length, 1);
  assert.equal(acl.Grants[0].Grantee.ID, acl.Owner.ID);
  assert.equal(acl.Grants[0].Permission, "FULL_CONTROL");
  await ownership("BucketOwnerEnforced");
  const torrent = Buffer.from(await (await s3.getObjectTorrent(obj)).Body.transformToByteArray());
  assert.ok(torrent.includes("6:pieces") && torrent.includes("7:privatei1e"));
  const stream = await s3.selectObjectContent({ ...obj, Expression: "SELECT * FROM S3Object", ExpressionType: "SQL",
    InputSerialization: { CSV: {} }, OutputSerialization: { CSV: {} } });
  const rows = [];
  let ended = false;
  for await (const event of stream.Payload) {
    assert.ok(!ended);
    if (event.Records) rows.push(event.Records.Payload);
    if (event.End) ended = true;
  }
  assert.ok(ended);
  assert.equal(Buffer.concat(rows).toString(), Body);

  const KMSKeyArn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111";
  await s3.updateObjectEncryption({ ...obj, ObjectEncryption: { SSEKMS: { KMSKeyArn } } });
  const head = await s3.headObject(obj);
  const encrypted = await s3.getObject(obj);
  for (const result of [head, encrypted]) {
    assert.equal(result.ServerSideEncryption, "aws:kms");
    assert.equal(result.SSEKMSKeyId, KMSKeyArn);
  }
  assert.equal(await encrypted.Body.transformToString(), Body);
}

async function directory(s3) {
  const Bucket = "directory-sdk";
  await s3.createBucket({ Bucket, CreateBucketConfiguration: {
    Bucket: { Type: "Directory", DataRedundancy: "SingleAvailabilityZone" },
    Location: { Type: "AvailabilityZone", Name: "local-1" }
  } });
  const page = await s3.listDirectoryBuckets({ MaxDirectoryBuckets: 50 });
  assert.deepEqual(page.Buckets.map(b => b.Name), [Bucket]);
  await s3.putObject({ Bucket, Key: "source", Body: "directory" });
  await s3.renameObject({ Bucket, Key: "renamed", RenameSource: "source", DestinationIfNoneMatch: "*" });
  const { Credentials } = await s3.createSession({ Bucket, SessionMode: "ReadOnly" });
  assert.ok(Credentials.SessionToken && Credentials.Expiration > new Date());
  const reader = new S3({ endpoint, region: "us-east-1", maxAttempts: 1, requestHandler: { httpsAgent: agent },
    credentials: { accessKeyId: Credentials.AccessKeyId, secretAccessKey: Credentials.SecretAccessKey,
      sessionToken: Credentials.SessionToken } });
  try {
    const restored = await reader.getObject({ Bucket, Key: "renamed" });
    assert.equal(await restored.Body.transformToString(), "directory");
  } finally {
    reader.destroy();
  }
}

async function legacyLifecycle(adapter, Bucket) {
  const rule = { ID: "old", Prefix: "old/", Status: "Disabled", AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } };
  await adapter.putBucketLifecycleConfiguration({ Bucket, LifecycleConfiguration: { Rules: [rule] } });
  const saved = await adapter.getBucketLifecycleConfiguration({ Bucket });
  assert.deepEqual(saved.Rules, [rule]);
}

async function legacyNotification(adapter, Bucket) {
  const QueueConfiguration = { Id: "v1", Queue: "arn:cutie:sqs:local:000000000000:reports", Events: ["s3:ObjectCreated:Put"] };
  const { Queue, ...fields } = QueueConfiguration;
  await adapter.putBucketNotificationConfiguration({ Bucket, NotificationConfiguration: {
    QueueConfigurations: [{ ...fields, QueueArn: Queue }]
  } });
  const saved = await adapter.getBucketNotificationConfiguration({ Bucket });
  assert.equal(saved.QueueConfigurations.length, 1);
  const { QueueArn, ...result } = saved.QueueConfigurations[0];
  assert.deepEqual({ ...result, Queue: QueueArn }, QueueConfiguration);
}
