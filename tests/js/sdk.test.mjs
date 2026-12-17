import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createReadStream } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";
import { Upload } from "@aws-sdk/lib-storage";
import { observe } from "./observe.mjs";
import { S3, PutObjectCommand, GetObjectCommand, CreateMultipartUploadCommand, UploadPartCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const binary = process.env.CUTIE_BIN ?? fileURLToPath(new URL("../../target/release/cutie-storage", import.meta.url));

test("S3 checksums with the default AWS JavaScript SDK", { timeout: 30000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), "cutie-sdk-"));
  const credentials = { accessKeyId: "sdk-test", secretAccessKey: randomBytes(32).toString("hex") };
  const server = spawn(binary, [], {
    env: { ...process.env, CUTIE_BIND: "127.0.0.1:0", CUTIE_DATA: dir,
      CUTIE_ACCESS_KEY: credentials.accessKeyId, CUTIE_SECRET_KEY: credentials.secretAccessKey },
    stdio: ["ignore", "pipe", "inherit"],
  });
  const exit = once(server, "exit");
  t.after(async () => {
    server.kill();
    await exit;
    await rm(dir, { recursive: true, force: true });
  });
  const [line] = await Promise.race([once(server.stdout, "data"), exit]);
  const address = String(line).match(/127\.0\.0\.1:\d+/)?.[0];
  assert.ok(address);
  const s3 = new S3({ endpoint: "http://" + address, region: "us-east-1", forcePathStyle: true,
    credentials, maxAttempts: 1 });
  observe(s3);
  t.after(() => s3.destroy());
  const Bucket = "sdk-tests";
  await s3.createBucket({ Bucket });
  await s3.headBucket({ Bucket });
  await s3.createBucket({ Bucket: "sdk-tests-two" });
  const page = await s3.listBuckets({ Prefix: Bucket, MaxBuckets: 1 });
  assert.deepEqual(page.Buckets.map(b => b.Name), [Bucket]);
  assert.ok(page.ContinuationToken);
  const next = await s3.listBuckets({ Prefix: Bucket, ContinuationToken: page.ContinuationToken });
  assert.deepEqual(next.Buckets.map(b => b.Name), ["sdk-tests-two"]);
  assert.equal(next.ContinuationToken, undefined);
  await s3.deleteBucket({ Bucket: "sdk-tests-two" });
  assert.deepEqual((await s3.listBuckets()).Buckets.map(b => b.Name), [Bucket]);

  await t.test("presigned PUT and multipart honor signed metadata, tags and checksums", async () => {
    const obj = { Bucket, Key: "signed-fields" };
    const Body = "signed bytes";
    const ChecksumSHA256 = createHash("sha256").update(Body).digest("base64");
    const props = { Metadata: { report: "a+b %2F" }, Tagging: "unit=team%2B1" };
    const url = await getSignedUrl(s3, new PutObjectCommand({ ...obj, ...props, Body, ChecksumSHA256 }));
    assert.equal(new URL(url).searchParams.get("x-amz-tagging"), props.Tagging);
    assert.equal(new URL(url).searchParams.get("x-amz-checksum-sha256"), ChecksumSHA256);
    const send = (target, body) => fetch(target, { method: "PUT", body, redirect: "error" });
    assert.equal((await send(url, Body)).status, 200);
    assert.equal((await send(url, "wrong bytes!")).status, 400);
    const check = async () => {
      assert.deepEqual((await s3.headObject(obj)).Metadata, props.Metadata);
      assert.deepEqual((await s3.getObjectTagging(obj)).TagSet, [{ Key: "unit", Value: "team+1" }]);
      const get = await getSignedUrl(s3, new GetObjectCommand({ ...obj, ChecksumMode: "ENABLED" }));
      const result = await fetch(get);
      assert.equal(await result.text(), Body);
      return result.headers;
    };
    assert.equal((await check()).get("x-amz-checksum-sha256"), ChecksumSHA256);
    await s3.deleteObject(obj);
    const init = await getSignedUrl(s3, new CreateMultipartUploadCommand({ ...obj, ...props, ChecksumAlgorithm: "SHA256" }));
    const response = await fetch(init, { method: "POST" });
    assert.equal(response.status, 200);
    const UploadId = (await response.text()).match(/<UploadId>([^<]+)<\/UploadId>/)?.[1];
    assert.ok(UploadId);
    const part = await getSignedUrl(s3, new UploadPartCommand({ ...obj, Body, UploadId, PartNumber: 1, ChecksumSHA256 }));
    const uploaded = await send(part, Body);
    assert.equal(uploaded.status, 200);
    assert.equal((await send(part, "wrong bytes!")).status, 400);
    const ETag = uploaded.headers.get("etag");
    await s3.completeMultipartUpload({ ...obj, UploadId, MultipartUpload: { Parts: [{ ETag, PartNumber: 1, ChecksumSHA256 }] } });
    await check();
    await s3.deleteObject(obj);
  });

  await t.test("bucket discovery and missing-bucket errors", async () => {
    assert.equal((await s3.getBucketAbac({ Bucket })).AbacStatus.Status, "Disabled");
    assert.equal((await s3.getBucketDefaultStorageClass({ Bucket })).DefaultStorageClassConfiguration.DefaultStorageClass, "STANDARD");
    assert.equal((await s3.getBucketRequestPayment({ Bucket })).Payer, "BucketOwner");
    const acceleration = await s3.getBucketAccelerateConfiguration({ Bucket });
    assert.equal(acceleration.$metadata.httpStatusCode, 200);
    assert.equal(acceleration.Status, undefined);
    const absent = { Bucket: "missing" };
    await assert.rejects(s3.getBucketAbac(absent), { name: "NoSuchBucket" });
    await assert.rejects(s3.getBucketDefaultStorageClass(absent), { name: "NoSuchBucket" });
    await assert.rejects(s3.getBucketRequestPayment(absent), { name: "NoSuchBucket" });
    await assert.rejects(s3.getBucketAccelerateConfiguration(absent), { name: "NoSuchBucket" });
  });

  await t.test("owner-controlled access log delivery", async () => {
    const target = { Bucket: "node-logs" };
    await s3.createBucket(target);
    const LoggingEnabled = { TargetBucket: target.Bucket, TargetPrefix: "s3/" };
    await s3.putBucketLogging({ Bucket, BucketLoggingStatus: { LoggingEnabled } });
    assert.equal((await s3.getBucketLogging({ Bucket })).LoggingEnabled.TargetBucket, target.Bucket);
    for (let n = 0; ; n++) {
      const entries = await s3.listObjectsV2({ ...target, Prefix: "s3/" });
      if (entries.KeyCount > 0) break;
      assert.ok(n < 50);
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    await s3.putBucketLogging({ Bucket, BucketLoggingStatus: {} });
    assert.equal((await s3.getBucketLogging({ Bucket })).LoggingEnabled, undefined);
  });

  await t.test("local queue events", async () => {
    const QueueArn = "arn:cutie:sqs:local:000000000000:node-logs";
    const rule = { Id: "node", QueueArn, Events: ["s3:ObjectCreated:Put"] };
    await s3.putBucketNotificationConfiguration({ Bucket, NotificationConfiguration: { QueueConfigurations: [rule] } });
    assert.deepEqual((await s3.getBucketNotificationConfiguration({ Bucket })).QueueConfigurations, [rule]);
    const obj = { Bucket, Key: "notice" };
    await s3.putObject({ ...obj, Body: "created" });
    const target = { Bucket: "node-logs", Prefix: "events/" };
    const entries = await s3.listObjectsV2(target);
    assert.equal(entries.KeyCount, 2);
    const event = await s3.getObject({ Bucket: target.Bucket, Key: entries.Contents[1].Key });
    assert.equal(JSON.parse(await event.Body.transformToString()).Records[0].s3.object.key, obj.Key);
    await s3.putBucketNotificationConfiguration({ Bucket, NotificationConfiguration: {} });
    await s3.deleteObject(obj);
  });

  await t.test("private bucket configuration and object attributes", async () => {
    const Tagging = { TagSet: [{ Key: "team", Value: "storage" }] };
    await s3.putBucketTagging({ Bucket, Tagging });
    assert.deepEqual((await s3.getBucketTagging({ Bucket })).TagSet, Tagging.TagSet);
    await s3.putBucketAbac({ Bucket, AbacStatus: { Status: "Enabled" } });
    assert.equal((await s3.getBucketAbac({ Bucket })).AbacStatus.Status, "Enabled");
    await assert.rejects(s3.deleteBucketTagging({ Bucket }), { name: "InvalidRequest" });
    await s3.putBucketPolicy({ Bucket, Policy: JSON.stringify({ Version: "2012-10-17", Statement: [
      { Principal: "*", Effect: "Deny", Action: "s3:DeleteObject", Resource: "arn:aws:s3:::" + Bucket + "/*",
        Condition: { StringEquals: { "s3:BucketTag/team": "storage" }, Null: { "s3:if-match": "true" } } }
    ] }) });
    const guarded = await s3.putObject({ Bucket, Key: "abac-denied", Body: "protected", IfNoneMatch: "*" });
    await assert.rejects(s3.deleteObject({ Bucket, Key: "abac-denied" }), { name: "AccessDenied" });
    await s3.deleteObject({ Bucket, Key: "abac-denied", IfMatch: guarded.ETag });
    await s3.deleteBucketPolicy({ Bucket });
    await s3.putBucketAbac({ Bucket, AbacStatus: { Status: "Disabled" } });
    await s3.deleteBucketTagging({ Bucket });
    const PublicAccessBlockConfiguration = {
      BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true
    };
    await s3.putPublicAccessBlock({ Bucket, PublicAccessBlockConfiguration });
    assert.deepEqual((await s3.getPublicAccessBlock({ Bucket })).PublicAccessBlockConfiguration,
      PublicAccessBlockConfiguration);
    await s3.deletePublicAccessBlock({ Bucket });
    const OwnershipControls = { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] };
    await s3.putBucketOwnershipControls({ Bucket, OwnershipControls });
    assert.deepEqual((await s3.getBucketOwnershipControls({ Bucket })).OwnershipControls, OwnershipControls);
    await s3.deleteBucketOwnershipControls({ Bucket });
    const rule = { ID: "abandon", Status: "Enabled", Filter: { Prefix: "incoming/" },
      AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } };
    await s3.putBucketLifecycleConfiguration({ Bucket, LifecycleConfiguration: { Rules: [rule] } });
    assert.deepEqual((await s3.getBucketLifecycleConfiguration({ Bucket })).Rules, [rule]);
    await s3.deleteBucketLifecycle({ Bucket });
    const obj = { Bucket, Key: "controlled" };
    const put = await s3.putObject({ ...obj, Body: "example" });
    const attributes = await s3.getObjectAttributes({ ...obj, ObjectAttributes: ["ETag", "Checksum", "ObjectSize"] });
    assert.equal(attributes.ETag, put.ETag.slice(1, -1));
    assert.equal(attributes.ObjectSize, 7);
    assert.equal(attributes.Checksum.ChecksumCRC32, put.ChecksumCRC32);
    assert.deepEqual((await s3.getObjectAcl(obj)).Grants, (await s3.getBucketAcl({ Bucket })).Grants);
    const Policy = JSON.stringify({ Version: "2012-10-17", Statement: [
      { Principal: "*", Effect: "Deny", Action: "s3:DeleteObject", Resource: "arn:aws:s3:::" + Bucket + "/*" }
    ] });
    await s3.putBucketPolicy({ Bucket, Policy });
    assert.equal((await s3.getBucketPolicy({ Bucket })).Policy, Policy);
    assert.equal((await s3.getBucketPolicyStatus({ Bucket })).PolicyStatus.IsPublic, false);
    await assert.rejects(s3.deleteObject(obj), { name: "AccessDenied" });
    await s3.deleteBucketPolicy({ Bucket });
    await s3.deleteObject(obj);
  });

  await t.test("annotation payload and conditional deletion", async () => {
    const obj = { Bucket, Key: "file" };
    const note = { ...obj, AnnotationName: "review" };
    const { ETag } = await s3.putObject({ ...obj, Body: "parent" });
    const saved = await s3.putObjectAnnotation({ ...note, AnnotationPayload: Buffer.from("checked"), ObjectIfMatch: ETag });
    const got = await s3.getObjectAnnotation(note);
    assert.equal(await got.AnnotationPayload.transformToString(), "checked");
    assert.equal(got.ETag, saved.ETag);
    assert.equal((await s3.listObjectAnnotations(obj)).AnnotationCount, 1);
    await assert.rejects(s3.deleteObjectAnnotation({ ...note, ObjectIfMatch: '"stale"' }), { name: "PreconditionFailed" });
    await s3.deleteObjectAnnotation({ ...note, ObjectIfMatch: ETag });
    assert.equal((await s3.listObjectAnnotations(obj)).AnnotationCount, 0);
    await s3.deleteObject(obj);
  });

  await t.test("CORS configuration, preflight and rule removal", async () => {
    const origin = "https://files.example.org";
    const rule = { AllowedOrigins: [origin], AllowedMethods: ["GET", "PUT"],
      AllowedHeaders: ["x-amz-*", "content-type"], ExposeHeaders: ["ETag"], MaxAgeSeconds: 300 };
    await s3.putBucketCors({ Bucket, CORSConfiguration: { CORSRules: [rule] } });
    assert.deepEqual((await s3.getBucketCors({ Bucket })).CORSRules, [rule]);
    const preflight = () => fetch("http://" + address + "/" + Bucket + "/file", {
      method: "OPTIONS", headers: { Origin: origin, "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "content-type, x-amz-checksum-crc32" } });
    const response = await preflight();
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("access-control-allow-origin"), origin);
    assert.equal(response.headers.get("access-control-max-age"), "300");
    await s3.deleteBucketCors({ Bucket });
    await assert.rejects(s3.getBucketCors({ Bucket }), { name: "NoSuchCORSConfiguration" });
    assert.equal((await preflight()).status, 403);
  });

  await t.test("buffer upload, failed checksum overwrite, full and partial reads", async () => {
    const obj = { Bucket, Key: "검증/hello + world.txt" };
    const Body = Buffer.from("123456789");
    const nvme = await s3.putObject({ ...obj, Body, ChecksumCRC64NVME: "rosUhgp5mIg=" });
    assert.equal(nvme.ChecksumCRC64NVME, "rosUhgp5mIg=");
    const verified = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.equal(await verified.Body.transformToString(), "123456789");
    assert.equal(verified.ChecksumCRC64NVME, nvme.ChecksumCRC64NVME);
    const put = await s3.putObject({ ...obj, Body });
    assert.equal(put.ChecksumCRC32, "y/Q5Jg==");
    await assert.rejects(s3.putObject({ ...obj, Body: Buffer.from("bad"), ChecksumCRC32: "AAAAAA==" }),
      { name: "BadDigest" });
    const get = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.equal(await get.Body.transformToString(), "123456789");
    assert.equal(get.ChecksumCRC32, put.ChecksumCRC32);
    const part = await s3.getObject({ ...obj, Range: "bytes=1-3", ChecksumMode: "ENABLED" });
    assert.equal(await part.Body.transformToString(), "234");
    assert.equal(part.ChecksumCRC32, undefined);
    await assert.rejects(s3.getObject({ ...obj, Range: "bytes=9-" }), error =>
      error.name === "InvalidRange" && error.$metadata.httpStatusCode === 416 &&
      error.$response.headers["content-range"] === "bytes */9");
    const TagSet = [{ Key: "team", Value: "reports" }];
    await s3.putObjectTagging({ ...obj, Tagging: { TagSet } });
    assert.deepEqual((await s3.getObjectTagging(obj)).TagSet, TagSet);
    await s3.putBucketPolicy({ Bucket, Policy: JSON.stringify({
      Version: "2012-10-17", Statement: [{ Effect: "Deny", Principal: "*", Action: "s3:GetObject",
        Resource: "arn:aws:s3:::" + Bucket + "/*", Condition: {
          StringEquals: { "s3:ExistingObjectTag/team": ["reports", "sealed"] },
          Null: { "s3:ExistingObjectTag/team": "false" }
        } }, { Effect: "Deny", Principal: "*", Action: "s3:PutObjectTagging",
          Resource: "arn:aws:s3:::" + Bucket + "/*",
          Condition: { StringNotEquals: { "s3:RequestObjectTag/team": ["public", "review"] } } }]
    }) });
    await assert.rejects(s3.getObject({ ...obj, Range: "bytes=0-2" }), { name: "AccessDenied" });
    await assert.rejects(s3.putObjectTagging({ ...obj, Tagging: { TagSet } }), { name: "AccessDenied" });
    const permitted = [{ Key: "team", Value: "review" }];
    await s3.putObjectTagging({ ...obj, Tagging: { TagSet: permitted } });
    assert.deepEqual((await s3.getObjectTagging(obj)).TagSet, permitted);
    await s3.deleteObjectTagging(obj);
    assert.equal(await (await s3.getObject({ ...obj, Range: "bytes=0-2" })).Body.transformToString(), "123");
    await s3.deleteBucketPolicy({ Bucket });
    assert.deepEqual((await s3.getObjectTagging(obj)).TagSet, []);
    await s3.deleteObject(obj);
  });

  await t.test("conditional copy preserves an existing destination", async () => {
    const source = { Bucket, Key: "문서/hello + world" };
    const dest = { Bucket, Key: "copied" };
    const put = await s3.putObject({ ...source, ACL: "bucket-owner-full-control", Body: "copy me" });
    const request = { ...dest, ACL: "bucket-owner-full-control", CopySource: Bucket + "/" + encodeURIComponent(source.Key),
      CopySourceIfMatch: put.ETag, IfNoneMatch: "*", ChecksumAlgorithm: "SHA256" };
    const { CopyObjectResult } = await s3.copyObject(request);
    assert.equal(CopyObjectResult.ChecksumSHA256, createHash("sha256").update("copy me").digest("base64"));
    await assert.rejects(s3.copyObject(request), e => e.$metadata.httpStatusCode === 412);
    assert.equal(await (await s3.getObject(dest)).Body.transformToString(), "copy me");
    await s3.deleteObject(dest);
    await s3.deleteObject(source);
  });

  await t.test("part copy checks source ETag and returns the session checksum", async () => {
    const src = { Bucket, Key: "part-source" };
    const dest = { Bucket, Key: "part-copy" };
    const { ETag } = await s3.putObject({ ...src, Body: "123456789" });
    const { UploadId } = await s3.createMultipartUpload({ ...dest, ACL: "bucket-owner-full-control", ChecksumAlgorithm: "CRC32" });
    const pending = { ...dest, UploadId };
    const input = { ...pending, PartNumber: 1, CopySource: Bucket + "/" + src.Key };
    const { CopyPartResult: part } = await s3.uploadPartCopy({ ...input, CopySourceIfMatch: ETag });
    assert.equal(part.ChecksumCRC32, "y/Q5Jg==");
    const read = { ...pending, PartNumber: 1, ChecksumMode: "ENABLED" };
    await s3.putBucketPolicy({ Bucket, Policy: JSON.stringify({
      Version: "2012-10-17", Statement: [{ Effect: "Deny", Principal: "*",
        Action: "s3:GetIncompleteUpload", Resource: "arn:aws:s3:::" + Bucket + "/*" }]
    }) });
    await assert.rejects(s3.getPart(read), { name: "AccessDenied" });
    await s3.deleteBucketPolicy({ Bucket });
    await assert.rejects(s3.getBucketPolicy({ Bucket }), { name: "NoSuchBucketPolicy" });
    await assert.rejects(s3.getPart({ ...read, PartNumber: 2 }), { name: "NoSuchPart" });
    const staged = await s3.getPart(read);
    assert.equal(await staged.Body.transformToString(), "123456789");
    assert.equal(staged.MultipartUploadStatus, "IN_PROGRESS");
    assert.equal(staged.ChecksumCRC32, part.ChecksumCRC32);
    await assert.rejects(s3.uploadPartCopy({ ...input, CopySourceIfMatch: '"stale"' }),
      e => e.$metadata.httpStatusCode === 412);
    const Parts = [{ PartNumber: 1, ETag: part.ETag, ChecksumCRC32: part.ChecksumCRC32 }];
    await s3.completeMultipartUpload({ ...pending, MultipartUpload: { Parts } });
    const completed = await s3.getPart({ ...read, Range: "bytes=1-3" });
    assert.equal(await completed.Body.transformToString(), "234");
    assert.equal(completed.MultipartUploadStatus, "COMPLETED");
    assert.equal(completed.ContentRange, "bytes 1-3/9");
    assert.equal(completed.ChecksumCRC32, undefined);
    assert.equal(await (await s3.getObject(dest)).Body.transformToString(), "123456789");
    await s3.deleteObject(dest);
    await s3.deleteObject(src);
  });

  await t.test("batch deletion reports a stale ETag alongside a successful delete", async () => {
    const Key = "보관/파일 & 문서";
    const { ETag } = await s3.putObject({ Bucket, Key, Body: "keep" });
    const Objects = [{ Key, ETag: "stale" }, { Key: "absent" }];
    const mixed = await s3.deleteObjects({ Bucket, Delete: { Objects } });
    assert.equal(mixed.Errors[0].Code, "PreconditionFailed");
    assert.equal(mixed.Errors[0].Key, Key);
    assert.equal(mixed.Deleted[0].Key, "absent");
    const preview = await s3.headObject({ Bucket, Key, ResponseCacheControl: "no-store",
      ResponseContentDisposition: "attachment", ResponseContentLanguage: "fr" });
    assert.equal(preview.ContentDisposition, "attachment");
    assert.equal(preview.ContentLanguage, "fr");
    assert.equal(preview.CacheControl, "no-store");
    assert.equal((await s3.headObject({ Bucket, Key })).ETag, ETag);
    const quiet = await s3.deleteObjects({ Bucket, Delete: { Objects: [{ Key, ETag }], Quiet: true } });
    assert.equal(quiet.Errors, undefined);
    assert.equal(quiet.Deleted, undefined);
    await assert.rejects(s3.headObject({ Bucket, Key }), e => e.$metadata.httpStatusCode === 404);
  });

  await t.test("attachment headers, region and V1 prefix marker", async () => {
    const source = { Bucket, Key: "docs/folder/file" };
    const dest = { Bucket, Key: "docs/readme" };
    const CacheControl = "private, max-age=60";
    const ContentDisposition = 'attachment; filename="file.txt"';
    const location = await s3.getBucketLocation({ Bucket });
    assert.ok(!location.LocationConstraint);
    const Expires = new Date("2030-01-01T00:00:00Z");
    await s3.putObject({ ...source, Body: "data", CacheControl, ContentDisposition,
      ContentLanguage: "ko-KR", ContentEncoding: "identity", Expires });
    await s3.copyObject({ ...dest, CopySource: Bucket + "/" + source.Key });
    const page = await s3.listObjects({ Bucket, Prefix: "docs/", Delimiter: "/", MaxKeys: 1 });
    assert.equal(page.NextMarker, "docs/folder/");
    const next = await s3.listObjects({ Bucket, Prefix: "docs/", Delimiter: "/", Marker: page.NextMarker });
    assert.equal(next.Contents[0].Key, dest.Key);
    const head = await s3.headObject(dest);
    assert.equal(head.CacheControl, CacheControl);
    assert.equal(head.ContentDisposition, ContentDisposition);
    assert.equal(head.ContentEncoding, "identity");
    assert.equal(head.ContentLanguage, "ko-KR");
    assert.equal(head.Expires.getTime(), Expires.getTime());
    await s3.deleteObject(source);
    await s3.deleteObject(dest);
  });

  await t.test("conditional GET and HEAD revalidate a cached object", async () => {
    const obj = { Bucket, Key: "cache.bin" };
    const first = await s3.putObject({ ...obj, Body: "original" });
    const head = await s3.headObject(obj);
    for (const read of [s3.getObject.bind(s3), s3.headObject.bind(s3)]) {
      for (const condition of [{ IfNoneMatch: first.ETag }, { IfModifiedSince: head.LastModified }]) {
        await assert.rejects(read({ ...obj, ...condition }), e => e.$metadata.httpStatusCode === 304);
      }
      await assert.rejects(read({ ...obj, IfMatch: '"stale"' }), e => e.$metadata.httpStatusCode === 412);
    }
    const next = await s3.putObject({ ...obj, Body: "updated" });
    const fresh = await s3.getObject({ ...obj, IfNoneMatch: first.ETag });
    assert.equal(fresh.ETag, next.ETag);
    assert.equal(await fresh.Body.transformToString(), "updated");
    await s3.deleteObject(obj);
  });

  await t.test("stream upload with decoded length and trailing checksum", async () => {
    const obj = { Bucket, Key: "stream.bin" };
    for (const [ChecksumAlgorithm, value] of [["CRC32C", "4waSgw=="], ["CRC64NVME", "rosUhgp5mIg="]]) {
      const result = await s3.putObject({ ...obj, Body: Readable.from([Buffer.from("123456789")]),
        ContentLength: 9, ChecksumAlgorithm });
      assert.equal(result["Checksum" + ChecksumAlgorithm], value);
      const stored = await s3.headObject({ ...obj, ChecksumMode: "ENABLED" });
      assert.equal(stored["Checksum" + ChecksumAlgorithm], value);
    }
    const data = randomBytes(128 * 1024);
    const put = await s3.putObject({ ...obj, Body: Readable.from([data]), ContentLength: data.length });
    assert.ok(put.ChecksumCRC32);
    const get = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.deepEqual(Buffer.from(await get.Body.transformToByteArray()), data);
    assert.equal(get.ChecksumCRC32, put.ChecksumCRC32);
    const next = await s3.putObject({ ...obj, Body: Readable.from([data.subarray(0, 65536), data.subarray(65536)]),
      ContentLength: data.length, ChecksumAlgorithm: "SHA256" });
    const head = await s3.headObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.equal(head.ChecksumSHA256, createHash("sha256").update(data).digest("base64"));
    assert.equal(head.ChecksumSHA256, next.ChecksumSHA256);
    assert.equal(head.ChecksumCRC32, undefined);
    assert.equal((await s3.headObject(obj)).ChecksumSHA256, undefined);
    await s3.deleteObject(obj);
  });
  await t.test("Upload splits an unknown-length stream and preserves part boundaries", async () => {
    const obj = { Bucket, Key: "백업/archive + 1.bin" };
    const partSize = 5 * 1024 * 1024;
    const data = randomBytes(2 * partSize + 123);
    const Body = Readable.from([data.subarray(0, 731), data.subarray(731, partSize + 17),
      data.subarray(partSize + 17)]);
    const result = await new Upload({ client: s3, partSize, queueSize: 2,
      params: { ...obj, Body, Metadata: { generation: "one" }, ContentType: "application/octet-stream" },
    }).done();
    assert.match(result.ETag, /-3"$/);
    const sums = Buffer.alloc(12);
    for (let i = 0; i < 3; i++) {
      sums.writeUInt32BE(crc32(data.subarray(i * partSize, (i + 1) * partSize)), i * 4);
    }
    const composite = Buffer.alloc(4);
    composite.writeUInt32BE(crc32(sums));
    assert.equal(result.ChecksumCRC32, composite.toString("base64") + "-3");
    const get = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.equal(get.Metadata.generation, "one");
    assert.equal(get.ContentType, "application/octet-stream");
    assert.equal(get.ChecksumType, "COMPOSITE");
    assert.equal(get.ChecksumCRC32, result.ChecksumCRC32);
    assert.deepEqual(Buffer.from(await get.Body.transformToByteArray()), data);
    const range = await s3.getObject({ ...obj, IfMatch: result.ETag,
      Range: `bytes=${partSize - 4}-${partSize + 3}` });
    assert.deepEqual(Buffer.from(await range.Body.transformToByteArray()), data.subarray(partSize - 4, partSize + 4));
    assert.equal((await s3.listMultipartUploads({ Bucket })).Uploads?.length ?? 0, 0);
    await s3.deleteObject(obj);
  });

  await t.test("Upload cleans up failed attempts without replacing an existing object", async () => {
    const obj = { Bucket, Key: "protected.bin" };
    const original = await s3.putObject({ ...obj, Body: "original" });
    const partSize = 5 * 1024 * 1024;
    const Body = randomBytes(partSize + 1);
    for (const [options, error] of [
      [{ ContentLength: partSize * 3 }, /Expected 3 part.*but uploaded 2/],
      [{ IfNoneMatch: "*" }, { name: "PreconditionFailed" }],
    ]) {
      const upload = new Upload({ client: s3, partSize, params: { ...obj, Body, ...options } });
      await assert.rejects(upload.done(), error);
      assert.ok(upload.uploadId);
      assert.equal((await s3.listMultipartUploads({ Bucket })).Uploads?.length ?? 0, 0);
      await assert.rejects(s3.listParts({ ...obj, UploadId: upload.uploadId }), { name: "NoSuchUpload" });
      const get = await s3.getObject(obj);
      assert.equal(get.ETag, original.ETag);
      assert.equal(await get.Body.transformToString(), "original");
    }
    await s3.deleteObject(obj);
  });

  await t.test("Upload can retain file parts for conditional completion after a conflict", async () => {
    const obj = { Bucket, Key: "resume.bin" };
    const original = await s3.putObject({ ...obj, Body: "previous" });
    const data = randomBytes(5 * 1024 * 1024 + 123);
    const file = join(dir, "archive.bin");
    await writeFile(file, data);
    const upload = new Upload({ client: s3, leavePartsOnError: true,
      params: { ...obj, Body: createReadStream(file), IfMatch: '"stale"' } });
    await assert.rejects(upload.done(), { name: "PreconditionFailed" });
    const session = { ...obj, UploadId: upload.uploadId };
    const pending = await s3.listParts(session);
    assert.deepEqual(pending.Parts.map(p => p.Size), [5 * 1024 * 1024, 123]);
    assert.equal((await s3.headObject(obj)).ETag, original.ETag);
    const Parts = pending.Parts.map(({ PartNumber, ETag, ChecksumCRC32 }) =>
      ({ PartNumber, ETag, ChecksumCRC32 }));
    await s3.completeMultipartUpload({ ...session, IfMatch: original.ETag, MultipartUpload: { Parts } });
    const result = await s3.getObject(obj);
    assert.deepEqual(Buffer.from(await result.Body.transformToByteArray()), data);
    await assert.rejects(s3.listParts(session), { name: "NoSuchUpload" });
    await s3.deleteObject(obj);
  });

  await t.test("multipart markers survive aborting a page before fetching the next", async () => {
    const Prefix = "목록/ +%/";
    const expected = [];
    for (const suffix of ["b", "a", "a", "a", "a", "a"]) {
      const Key = Prefix + suffix;
      const { UploadId } = await s3.createMultipartUpload({ Bucket, Key });
      expected.push({ Key, UploadId });
    }
    const grouped = await s3.listMultipartUploads({ Bucket, Delimiter: "/", Prefix: "목록/" });
    assert.deepEqual(grouped.CommonPrefixes, [{ Prefix }]);
    const encoded = await s3.listMultipartUploads({ Bucket, EncodingType: "url", Prefix, MaxUploads: 1 });
    assert.equal(encoded.Uploads[0].Key, encodeURIComponent(Prefix + "a").replaceAll("%2F", "/"));
    assert.equal(encoded.NextKeyMarker, encoded.Uploads[0].Key);
    assert.deepEqual(encoded.Uploads[0].Owner, (await s3.getBucketAcl({ Bucket })).Owner);
    // Key order first, then initiation order within each key.
    expected.push(expected.shift());
    let markers = {};
    for (let offset = 0; offset < expected.length; offset += 2) {
      const page = await s3.listMultipartUploads({ Bucket, Prefix, MaxUploads: 2, ...markers });
      const actual = page.Uploads.map(({ Key, UploadId }) => ({ Key, UploadId }));
      assert.deepEqual(actual, expected.slice(offset, offset + 2));
      assert.equal(page.IsTruncated, offset + 2 < expected.length);
      if (page.IsTruncated) {
        markers = { KeyMarker: page.NextKeyMarker, UploadIdMarker: page.NextUploadIdMarker };
        assert.equal(markers.KeyMarker, actual[1].Key);
        assert.equal(markers.UploadIdMarker, actual[1].UploadId);
      }
      for (const item of actual) await s3.abortMultipartUpload({ Bucket, ...item });
    }
    assert.equal((await s3.listMultipartUploads({ Bucket, Prefix })).Uploads?.length ?? 0, 0);
  });

  await t.test("conditional PUT and multipart completion compete for a single key", async () => {
    const obj = { Bucket, Key: "mixed-race.bin" };
    const { UploadId } = await s3.createMultipartUpload({
      ...obj, ChecksumAlgorithm: "CRC32", Metadata: { writer: "multipart" },
    });
    const session = { ...obj, UploadId };
    const { ETag, ChecksumCRC32 } = await s3.uploadPart({
      ...session, PartNumber: 1, Body: Buffer.from("multipart"),
    });
    const Parts = [{ PartNumber: 1, ETag, ChecksumCRC32 }];
    const results = await Promise.allSettled([
      s3.putObject({ ...obj, Body: "single", Metadata: { writer: "single" }, IfNoneMatch: "*" }),
      s3.completeMultipartUpload({ ...session, MultipartUpload: { Parts }, IfNoneMatch: "*" }),
    ]);
    const successes = results.filter(r => r.status === "fulfilled");
    assert.equal(successes.length, 1);
    const failure = results.find(r => r.status === "rejected").reason;
    assert.equal(failure.$metadata.httpStatusCode, 412);
    assert.equal(failure.name, "PreconditionFailed");
    const singleWon = results[0].status === "fulfilled";
    if (singleWon) {
      assert.equal((await s3.listParts(session)).Parts[0].ETag, ETag);
      await s3.abortMultipartUpload(session);
    } else {
      await assert.rejects(s3.listParts(session), { name: "NoSuchUpload" });
    }
    const current = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    const writer = singleWon ? "single" : "multipart";
    assert.equal(await current.Body.transformToString(), writer);
    assert.equal(current.Metadata.writer, writer);
    assert.equal(current.ETag, successes[0].value.ETag);
    assert.equal(current.ChecksumCRC32, successes[0].value.ChecksumCRC32);
    await s3.deleteObject(obj);
  });

  await t.test("multipart completion and cancellation", async () => {
    const obj = { Bucket, Key: "multi.bin" };
    const { UploadId } = await s3.createMultipartUpload({ ...obj, ChecksumAlgorithm: "CRC32" });
    const session = { ...obj, UploadId };
    const data = [randomBytes(5 * 1024 * 1024), Buffer.from("end")];
    const Parts = await Promise.all(data.map(async (Body, index) => {
      const PartNumber = index + 1;
      const { ETag, ChecksumCRC32 } = await s3.uploadPart({ ...session, Body, PartNumber });
      return { PartNumber, ETag, ChecksumCRC32 };
    }));
    assert.equal((await s3.listParts(session)).Parts.length, 2);
    const completed = await s3.completeMultipartUpload({ ...session, MultipartUpload: { Parts } });
    assert.match(completed.ETag, /-2"$/);
    const result = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
    assert.equal(result.ChecksumType, "COMPOSITE");
    assert.deepEqual(Buffer.from(await result.Body.transformToByteArray()), Buffer.concat(data));
    await s3.deleteObject(obj);
    const attempt = await s3.createMultipartUpload(obj);
    const pending = await s3.listMultipartUploads({ Bucket });
    assert.equal(pending.Uploads[0].UploadId, attempt.UploadId);
    await s3.abortMultipartUpload({ ...obj, UploadId: attempt.UploadId });
  });
  assert.equal((await s3.listObjectsV2({ Bucket })).KeyCount, 0);
  await s3.deleteBucket({ Bucket });

  await t.test("version recovery, governance retention and legal hold", async () => {
    const bucket = { Bucket: "history" };
    const obj = { ...bucket, Key: "보존/자료 + v1" };
    await s3.createBucket(bucket);
    await s3.putBucketVersioning({ ...bucket, VersioningConfiguration: { Status: "Enabled" } });
    assert.equal((await s3.getBucketVersioning(bucket)).Status, "Enabled");
    const replication = {
      Role: "arn:aws:iam::123456789012:role/Copy",
      Rules: [{ ID: "archive", Status: "Enabled", Prefix: "docs/", Destination: { Bucket: "arn:aws:s3:::backup-documents" } }],
    };
    await s3.putBucketReplication({ ...bucket, ReplicationConfiguration: replication });
    assert.deepEqual((await s3.getBucketReplication(bucket)).ReplicationConfiguration, replication);
    await s3.deleteBucketReplication(bucket);
    await assert.rejects(s3.getBucketReplication(bucket), { name: "ReplicationConfigurationNotFoundError" });
    const config = { ObjectLockEnabled: "Enabled", Rule: { DefaultRetention: { Mode: "GOVERNANCE", Days: 1 } } };
    await s3.putObjectLockConfiguration({ ...bucket, ObjectLockConfiguration: config });
    assert.deepEqual((await s3.getObjectLockConfiguration(bucket)).ObjectLockConfiguration, config);
    const first = await s3.putObject({ ...obj, Body: "v1" });
    const version = { ...obj, VersionId: first.VersionId };
    assert.equal((await s3.getObjectRetention(version)).Retention.Mode, "GOVERNANCE");
    await s3.putObjectRetention({ ...version, Retention: {
      Mode: "GOVERNANCE", RetainUntilDate: new Date(Date.now() + 172800000) } });
    await s3.putObjectLegalHold({ ...version, LegalHold: { Status: "ON" } });
    assert.equal((await s3.getObjectLegalHold(version)).LegalHold.Status, "ON");
    await assert.rejects(s3.deleteObject({ ...version, BypassGovernanceRetention: true }), { name: "AccessDenied" });
    const owner = (await s3.getBucketAcl(bucket)).Owner;
    assert.ok(owner.ID);
    assert.deepEqual((await s3.listObjects(bucket)).Contents[0].Owner, owner);
    assert.equal((await s3.listObjectsV2(bucket)).Contents[0].Owner, undefined);
    assert.deepEqual((await s3.listObjectsV2({ ...bucket, FetchOwner: true })).Contents[0].Owner, owner);
    const deleted = await s3.deleteObject(obj);
    assert.equal(deleted.DeleteMarker, true);
    const marker = await s3.listObjectVersions({ ...bucket, MaxKeys: 1 });
    assert.equal(marker.NextVersionIdMarker, deleted.VersionId);
    assert.equal(marker.NextKeyMarker, obj.Key);
    const older = await s3.listObjectVersions({ ...bucket, KeyMarker: marker.NextKeyMarker,
      VersionIdMarker: marker.NextVersionIdMarker, OptionalObjectAttributes: ["RestoreStatus"] });
    assert.equal(older.IsTruncated, false);
    assert.equal(older.Versions[0].VersionId, version.VersionId);
    assert.equal(older.Versions[0].IsLatest, false);
    assert.deepEqual(older.Versions[0].ChecksumAlgorithm, ["CRC32"]);
    assert.equal(older.Versions[0].ChecksumType, "FULL_OBJECT");
    assert.equal(older.Versions[0].RestoreStatus, undefined);
    const list = await s3.listObjectVersions(bucket);
    assert.deepEqual(list.DeleteMarkers[0].Owner, owner);
    assert.deepEqual(list.Versions[0].Owner, owner);
    assert.equal(list.DeleteMarkers[0].VersionId, deleted.VersionId);
    assert.equal(list.Versions[0].Key, obj.Key);
    assert.equal(list.Versions[0].VersionId, version.VersionId);
    await s3.deleteObject({ ...obj, VersionId: deleted.VersionId });
    assert.equal(await (await s3.getObject(obj)).Body.transformToString(), "v1");
    await s3.putObjectLegalHold({ ...version, LegalHold: { Status: "OFF" } });
    await s3.deleteObject({ ...version, BypassGovernanceRetention: true });
    await s3.deleteBucket(bucket);
  });
});
