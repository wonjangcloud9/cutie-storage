import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { S3 } from "@aws-sdk/client-s3";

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
  t.after(() => s3.destroy());
  const Bucket = "sdk-tests";
  await s3.createBucket({ Bucket });
  await s3.headBucket({ Bucket });
  assert.deepEqual((await s3.listBuckets()).Buckets.map(b => b.Name), [Bucket]);

  await t.test("buffer upload, failed checksum overwrite, full and partial reads", async () => {
    const obj = { Bucket, Key: "검증/hello + world.txt" };
    const Body = Buffer.from("123456789");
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
    await s3.deleteObject(obj);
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
});
