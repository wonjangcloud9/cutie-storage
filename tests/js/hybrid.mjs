// Disposable encrypted server, private CA and credentials from tests/security.py.
import { readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { S3 } from "@aws-sdk/client-s3";
import assert from "node:assert/strict";

const { endpoint, secretAccessKey, hybridOnly, accessKeyId = "admin", sizeMiB = 32 } = JSON.parse(readFileSync(0, "utf8"));
const s3 = new S3({ endpoint, region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
  credentials: { accessKeyId, secretAccessKey } });
const Bucket = hybridOnly ? "hybrid-boundary" : "tls-boundary";
const obj = { Bucket, Key: "stream" };
const limit = sizeMiB * 1024 * 1024;
const data = randomBytes(limit + 1);
const expected = createHash("sha256").update(data.subarray(0, limit)).digest("base64");

function stream(ContentLength) {
  function* chunks() {
    for (let pos = 0; pos < ContentLength; pos += 8192) {
      yield data.subarray(pos, Math.min(pos + 8192, ContentLength));
    }
  }
  return { Body: Readable.from(chunks()), ContentLength, ChecksumAlgorithm: "SHA256" };
}

try {
  assert.equal((await s3.getBucketVersioning({ Bucket: "archive" })).Status, "Enabled");
  await s3.createBucket({ Bucket });
  const put = await s3.putObject({ ...obj, ...stream(limit) });
  assert.equal(put.ChecksumSHA256, expected);
  await assert.rejects(s3.putObject({ ...obj, ...stream(limit + 1) }), { name: "EntityTooLarge" });
  const get = await s3.getObject({ ...obj, ChecksumMode: "ENABLED" });
  assert.equal(get.ChecksumSHA256, expected);
  assert.equal(get.ContentLength, limit);
  const hash = createHash("sha256");
  for await (const chunk of get.Body) hash.update(chunk);
  assert.equal(hash.digest("base64"), expected);

  const upload = await s3.createMultipartUpload({ ...obj, ChecksumAlgorithm: "SHA256" });
  const session = { ...obj, UploadId: upload.UploadId };
  const part = { ...session, PartNumber: 1 };
  const saved = await s3.uploadPart({ ...part, ...stream(limit) });
  assert.equal(saved.ChecksumSHA256, expected);
  await assert.rejects(s3.uploadPart({ ...part, ...stream(limit + 1) }), { name: "EntityTooLarge" });
  const { Parts } = await s3.listParts(session);
  assert.equal(Parts.length, 1);
  assert.equal(Parts[0].ETag, saved.ETag);
  assert.equal(Parts[0].Size, limit);
  await s3.abortMultipartUpload(session);
  await s3.deleteObject(obj);
  await s3.deleteBucket({ Bucket });
  console.log(Bucket, `JavaScript SDK ${sizeMiB} MiB PUT, GET, part and oversize preservation passed`);
} finally {
  s3.destroy();
}
