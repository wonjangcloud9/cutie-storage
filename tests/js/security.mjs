// Invoked by tests/security.py with a private CA and disposable credentials.
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { S3 } from "@aws-sdk/client-s3";

const { endpoint, reader, writer, peer, session, part } = JSON.parse(readFileSync(0, "utf8"));
function client(accessKeyId, secretAccessKey) {
  return new S3({ endpoint, region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
    credentials: { accessKeyId, secretAccessKey } });
}
const read = client("reader", reader);
const write = client("writer", writer);
const other = client("peer", peer);
const obj = { Bucket: session.Bucket, Key: session.Key };
const hidden = { name: "NoSuchUpload" };
try {
  const expected = { ExpectedBucketOwner: "012345678901" };
  const wrong = { ExpectedBucketOwner: "012345678902" };
  const denied = { name: "AccessDenied" };
  const restricted = { Bucket: "restricted" };
  await assert.rejects(read.getBucketAbac(restricted), denied);
  await assert.rejects(read.getBucketRequestPayment(restricted), denied);
  await assert.rejects(read.getBucketAccelerateConfiguration(restricted), denied);
  await assert.rejects(read.getObject({ ...obj, ...wrong }), denied);
  await assert.rejects(read.listObjectsV2({ Bucket: obj.Bucket, ...wrong }), denied);
  await assert.rejects(write.listParts({ ...session, ...wrong }), denied);
  await assert.rejects(write.createMultipartUpload({ ...obj, ...wrong }), denied);
  await assert.rejects(write.listMultipartUploads({ Bucket: obj.Bucket, ...wrong }), denied);
  await assert.rejects(read.getObject({ Bucket: "restricted", Key: obj.Key, ...expected }), denied);
  const get = await read.getObject({ ...obj, ...expected });
  assert.equal(await get.Body.transformToString(), "private-payload-marker".repeat(64));
  await assert.rejects(read.putObject({ ...obj, Body: "stop", IfNoneMatch: "*" }), { name: "AccessDenied" });
  await assert.rejects(write.listObjectsV2({ Bucket: "restricted" }), { name: "AccessDenied" });
  await assert.rejects(other.listParts(session), hidden);
  await assert.rejects(other.uploadPart({ ...session, PartNumber: 1, Body: "new" }), hidden);
  await assert.rejects(other.completeMultipartUpload({ ...session, IfNoneMatch: "*",
    MultipartUpload: { Parts: [part] } }), hidden);
  await assert.rejects(other.abortMultipartUpload(session), hidden);
  assert.equal((await write.listParts(session)).Parts[0].ETag, part.ETag);
  const own = await other.createMultipartUpload(obj);
  const visible = await other.listMultipartUploads({ Bucket: obj.Bucket, MaxUploads: 1 });
  assert.deepEqual(visible.Uploads.map(u => u.UploadId), [own.UploadId]);
  assert.equal(visible.IsTruncated, false);
  await other.abortMultipartUpload({ ...obj, UploadId: own.UploadId });
  console.log("HTTPS JavaScript bucket roles and cross-writer isolation passed");
} finally {
  for (const s3 of [read, write, other]) s3.destroy();
}
