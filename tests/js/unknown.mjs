// Disposable HTTPS endpoint and credentials from unknown_length.py.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Readable } from "node:stream";
import { S3 } from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";

const { endpoint, secretAccessKey } = JSON.parse(readFileSync(0, "utf8"));
const Bucket = "streams";
for (const Key of ["direct", "known", "managed", "managed-large"]) {
  const s3 = new S3({
    endpoint, credentials: { accessKeyId: "test", secretAccessKey },
    region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
    ...(Key === "direct" ? { requestChecksumCalculation: "WHEN_REQUIRED" } : {}),
  });
  const bytes = Buffer.alloc(Key === "managed-large" ? 11 * 1024 ** 2 + 3 : 262147, 53);
  function* chunks() {
    for (let i = 0; i < bytes.length; i += 65536) yield bytes.subarray(i, i + 65536);
  }
  const params = { Bucket, Key, Body: Readable.from(chunks()) };
  try {
    if (Key.startsWith("managed")) {
      await new Upload({ client: s3, params, queueSize: 2, partSize: 5 * 1024 ** 2 }).done();
    } else {
      if (Key === "known") params.ContentLength = bytes.length;
      await s3.putObject(params);
    }
    const result = await s3.getObject({ Bucket, Key });
    assert.deepEqual(Buffer.from(await result.Body.transformToByteArray()), bytes);
  } finally {
    s3.destroy();
  }
}
console.log("JS HTTPS direct WHEN_REQUIRED, explicit length and managed streams passed");
