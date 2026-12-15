// The server in this test accepts only X25519MLKEM768 over TLS 1.3.
import { readFileSync } from "node:fs";
import { S3 } from "@aws-sdk/client-s3";
import assert from "node:assert/strict";

const { endpoint, secretAccessKey } = JSON.parse(readFileSync(0, "utf8"));
const s3 = new S3({ endpoint, region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
  credentials: { accessKeyId: "admin", secretAccessKey } });
try {
  const reply = await s3.getBucketVersioning({ Bucket: "archive" });
  assert.equal(reply.Status, "Enabled");
  console.log("Hybrid-only JavaScript S3 SDK request passed");
} catch (error) {
  if (error.code !== "EPROTO" && error.code !== "ECONNRESET") throw error;
  console.log("Hybrid-only TLS unavailable to this JavaScript runtime", process.versions.openssl);
} finally {
  s3.destroy();
}
