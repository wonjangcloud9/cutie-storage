import { STS } from "@aws-sdk/client-sts";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { createHash } from "node:crypto";
import { GetObjectCommand, PutObjectCommand, S3 } from "@aws-sdk/client-s3";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const config = { endpoint: process.argv[2], region: "us-east-1", maxAttempts: 1 };
const parent = new STS({ ...config, credentials: { accessKeyId: "issuer", secretAccessKey: readFileSync(0, "utf8") } });
const delegated = process.argv[3] === "AssumeRole";
const request = { RoleArn: "arn:aws:iam::123456789012:role/Archive", RoleSessionName: "client+job", DurationSeconds: 900 };
if (delegated) await assert.rejects(parent.assumeRole(request), { name: "AccessDenied" });
const { Credentials } = delegated
  ? await parent.assumeRole({ ...request, ExternalId: "team+one:local/1" })
  : await parent.getSessionToken({ DurationSeconds: 900 });
assert.ok(Credentials.Expiration > new Date());
const credentials = {
  accessKeyId: Credentials.AccessKeyId,
  secretAccessKey: Credentials.SecretAccessKey,
  sessionToken: Credentials.SessionToken,
};
const session = new STS({ ...config, credentials });
const identity = await session.getCallerIdentity({});
assert.equal(identity.Account, "123456789012");
if (delegated) assert.equal(identity.Arn, "arn:aws:sts::123456789012:assumed-role/Archive/client+job");
const s3 = new S3({ ...config, credentials, forcePathStyle: true });
const obj = { Bucket: "archive", Key: "issued" };
await s3.putObject({ ...obj, Body: "previous" });
const Body = "temporary";
const putURL = await getSignedUrl(s3, new PutObjectCommand({
  ...obj, Body, Metadata: { session: "worker" }, Tagging: "unit=issued",
  ChecksumSHA256: createHash("sha256").update(Body).digest("base64"),
}), { expiresIn: 60 });
assert.equal((await fetch(putURL, { method: "PUT", body: Body, redirect: "error" })).status, 200);
assert.equal((await fetch(putURL, { method: "PUT", body: "incorrect", redirect: "error" })).status, 400);
const stored = await s3.getObject(obj);
assert.equal(stored.Metadata.session, "worker");
assert.equal(await stored.Body.transformToString(), Body);
const url = await getSignedUrl(s3, new GetObjectCommand(obj), { expiresIn: 60 });
const response = await fetch(url, { redirect: "error" });
assert.equal(response.status, 200);
assert.equal(await response.text(), "temporary");
await assert.rejects(s3.getObject({ ...obj, Bucket: "outside" }), { name: "AccessDenied" });
s3.destroy();
session.destroy();
parent.destroy();
