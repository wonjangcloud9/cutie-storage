// Exercise real generated methods, including failures before any body can be read.
import { readFileSync } from "node:fs";
import { S3 } from "@aws-sdk/client-s3";

const { access, manager, token, admin, cases } = JSON.parse(readFileSync(0, "utf8"));
const client = (accessKeyId, secretAccessKey, sessionToken) => new S3({
  endpoint: process.argv[2], region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
  credentials: { accessKeyId, secretAccessKey, sessionToken }
});
const scoped = client(access, manager, token || undefined);
const owner = client("test", admin);
try {
  for (const { name, params, status, publisher } of cases) {
    const method = name[0].toLowerCase() + name.slice(1);
    if (params.ObjectLockRetainUntilDate) params.ObjectLockRetainUntilDate = new Date(params.ObjectLockRetainUntilDate);
    if (params.Retention) params.Retention.RetainUntilDate = new Date(params.Retention.RetainUntilDate);
    const sdk = publisher || status === 403 ? scoped : owner;
    try {
      const response = await sdk[method](params);
      if (publisher && (status === 200 || status === 204)) {
        const detail = response.VersionId ?? response.ETag ?? response.Parts?.length ??
          response.Uploads?.length ?? response.UploadId ?? "-";
        console.log(name, response.$metadata.httpStatusCode, detail);
        continue;
      }
    } catch (error) {
      if (!error.$metadata?.httpStatusCode) throw error;
      console.log(name, error.$metadata.httpStatusCode, error.name);
      continue;
    }
    throw new Error("unexpected success for " + name);
  }
} finally {
  scoped.destroy();
  owner.destroy();
}
