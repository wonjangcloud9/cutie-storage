import { S3 } from "@aws-sdk/client-s3";
import assert from "node:assert/strict";

const [, , Key, mode] = process.argv;
const s3 = new S3({ forcePathStyle: true });
const obj = { Bucket: "archive", Key };
const write = s3.putObject({ ...obj, Body: mode });
if (mode === "blocked") await assert.rejects(write, { name: "ServiceUnavailable" });
else await write;
assert.equal(await (await s3.getObject(obj)).Body.transformToString(), "original");
await assert.rejects(s3.getObject({ ...obj, Bucket: "outside" }), { name: "AccessDenied" });
s3.destroy();
