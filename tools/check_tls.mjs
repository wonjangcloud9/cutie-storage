// A TLS-only probe for the Node runtime used by an on-premises S3 application.
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { connect, createSecureContext } from "node:tls";
import { once } from "node:events";

const usage = "node tools/check_tls.mjs https://HOST:PORT CA.pem [--hybrid|--classical]";
const [endpoint, caPath, mode, ...extra] = process.argv.slice(2);
if (endpoint === "--help") {
  console.log(usage);
  process.exit(0);
}
if (!endpoint || !caPath || extra.length || ![undefined, "--hybrid", "--classical"].includes(mode)) {
  console.error(usage);
  process.exit(2);
}
const group = mode === "--hybrid" ? "X25519MLKEM768" : mode === "--classical" ? "X25519" : "auto";
const result = { node: process.version, openssl: process.versions.openssl, requested: group, ok: false };
let socket;
let timer;
try {
  const url = new URL(endpoint);
  if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/"
      || url.search || url.hash || url.port === "0") {
    throw new Error("Expected an HTTPS origin");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const ca = readFileSync(caPath);
  const secureContext = createSecureContext({ ca, minVersion: "TLSv1.3", maxVersion: "TLSv1.3",
    ecdhCurve: group });
  socket = connect({ host, port: Number(url.port || 443), servername: isIP(host) ? undefined : host,
    secureContext, rejectUnauthorized: true });
  timer = setTimeout(() => socket.destroy(Object.assign(new Error(), { code: "ETIMEDOUT" })), 8000);
  await once(socket, "secureConnect");
  result.protocol = socket.getProtocol();
  result.ok = socket.authorized && result.protocol === "TLSv1.3";
} catch (error) {
  result.error = error.code ?? "INVALID_INPUT";
} finally {
  clearTimeout(timer);
  socket?.destroy();
}
console.log(JSON.stringify(result));
if (!result.ok) process.exitCode = 1;
