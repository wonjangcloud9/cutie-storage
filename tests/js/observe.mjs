// Only invoked in positive SDK suites. The error probes run separately.
import { appendFileSync } from "node:fs";

export function observe(client) {
  const report = process.env.CUTIE_JS_REPORT;
  if (!report) return;
  client.middlewareStack.add((next, context) => async args => {
    const result = await next(args);
    const status = result.output.$metadata.httpStatusCode;
    if (status >= 200 && status < 300 && !result.output.Errors?.length) {
      appendFileSync(report, context.commandName.replace(/Command$/, "") + "\n");
    }
    return result;
  }, { step: "initialize", name: "observedSuccess" });
}
