import { redactReport } from "../redact.mjs";
import { respondJson } from "./http.mjs";

const MAX_BODY_BYTES = 5 * 1024 * 1024;

/** Local-only redaction for finished or partially streamed UI reports. */
export async function handleRedaction(req, res) {
  const announced = Number(req.headers["content-length"] || 0);
  if (announced > MAX_BODY_BYTES) {
    req.resume();
    return respondJson(res, 413, { error: "Report is too large to redact (5 MiB limit)." });
  }
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) return respondJson(res, 413, { error: "Report is too large to redact (5 MiB limit)." });
      chunks.push(chunk);
    }
  } catch {
    return respondJson(res, 400, { error: "Could not read the report request." });
  }
  try {
    const report = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return respondJson(res, 200, redactReport(report));
  } catch (error) {
    return respondJson(res, 400, { error: `Invalid report for redaction: ${String(error?.message || error).slice(0, 160)}` });
  }
}
