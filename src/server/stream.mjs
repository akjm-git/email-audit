import { isValidEmail, normalizeEmail } from "../core.mjs";
import { headers } from "./http.mjs";
import { saveReport } from "./reports.mjs";

export function streamAudit(req, res, url, save, audit) {
  const email = normalizeEmail(url.searchParams.get("email"));
  const aliases = [...new Set((url.searchParams.get("aliases") || "").split(",").map(normalizeEmail).filter(Boolean))];
  res.writeHead(200, {
    ...headers,
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-cache, no-transform",
    connection: "keep-alive",
    "x-accel-buffering": "no",
  });
  const controller = new AbortController();
  let closed = false;
  const send = (event) => {
    if (closed) return;
    try { res.write(`event: step\ndata: ${JSON.stringify(event)}\n\n`); }
    catch { controller.abort(); }
  };
  const heartbeat = setInterval(() => {
    if (!closed) res.write(": ping\n\n");
  }, 15000);
  const cleanup = () => clearInterval(heartbeat);
  res.on("close", () => {
    closed = true;
    cleanup();
    if (!res.writableEnded) controller.abort();
  });
  res.write(": connected\n\n");
  if (!isValidEmail(email) || aliases.length > 3 || aliases.some((a) => !isValidEmail(a))) {
    send({ type: "error", message: aliases.length > 3 ? "Use at most three aliases." : "Enter valid email addresses (three aliases maximum)." });
    cleanup();
    res.end();
    return;
  }
  audit(email, {
    aliases,
    webDepth: url.searchParams.get("depth") === "thorough" ? "thorough" : "standard",
    verifyWeb: url.searchParams.get("verify") !== "0",
    mxLookup: url.searchParams.get("mx") !== "0",
    signal: controller.signal,
    onEvent(event) {
      if (event.type === "done" && save) {
        try { event.savedAs = saveReport(event.report); }
        catch (error) { event.saveError = String(error.message || error); }
      }
      send(event);
    },
  }).then(() => {
    cleanup();
    if (!closed) res.end();
  }).catch((error) => {
    cleanup();
    if (!closed && !controller.signal.aborted) {
      send({ type: "error", message: String(error.message || error) });
      res.end();
    }
  });
}
