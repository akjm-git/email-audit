#!/usr/bin/env node
/** Local-only HTTP/SSE server. Start with: node server.mjs */

import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { integrationStatus } from "./src/config.mjs";
import { PUBLIC } from "./src/paths.mjs";
import { buildReport } from "./src/report.mjs";
import { createAvatarHandler } from "./src/server/avatars.mjs";
import { headers, respondJson } from "./src/server/http.mjs";
import { listReports, loadReport, readReportFile } from "./src/server/reports.mjs";
import { streamAudit } from "./src/server/stream.mjs";
import { handleRedaction } from "./src/server/redact.mjs";
import { SOURCE_CATALOG } from "./src/source-catalog.mjs";

const PORT = Number(process.env.PORT || 7778);
const STATIC = {
  "/": "index.html",
  "/index.html": "index.html",
  "/styles.css": "styles.css",
  "/app.js": "app.js",
};
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
};

export function createAuditServer({ audit = buildReport, avatarFetch = fetch } = {}) {
  const serveAvatar = createAvatarHandler({ avatarFetch });
  return createServer((req, res) => {
    let url;
    try { url = new URL(req.url, "http://localhost"); }
    catch { return respondJson(res, 400, { error: "Invalid request URL" }); }
    if (req.method === "POST" && url.pathname === "/api/redact") return handleRedaction(req, res);
    if (req.method !== "GET") return respondJson(res, 405, { error: "Method not allowed" });
    if (STATIC[url.pathname]) {
      const name = STATIC[url.pathname];
      try {
        const body = readFileSync(join(PUBLIC, name));
        res.writeHead(200, { ...headers, "content-type": TYPES[extname(name)] });
        return res.end(body);
      } catch { return respondJson(res, 500, { error: `Unable to read ${name}` }); }
    }
    if (url.pathname === "/api/avatar") return serveAvatar(res, url);
    if (url.pathname === "/api/config") {
      const integrations = integrationStatus();
      const connectors = Object.entries(SOURCE_CATALOG).map(([source, item]) => ({
        source, label: item.label, keyless: Boolean(item.keyless),
        ready: Boolean(item.keyless || (item.credential && integrations[item.credential])),
      }));
      return respondJson(res, 200, { integrations, connectors });
    }
    if (url.pathname === "/api/reports") return respondJson(res, 200, { reports: listReports() });
    if (url.pathname === "/api/report") {
      const report = loadReport(url.searchParams.get("name") || "");
      return report ? respondJson(res, 200, report) : respondJson(res, 404, { error: "Report not found" });
    }
    if (url.pathname === "/api/download") {
      const name = url.searchParams.get("name") || "";
      const body = readReportFile(name);
      if (!body) return respondJson(res, 404, { error: "Report not found" });
      res.writeHead(200, {
        ...headers,
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="${name}"`,
      });
      return res.end(body);
    }
    if (url.pathname === "/api/audit") return streamAudit(req, res, url, url.searchParams.get("save") === "1", audit);
    return respondJson(res, 404, { error: "Not found" });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createAuditServer();
  server.listen(PORT, "127.0.0.1", () => {
    console.log(`\nEmail Exposure Audit V3 → http://localhost:${PORT}`);
    console.log("Listening on 127.0.0.1 only. Do not expose this service.\n");
  });
}
