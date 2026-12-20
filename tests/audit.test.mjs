import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import {
  auditGravatar, auditHIBP, buildReport, safePublicUrl, searchQueries, summarize,
} from "../audit.mjs";
import { createAuditServer } from "../server.mjs";

const noKeys = { hibp: "", github: "", gitlab: "", hibs: "", brave: "", googleKey: "", googleCx: "" };
const context = (fetchImpl, extra = {}) => ({ fetchImpl, keys: noKeys, hibpDelayMs: 0, ...extra });

test("a failed Gravatar lookup is unavailable, never a negative result", async () => {
  const result = await auditGravatar("person@example.com", context(async () => new Response("upstream error", { status: 503 })));
  assert.equal(result.status, "unavailable");
  assert.equal(result.findings.length, 0);
});

test("HIBP paste lookup runs even when the address has no breaches", async () => {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(String(url));
    if (String(url).includes("breachedaccount")) return new Response(null, { status: 404 });
    if (String(url).includes("pasteaccount")) {
      return Response.json([{ Source: "Pastebin", Id: "abc", Title: "Example", Date: "2024-01-01", EmailCount: 1 }]);
    }
    throw new Error("Unexpected URL");
  };
  const result = await auditHIBP("person@example.com", context(fetchImpl, { keys: { ...noKeys, hibp: "test-key" } }));
  assert.equal(urls.filter((url) => url.includes("pasteaccount")).length, 1);
  assert.equal(result.status, "found");
  assert.equal(result.findings[0].type, "public_paste");
});

test("query plans are bounded and thorough mode adds targeted discovery", () => {
  const standard = searchQueries("person@example.com");
  const thorough = searchQueries("person@example.com", "thorough");
  assert.equal(standard.length, 4);
  assert.equal(thorough.length, 9);
  assert.ok(standard.every((q) => q.query.includes('"person@example.com"')));
  assert.ok(thorough.some((q) => q.category === "public_paste"));
});

test("verification refuses loopback and local-network destinations", async () => {
  const ctx = context(async () => { throw new Error("Network must not be used"); });
  assert.equal(await safePublicUrl("http://127.0.0.1/private", ctx), null);
  assert.equal(await safePublicUrl("http://localhost/admin", ctx), null);
  assert.equal(await safePublicUrl("file:///etc/passwd", ctx), null);
});

test("summary keeps unavailable and unconfigured sources out of clear totals", () => {
  const summary = summarize([
    { status: "not_found" },
    { status: "not_found", partial: true },
    { status: "unavailable" },
    { status: "not_configured" },
    { status: "found" },
  ], []);
  assert.deepEqual(summary.sources, { found: 1, notFound: 1, unavailable: 2, notConfigured: 1, partial: 1 });
});

test("full pipeline returns explicit source states under total provider failure", async () => {
  const report = await buildReport("person@example.com", {
    fetchImpl: async () => new Response("down", { status: 503 }),
    credentials: noKeys,
    hibpDelayMs: 0,
    mxLookup: false,
  });
  assert.equal(report.findings.length, 0);
  assert.equal(report.summary.sources.notFound, 0);
  assert.ok(report.summary.sources.unavailable >= 6);
  assert.equal(report.summary.sources.notConfigured, 4);
  assert.equal(report.manualSearches.length, 4);
});

test("local server serves UI, validates streams, and rejects report traversal", async () => {
  const fixture = {
    schemaVersion: 2,
    email: "person@example.com",
    targets: ["person@example.com"],
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    elapsedMs: 1,
    sources: [],
    findings: [],
    summary: { findings: 0, severity: { high: 0, warn: 0, info: 0 }, sources: { found: 0, notFound: 0, unavailable: 0, notConfigured: 0, partial: 0 }, categories: {} },
    manualSearches: [],
    recommendations: [],
  };
  let auditCalls = 0;
  const server = createAuditServer({
    audit: async (email, options) => {
      auditCalls++;
      options.onEvent({ type: "start", sourceCount: 0, manualSearches: [] });
      options.onEvent({ type: "done", report: { ...fixture, email } });
      return fixture;
    },
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /Email exposure/);
    assert.equal((await fetch(`${base}/api/report?name=..%2Faudit.mjs`)).status, 404);
    const invalid = await (await fetch(`${base}/api/audit?email=invalid`)).text();
    assert.match(invalid, /Enter valid email addresses/);
    assert.equal(auditCalls, 0);
    const valid = await (await fetch(`${base}/api/audit?email=person%40example.com`)).text();
    assert.match(valid, /"type":"done"/);
    assert.equal(auditCalls, 1);
  } finally {
    server.closeAllConnections();
    server.close();
    await once(server, "close");
  }
});
