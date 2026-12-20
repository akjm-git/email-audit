import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import {
  analyzeAddress, auditAddressProfile, auditGitLabMentions, auditHibsDomain,
  auditStackOverflowMentions, buildCoverageLedger, buildExposureSummary, buildIdentityGraph,
  buildVerdict, containsExactEmail, dataTagsFromClasses, mergeExposure, normalizeExposure, normalizeReport,
  parseHibsNdjson, redactReport, searchQueries, uniqueFindings,
} from "../audit.mjs";
import { createAuditServer } from "../server.mjs";

const noKeys = { hibp: "", github: "", gitlab: "", hibs: "", brave: "", googleKey: "", googleCx: "" };
const context = (fetchImpl, extra = {}) => ({ fetchImpl, keys: noKeys, hibpDelayMs: 0, ...extra });

test("exact email matching rejects a larger mailbox token", () => {
  assert.equal(containsExactEmail("Contact <person@example.com>.", "person@example.com"), true);
  assert.equal(containsExactEmail("notperson@example.com", "person@example.com"), false);
  assert.equal(containsExactEmail("person@example.com.evil", "person@example.com"), false);
  assert.equal(containsExactEmail("person@example.com@evil.test", "person@example.com"), false);
  assert.equal(containsExactEmail("person&#64;example.com".replace(/&#64;/g, "@"), "person@example.com"), true);
});

test("exposure normalization is explicit, bounded, and merges without losing exposed data", () => {
  const unknown = normalizeExposure({ audience: "invalid", identityLinked: "yes", dataExposed: ["not_a_tag"] });
  assert.equal(unknown.audience, "unknown");
  assert.equal(unknown.identityLinked, null);
  assert.deepEqual(unknown.dataExposed, []);
  const pivot = { from: "person@example.com", to: "https://example.com", basis: "Exact evidence", confidence: "high" };
  const merged = mergeExposure(
    { audience: "corpus_subscriber", visibility: "restricted_api", discoverability: "domain_lookup", dataExposed: ["password_data"], pivots: [pivot], identityLinked: false },
    { audience: "public_web", visibility: "public_api", discoverability: "exact_address_search", dataExposed: ["name", "password_data"], pivots: [pivot], identityLinked: true },
  );
  assert.equal(merged.audience, "public_web");
  assert.equal(merged.visibility, "public_api");
  assert.equal(merged.discoverability, "exact_address_search");
  assert.deepEqual(merged.dataExposed.sort(), ["name", "password_data"]);
  assert.equal(merged.pivots.length, 1);
  assert.equal(merged.identityLinked, true);
  assert.deepEqual(dataTagsFromClasses(["Email addresses", "Password hashes", "IP addresses", "Dates of birth"]),
    ["email_address", "password_data", "ip_address", "date_of_birth"]);
});

test("cross-provider duplicates merge exposure, evidence, severity, and corroboration", () => {
  const base = {
    target: "person@example.com", type: "public_document", title: "Public document",
    detail: "Evidence", id: "first", source: "brave_search", severity: "info", confidence: "medium",
    url: "https://example.com/document?utm_source=search",
    exposure: { audience: "corpus_subscriber", visibility: "restricted_api", discoverability: "domain_lookup", dataExposed: ["document_mention"], identityLinked: null },
    evidence: { state: "search_snippet_only" },
  };
  const second = {
    ...base, id: "second", source: "google_search", severity: "warn", confidence: "high",
    url: "https://example.com/document",
    exposure: { audience: "public_web", visibility: "public_indexed", discoverability: "exact_address_search", dataExposed: ["email_address", "document_mention"], identityLinked: false },
    evidence: { state: "verified_live", observedAt: "2026-01-01T00:00:00Z" },
  };
  const merged = uniqueFindings([{ findings: [base] }, { findings: [second] }]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].severity, "warn");
  assert.equal(merged[0].confidence, "high");
  assert.equal(merged[0].evidence.state, "verified_live");
  assert.equal(merged[0].exposure.audience, "public_web");
  assert.deepEqual(merged[0].exposure.dataExposed.sort(), ["document_mention", "email_address"]);
  assert.deepEqual(merged[0].duplicateSources, ["brave_search", "google_search"]);
});

test("coverage separates evidence, bounded negatives, partial work, and configuration gaps", () => {
  const ledger = buildCoverageLedger([
    { source: "gravatar", label: "Gravatar", target: "person@example.com", status: "not_found", findings: [] },
    { source: "leakcheck", label: "LeakCheck", target: "person@example.com", status: "found", findings: [{ id: "one" }] },
    { source: "github_commits", label: "GitHub commits", target: "person@example.com", status: "not_found", partial: true, findings: [], warnings: ["page failed"] },
    { source: "hibp", label: "Have I Been Pwned", target: null, status: "not_configured", findings: [] },
    { source: "openpgp", label: "OpenPGP", target: "person@example.com", status: "unavailable", findings: [], error: "timeout" },
  ]);
  assert.equal(ledger.groups.confirmedNegative.length, 1);
  assert.equal(ledger.groups.evidence.length, 1);
  assert.equal(ledger.groups.incomplete.length, 2);
  assert.equal(ledger.groups.notConfigured.length, 1);
  assert.match(ledger.groups.confirmedNegative[0].meaning, /nothing about other avatar/i);
  assert.ok(ledger.notChecked.some((item) => item.id === "keybase_email"));
  assert.ok(ledger.notChecked.some((item) => item.id === "auth_flows"));
});

test("verdict never presents missing evidence or failed checks as a clean bill of health", () => {
  const coverage = buildCoverageLedger([
    { source: "gravatar", label: "Gravatar", target: "person@example.com", status: "not_found", findings: [] },
    { source: "openpgp", label: "OpenPGP", target: "person@example.com", status: "unavailable", findings: [], error: "down" },
    { source: "hibp", label: "HIBP", target: null, status: "not_configured", findings: [] },
  ]);
  const verdict = buildVerdict({ findings: [], coverage, targets: ["person@example.com"] });
  assert.match(verdict, /No evidence findings/);
  assert.match(verdict, /does not establish/);
  assert.match(verdict, /1 source check was incomplete or unavailable/);
  assert.match(verdict, /1 optional source was not configured/);
  const summary = buildExposureSummary({ findings: [], coverage, targets: ["person@example.com"] });
  assert.equal(summary.matrix.filter((row) => row.outcome === "not_found").length, 1);
  assert.equal(summary.matrix[0].discoverability, "hash_lookup");
});

test("address analysis recognizes Gmail canonical aliases without applying those rules to custom domains", () => {
  const gmail = analyzeAddress("Alex.Example+Shopping@Googlemail.com");
  assert.equal(gmail.provider.operator, "Google");
  assert.equal(gmail.normalization.canonicalAddress, "alexexample@gmail.com");
  assert.equal(gmail.aliasSuggestions.length, 1);
  assert.equal(gmail.aliasSuggestions[0].canonicalEquivalent, true);
  assert.match(gmail.reveals.join(" "), /dots/i);

  const custom = analyzeAddress("Person+Tag@example.org");
  assert.equal(custom.provider, null);
  assert.equal(custom.kind, "custom_domain");
  assert.equal(custom.normalization.canonicalAddress, "person@example.org");
  assert.equal(custom.aliasSuggestions[0].canonicalEquivalent, false);
  assert.equal(custom.normalization.providerDependent, true);
  const emptyTag = analyzeAddress("Person+@example.org");
  assert.equal(emptyTag.localPartClues.hasPlusTag, true);
  assert.equal(emptyTag.aliasSuggestions[0].address, "person@example.org");

  const role = analyzeAddress("Info@example.org");
  assert.equal(role.kind, "role_address");
  assert.equal(role.localPartClues.roleLike, true);
});

test("custom-domain MX analysis reveals only routing and preserves unavailable semantics", async () => {
  let queried;
  const profile = await auditAddressProfile("person@example.org", {
    resolveMx: async (domain) => {
      queried = domain;
      return [{ exchange: "example-org.mail.protection.outlook.com", priority: 0 }];
    },
  });
  assert.equal(queried, "example.org");
  assert.equal(profile.mailRouting.state, "completed");
  assert.equal(profile.mailRouting.operator, "Microsoft");
  assert.equal(profile.mailRouting.records.length, 1);
  assert.ok(profile.manualChecks.every((check) => check.audience === "public_web"));

  const failed = await auditAddressProfile("person@example.org", {
    resolveMx: async () => { throw new Error("DNS unavailable"); },
  });
  assert.equal(failed.mailRouting.state, "unavailable");
  assert.match(failed.mailRouting.note, /not a negative/i);

  const gmail = await auditAddressProfile("person@gmail.com", {
    resolveMx: async () => { throw new Error("known providers must not need this query"); },
  });
  assert.equal(gmail.mailRouting.state, "not_needed");
});

test("identity graph follows exact artefacts and does not connect targets by name similarity", () => {
  const email = "person@example.com";
  const other = "other@example.net";
  const identity = buildIdentityGraph([email, other], [{
    profile: {
      source: "gravatar", label: "Gravatar", target: email, title: "Shared Name",
      profileUrl: "https://gravatar.com/example",
      fields: [{ label: "Name", value: "Shared Name" }],
      links: [{ name: "Website", url: "https://example.com/" }],
      accounts: [{ name: "github", url: "https://github.com/person" }],
    },
  }, {
    profile: {
      source: "github", label: "GitHub", target: other, title: "Shared Name",
      profileUrl: "https://github.com/someone-else", fields: [{ label: "Name", value: "Shared Name" }], links: [],
    },
  }]);
  const ownPaths = identity.paths.filter((path) => path.target === email);
  assert.equal(ownPaths.length, 2);
  assert.ok(ownPaths.some((path) => path.steps.some((step) => step.url === "https://example.com")));
  assert.ok(ownPaths.every((path) => path.steps.every((step) => step.confidence === undefined || step.confidence === "high")));
  const ownNodes = new Set(ownPaths.flatMap((path) => path.steps.map((step) => step.id)));
  assert.equal(ownNodes.has("url:https://github.com/someone-else"), false);
  assert.equal(identity.edges.some((edge) => edge.basis.toLowerCase().includes("similar")), false);
  assert.deepEqual(buildIdentityGraph([email], [{ profile: null, profiles: [] }]).paths, []);
});

test("v2 reports gain explicit unknown exposure and compatibility metadata without rewriting evidence", () => {
  const legacy = {
    schemaVersion: 2, email: "person@example.com", targets: ["person@example.com"],
    sources: [{ source: "gravatar", label: "Gravatar", target: "person@example.com", status: "not_found", findings: [] }],
    findings: [{ id: "legacy-1", source: "gravatar", target: "person@example.com", type: "public_profile", title: "Original title", severity: "info", confidence: "high" }],
  };
  const upgraded = normalizeReport(legacy);
  assert.equal(upgraded.schemaVersion, 3);
  assert.equal(upgraded.loadedFromSchemaVersion, 2);
  assert.equal(upgraded.findings[0].title, "Original title");
  assert.equal(upgraded.findings[0].exposure.audience, "unknown");
  assert.equal(upgraded.exposureSummary.matrix[0].audience, "unknown");
  assert.equal(upgraded.coverage.groups.confirmedNegative.length, 1);
  assert.equal(legacy.schemaVersion, 2);
});

test("redacted reports are allowlisted summaries with no identifying evidence text", () => {
  const email = "person@example.com";
  const rawFinding = {
    id: "raw-id", source: "hudson_rock", target: email, type: "infostealer_exposure",
    title: "The Octocat secret-detail", detail: "Contact person@example.com at https://example.com/private",
    severity: "high", confidence: "high",
    exposure: {
      audience: "corpus_subscriber", visibility: "public_api", discoverability: "exact_address_search",
      dataExposed: ["password_data", "device_info"], identityLinked: true,
      pivots: [{ from: email, to: "https://example.com", basis: "secret-detail", confidence: "high" }],
    },
    evidence: { state: "structured_source", observedAt: "2026-01-01T00:00:00Z" },
    items: [{ name: "secret-detail", computerName: "DESKTOP-1", ip: "192.0.2.5", originUrl: "https://example.com" }],
    url: "https://example.com/private",
  };
  const raw = {
    schemaVersion: 3, email, targets: [email], options: { webDepth: "standard", verifyWeb: true },
    startedAt: "2026-01-01T00:00:00Z", finishedAt: "2026-01-01T00:00:02Z", elapsedMs: 2000,
    sources: [{ source: "hudson_rock", label: "Hudson Rock", target: email, status: "found", findings: [rawFinding], error: email, originUrl: "https://example.com" }],
    findings: [rawFinding],
    publicProfile: { profiles: [{ target: email, title: "The Octocat", fields: [{ label: "Name", value: "The Octocat" }], links: [{ name: "Site", url: "https://example.com" }] }] },
    addressProfiles: [{ target: email, domain: "example.com", kind: "custom_domain", aliasSuggestions: [{ address: "other@example.com" }], mailRouting: { state: "completed", records: [{ exchange: "mx.example.com" }] } }],
    identity: { paths: [{ steps: [{ label: "The Octocat" }] }], nodes: [{ label: "The Octocat" }], edges: [] },
  };
  const redacted = redactReport(raw);
  const serialized = JSON.stringify(redacted);
  for (const sensitive of [email, "example.com", "The Octocat", "secret-detail", "DESKTOP-1", "192.0.2.5", "other@example.com", "mx.example.com"]) {
    assert.equal(serialized.includes(sensitive), false, `redacted report leaked ${sensitive}`);
  }
  assert.deepEqual(redacted.targets, ["[address 1]"]);
  assert.equal(redacted.findings[0].title.includes("supporting details redacted"), true);
  assert.equal(redacted.findings[0].items, undefined);
  assert.equal(redacted.findings[0].url, undefined);
  assert.deepEqual(redacted.findings[0].exposure.pivots, []);
  assert.equal(redacted.identity.pathCount, 1);
  assert.deepEqual(redacted.identity.paths, []);
  assert.equal(redacted.addressProfiles[0].domain, undefined);
  assert.equal(raw.sources[0].originUrl, "https://example.com", "input must not be mutated");
  assert.equal(redacted.exposureSummary.targetComparisons[0].target, "[address 1]");
});

test("GitLab issues require a token, authenticate server-side, and retain exact matches only", async () => {
  const unconfigured = await auditGitLabMentions("person@example.com", context(async () => { throw new Error("must not fetch"); }));
  assert.equal(unconfigured.status, "not_configured");
  let seen;
  const result = await auditGitLabMentions("person@example.com", context(async (url, options) => {
    seen = { url: String(url), headers: options.headers };
    return Response.json([
      { title: "Contact person@example.com", description: "", state: "opened", web_url: "https://gitlab.com/group/project/-/issues/1", references: { full: "group/project#1" } },
      { title: "Unrelated", description: "Nothing here", web_url: "https://gitlab.com/group/project/-/issues/2" },
    ]);
  }, { keys: { ...noKeys, gitlab: "gitlab-secret" } }));
  assert.equal(result.status, "found");
  assert.equal(result.findings[0].items.length, 1);
  assert.equal(seen.headers["private-token"], "gitlab-secret");
  assert.equal(new URL(seen.url).searchParams.get("confidential"), "false");
  assert.equal(result.findings[0].exposure.dataExposed.includes("public_mention"), true);
});

test("Stack Overflow uses documented body search and independently confirms the address", async () => {
  let params;
  const result = await auditStackOverflowMentions("person@example.com", context(async (url) => {
    params = new URL(String(url)).searchParams;
    return Response.json({ items: [
      { title: "Exact", body: "Mail person@example.com for details", link: "https://stackoverflow.com/q/1", creation_date: 1700000000, owner: { display_name: "Poster" } },
      { title: "Noise", body: "No exact address", link: "https://stackoverflow.com/q/2" },
    ], backoff: 0, quota_remaining: 999 });
  }));
  assert.equal(params.get("body"), "person@example.com");
  assert.equal(params.get("filter"), "withbody");
  assert.equal(result.findings[0].items.length, 1);
  assert.equal(result.quotaRemaining, 999);
});

test("Stack Overflow aliases honour a provider backoff without real sleeps in tests", async () => {
  const sleeps = [];
  let calls = 0;
  const ctx = context(async () => {
    calls++;
    return Response.json({ items: [], backoff: calls === 1 ? 5 : 0 });
  }, { sleepImpl: async (ms) => { sleeps.push(ms); } });
  const [first, second] = await Promise.all([
    auditStackOverflowMentions("one@example.com", ctx),
    auditStackOverflowMentions("two@example.net", ctx),
  ]);
  assert.equal(first.status, "not_found");
  assert.equal(second.status, "not_found");
  assert.equal(calls, 2);
  assert.equal(sleeps.length, 1);
  assert.ok(sleeps[0] > 0 && sleeps[0] <= 5000);
});

test("Have I Been Squatted requires Done, parses bounded domain signals, and never sends the local part", async () => {
  const events = [
    { op: "Dns", permutation: "Levenshtein", data: { domain: "exaample.com" } },
    { op: "Classification", data: { domain: "exaample.com", phishing: 0.9 } },
    { op: "Meta", data: { kind: "Done" } },
  ].map((event) => JSON.stringify(event)).join("\n");
  const parsed = parseHibsNdjson(events);
  assert.equal(parsed.done, true);
  assert.equal(parsed.records[0].name, "exaample.com");
  assert.equal(parsed.records[0].phishingScore, 0.9);
  assert.equal(parsed.records[0].hasDns, true);
  assert.equal(parseHibsNdjson(JSON.stringify({ op: "Dns", data: { domain: "exaample.com" } })).incomplete, true);
  assert.throws(() => parseHibsNdjson(JSON.stringify({ op: "Meta", data: { kind: "Error", message: "failed" } })), /failed/);

  let seen;
  const result = await auditHibsDomain("person@example.com", context(async (url, options) => {
    seen = { url: String(url), authorization: options.headers.authorization };
    return new Response(events, { status: 200, headers: { "content-type": "application/x-ndjson" } });
  }, { keys: { ...noKeys, hibs: "hibs-secret" } }));
  assert.equal(result.status, "found");
  assert.equal(result.findings[0].type, "domain_impersonation_risk");
  assert.equal(result.findings[0].severity, "warn");
  assert.equal(seen.url.includes("person"), false);
  assert.match(seen.url, /example\.com$/);
  assert.equal(seen.authorization, "Bearer hibs-secret");

  const incomplete = await auditHibsDomain("person@example.com", context(async () => new Response(JSON.stringify({ op: "Dns", data: { domain: "exaample.com" } }), { status: 200 }), { keys: { ...noKeys, hibs: "key" } }));
  assert.equal(incomplete.status, "found");
  assert.equal(incomplete.partial, true);
});

test("thorough discovery remains bounded and adds the documented source templates", () => {
  const standard = searchQueries("person@example.com");
  const thorough = searchQueries("person@example.com", "thorough");
  assert.equal(standard.length, 4);
  assert.equal(thorough.length, 9);
  for (const label of ["CV and resume documents", "Forums and Q&A", "Package registries"]) {
    assert.ok(thorough.some((query) => query.label === label));
  }
  assert.ok(thorough.every((query) => query.query.includes('"person@example.com"')));
  assert.ok(thorough.find((query) => query.label === "Public paste sites").query.includes("justpaste.it"));
});

test("every JavaScript ID selector exists in the local report UI", () => {
  const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
  const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
  const selectedIds = [...app.matchAll(/\$\("#([a-zA-Z0-9_-]+)"\)/g)].map((match) => match[1]);
  assert.ok(selectedIds.length > 30);
  assert.deepEqual(selectedIds.filter((id) => !htmlIds.has(id)), []);
  assert.match(html, /Who can find what/);
  assert.match(html, /Coverage and blind spots/);
  assert.match(html, /Download redacted JSON/);
  assert.match(html, /Email Exposure Audit · V3/);
});

test("local redaction endpoint returns a safe download and rejects invalid input", async () => {
  const server = createAuditServer({ audit: async () => {} });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const response = await fetch(`${base}/api/redact`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({
        schemaVersion: 2, email: "person@example.com", targets: ["person@example.com"], sources: [],
        findings: [{ source: "gravatar", target: "person@example.com", type: "public_profile", title: "Sensitive Name", detail: "https://example.com/secret" }],
      }),
    });
    assert.equal(response.status, 200);
    const text = await response.text();
    assert.equal(text.includes("person@example.com"), false);
    assert.equal(text.includes("Sensitive Name"), false);
    assert.equal(text.includes("example.com/secret"), false);
    const invalid = await fetch(`${base}/api/redact`, { method: "POST", body: "not-json" });
    assert.equal(invalid.status, 400);
    const config = await fetch(`${base}/api/config`);
    const body = await config.json();
    assert.ok(body.connectors.some((item) => item.source === "stackoverflow_mentions" && item.ready));
    assert.ok(body.connectors.some((item) => item.source === "gitlab_mentions" && typeof item.ready === "boolean"));
  } finally {
    server.closeAllConnections();
    server.close();
    await once(server, "close");
  }
});
