import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import { canonicalUrl, containsExactEmail, finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

const WEB_EXPOSURE_DATA = {
  public_document: ["email_address", "document_mention", "public_mention"],
  public_paste: ["email_address", "paste_mention", "public_mention"],
  public_profile: ["email_address", "public_mention", "linked_accounts"],
  public_commit: ["email_address", "commit_metadata", "public_mention"],
  public_mention: ["email_address", "public_mention"],
};

export function searchQueries(email, depth = "standard") {
  const e = `"${email}"`;
  const queries = [
    { category: "public_mention", label: "Exact address", query: e },
    { category: "public_document", label: "Indexed documents", query: `${e} (filetype:pdf OR filetype:xlsx OR filetype:csv)` },
    { category: "public_commit", label: "Developer platforms", query: `${e} (site:github.com OR site:gitlab.com OR site:bitbucket.org)` },
    { category: "public_profile", label: "Profiles and contact pages", query: `${e} (profile OR contact OR about)` },
  ];
  if (depth === "thorough") {
    queries.push(
      { category: "public_profile", label: "Social and identity profiles", query: `${e} (site:keybase.io OR site:linkedin.com/in OR site:about.me)` },
      { category: "public_paste", label: "Public paste sites", query: `${e} (site:pastebin.com OR site:rentry.co OR site:controlc.com OR site:justpaste.it)` },
      { category: "public_document", label: "CV and resume documents", query: `${e} (resume OR cv OR filetype:doc OR filetype:docx)` },
      { category: "public_mention", label: "Forums and Q&A", query: `${e} (site:reddit.com OR site:stackoverflow.com OR site:stackexchange.com)` },
      { category: "public_mention", label: "Package registries", query: `${e} (site:npmjs.com OR site:pypi.org OR site:rubygems.org OR site:packagist.org)` },
    );
  }
  return queries;
}

export function manualSearches(targets, depth) {
  return targets.flatMap((target) => searchQueries(target, depth).map((q) => ({
    target, ...q, audience: "public_web", url: `https://www.google.com/search?${new URLSearchParams({ q: q.query })}`,
  })));
}

export function classifyWebResult(result, fallback = "public_mention") {
  const value = `${result.url || ""} ${result.title || ""}`.toLowerCase();
  if (/pastebin\.com|rentry\.co|controlc\.com|justpaste\.it/.test(value)) return "public_paste";
  if (/\.(?:pdf|docx?|xlsx?|csv)(?:$|[?#])/.test(value)) return "public_document";
  if (/github\.com|gitlab\.com|bitbucket\.org/.test(value) && /\/commit\/|\/commits\/|\/pull\/|\/issues\//.test(value)) return "public_commit";
  if (/gravatar\.com|keybase\.io|linkedin\.com\/in|about\.me|stackoverflow\.com\/users|stackexchange\.com\/users|reddit\.com\/user|\/profile|\/contact|\/about/.test(value)) return "public_profile";
  return fallback;
}

function privateIp(address) {
  let ip = String(address).toLowerCase().split("%")[0];
  if (ip.startsWith("::ffff:")) ip = ip.slice(7);
  if (isIP(ip) === 4) {
    const n = ip.split(".").map(Number);
    return n[0] === 0 || n[0] === 10 || n[0] === 127 || n[0] >= 224 ||
      (n[0] === 100 && n[1] >= 64 && n[1] <= 127) ||
      (n[0] === 169 && n[1] === 254) ||
      (n[0] === 172 && n[1] >= 16 && n[1] <= 31) ||
      (n[0] === 192 && n[1] === 168) ||
      (n[0] === 192 && n[1] === 0 && n[2] === 0) ||
      (n[0] === 192 && n[1] === 0 && n[2] === 2) ||
      (n[0] === 198 && (n[1] === 18 || n[1] === 19 || n[1] === 51)) ||
      (n[0] === 203 && n[1] === 0 && n[2] === 113);
  }
  if (isIP(ip) === 6) return ip === "::" || ip === "::1" || /^(fc|fd|fe[89ab]|ff)/.test(ip);
  return true;
}

export async function safePublicUrl(value, ctx) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    if (url.port && !["80", "443"].includes(url.port)) return null;
    const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return null;
    if (isIP(host)) return privateIp(host) ? null : url;
    const addresses = await dnsLookup(host, { all: true, verbatim: true, signal: ctx.signal });
    if (!addresses.length || addresses.some((a) => privateIp(a.address))) return null;
    return url;
  } catch { return null; }
}

function normalizedPageText(text) {
  return text.slice(0, 1_000_000).toLowerCase()
    .replace(/&#(?:64|0*64);|&#x0*40;/gi, "@")
    .replace(/%40/gi, "@")
    .replace(/&quot;/gi, '"')
    .replace(/&amp;/gi, "&");
}

async function verifyCandidate(candidate, email, ctx) {
  let current = await safePublicUrl(candidate.url, ctx);
  if (!current) return { state: "fetch_unavailable" };
  try {
    for (let redirects = 0; redirects < 4; redirects++) {
      const r = await request(current, ctx, { timeout: 8000, redirect: "manual", headers: { accept: "text/html,text/plain;q=0.9" } });
      if ([301, 302, 303, 307, 308].includes(r.status)) {
        const location = r.headers.get("location");
        if (!location) return { state: "fetch_unavailable" };
        current = await safePublicUrl(new URL(location, current).toString(), ctx);
        if (!current) return { state: "fetch_unavailable" };
        continue;
      }
      const contentType = r.headers.get("content-type") || "";
      if (r.status !== 200 || !/^text\/(?:html|plain)\b|^application\/xhtml\+xml\b/i.test(contentType)) {
        return { state: "fetch_unavailable" };
      }
      const matched = containsExactEmail(normalizedPageText(r.text), email);
      return { state: matched ? "verified_live" : "fetch_unavailable", finalUrl: current.toString() };
    }
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
  }
  return { state: "fetch_unavailable" };
}

async function mapPool(items, limit, worker) {
  const results = new Array(items.length);
  let index = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (index < items.length) {
      const current = index++;
      results[current] = await worker(items[current], current);
    }
  }));
  return results;
}

async function searchBrave(query, ctx) {
  const r = await request(`https://api.search.brave.com/res/v1/web/search?${new URLSearchParams({ q: query, count: "10" })}`, ctx, {
    headers: { accept: "application/json", "x-subscription-token": ctx.keys.brave }, timeout: 20000,
  });
  if (r.status !== 200 || !r.json) throw new Error(`Brave Search returned HTTP ${r.status}`);
  return (r.json.web?.results || []).map((item) => ({
    title: item.title || item.url, url: item.url, description: item.description || "", date: item.page_age || null,
  }));
}

async function searchGoogle(query, ctx) {
  const params = new URLSearchParams({ key: ctx.keys.googleKey, cx: ctx.keys.googleCx, q: query, num: "10" });
  const r = await request(`https://www.googleapis.com/customsearch/v1?${params}`, ctx, { timeout: 20000 });
  if (r.status !== 200 || !r.json) throw new Error(`Google Custom Search returned HTTP ${r.status}: ${r.json?.error?.message || "request failed"}`);
  return (r.json.items || []).map((item) => ({
    title: item.title || item.link, url: item.link, description: item.snippet || "", date: null,
  }));
}

export async function auditWebSearch(email, provider, ctx) {
  const source = `${provider}_search`;
  const label = `${provider === "brave" ? "Brave" : "Google"} public-web discovery`;
  const search = provider === "brave" ? searchBrave : searchGoogle;
  const candidates = new Map();
  const errors = [];
  const queryCount = {};
  const queries = searchQueries(email, ctx.webDepth);
  for (const query of queries) {
    try {
      const results = await search(query.query, ctx);
      queryCount[query.label] = results.length;
      for (const result of results) {
        if (!result.url || !/^https?:\/\//i.test(result.url)) continue;
        const key = canonicalUrl(result.url);
        if (!candidates.has(key)) {
          candidates.set(key, { ...result, url: key, categories: new Set(), matchedQueries: new Set() });
        }
        const existing = candidates.get(key);
        existing.categories.add(classifyWebResult(result, query.category));
        existing.matchedQueries.add(query.label);
        if (!existing.description && result.description) existing.description = result.description;
      }
    } catch (error) {
      if (ctx.signal?.aborted) throw error;
      errors.push(`${query.label}: ${messageOf(error)}`);
    }
  }
  const values = [...candidates.values()];
  if (ctx.verifyWeb) {
    await mapPool(values.slice(0, 10), 2, async (candidate) => {
      candidate.verification = await verifyCandidate(candidate, email, ctx);
    });
  }
  const findings = [];
  for (const candidate of values) {
    const state = candidate.verification?.state || "search_snippet_only";
    const text = `${candidate.title}\n${candidate.description}`.toLowerCase();
    const exactSnippet = containsExactEmail(normalizedPageText(text), email);
    const confidence = state === "verified_live" ? "high" : exactSnippet ? "medium" : "low";
    // Search engines return loosely matched pages (contact forms, email-finder
    // tools, unrelated blog posts). If the address is neither confirmed on the
    // live page nor present in the title/snippet, the hit is noise: suppress it.
    if (confidence === "low") continue;
    const type = candidate.categories.has("public_document") ? "public_document" : [...candidate.categories][0];
    findings.push(finding(source, email, type, candidate.title, candidate.description || "Search result; no snippet was supplied.", {
      url: candidate.url,
      severity: type === "public_document" || type === "public_paste" ? "warn" : "info",
      confidence,
      exposure: {
        audience: "public_web", visibility: "public_indexed", discoverability: "exact_address_search",
        dataExposed: WEB_EXPOSURE_DATA[type] || WEB_EXPOSURE_DATA.public_mention,
        identityLinked: ["public_profile", "public_commit"].includes(type) ? true : null,
      },
      evidence: {
        state,
        observedAt: new Date().toISOString(),
        queries: [...candidate.matchedQueries],
        ...(candidate.verification?.finalUrl ? { finalUrl: candidate.verification.finalUrl } : {}),
      },
    }));
  }
  if (!findings.length && errors.length === queries.length) {
    return sourceResult(source, label, email, "unavailable", [], { error: errors.join("; ") });
  }
  return sourceResult(source, label, email, findings.length ? "found" : (errors.length ? "unavailable" : "not_found"), findings, {
    queries: queryCount,
    ...(errors.length ? { partial: true, warnings: errors } : {}),
  });
}
