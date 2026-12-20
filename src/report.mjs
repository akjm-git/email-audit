import { credentials, MAX_ALIASES, SEVERITY_ORDER } from "./config.mjs";
import { canonicalUrl, isValidEmail, messageOf, normalizeEmail, sourceResult } from "./core.mjs";
import { buildCoverageLedger, decorateSources } from "./source-catalog.mjs";
import { mergeExposure } from "./exposure.mjs";
import { auditGravatar } from "./checks/gravatar.mjs";
import { auditStealerLogs } from "./checks/stealer.mjs";
import { auditLeakCheck } from "./checks/leakcheck.mjs";
import { auditHIBP } from "./checks/hibp.mjs";
import { auditOpenPGP } from "./checks/openpgp.mjs";
import { auditGitHubCommits, auditGitHubMentions } from "./checks/github.mjs";
import { auditWebSearch, manualSearches } from "./checks/websearch.mjs";
import { auditAddressProfile } from "./checks/address.mjs";
import { buildExposureSummary } from "./exposure-summary.mjs";
import { buildIdentityGraph } from "./identity.mjs";
import { auditGitLabMentions } from "./checks/gitlab.mjs";
import { auditStackOverflowMentions } from "./checks/stackexchange.mjs";
import { auditHibsDomain } from "./checks/hibs.mjs";

export function uniqueFindings(sources) {
  const all = sources.flatMap((source) => source.findings);
  const map = new Map();
  for (const item of all) {
    const key = item.url ? `${item.type}|${item.target}|${canonicalUrl(item.url)}` : item.id;
    if (!map.has(key)) map.set(key, item);
    else {
      const existing = map.get(key);
      if ((SEVERITY_ORDER[item.severity] ?? 9) < (SEVERITY_ORDER[existing.severity] ?? 9)) existing.severity = item.severity;
      if (item.confidence === "high") existing.confidence = "high";
      if (item.evidence?.state === "verified_live") existing.evidence = item.evidence;
      existing.exposure = mergeExposure(existing.exposure, item.exposure);
      existing.duplicateSources = [...new Set([...(existing.duplicateSources || [existing.source]), item.source])];
    }
  }
  return [...map.values()].sort((a, b) =>
    (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) || a.title.localeCompare(b.title));
}

export function summarize(sources, findings) {
  const severity = { high: 0, warn: 0, info: 0 };
  const categories = {};
  for (const item of findings) {
    severity[item.severity] = (severity[item.severity] || 0) + 1;
    categories[item.type] = (categories[item.type] || 0) + 1;
  }
  return {
    findings: findings.length,
    severity,
    categories,
    sources: {
      found: sources.filter((s) => s.status === "found").length,
      notFound: sources.filter((s) => s.status === "not_found" && !s.partial).length,
      unavailable: sources.filter((s) => s.status === "unavailable" || s.partial).length,
      notConfigured: sources.filter((s) => s.status === "not_configured").length,
      partial: sources.filter((s) => s.partial).length,
    },
  };
}

function recommendations(findings) {
  const actions = [];
  if (findings.some((f) => f.type === "infostealer_exposure")) {
    actions.push("Start with your email account and financial accounts: change reused passwords from a known-clean device, revoke active sessions, and enable phishing-resistant MFA where possible.");
  }
  if (findings.some((f) => f.type === "known_breach" && f.severity === "high")) {
    actions.push("Change every password that may have been reused in the listed breaches. Do not merely add a suffix or other predictable variation.");
  }
  if (findings.some((f) => f.type === "public_document" || f.type === "public_paste")) {
    actions.push("Review indexed documents and pastes through their source links. Request removal or redaction where appropriate; never redistribute secrets found in them.");
  }
  if (findings.some((f) => f.type === "public_commit")) {
    actions.push("Review exposed commit metadata. Configure a provider-supplied no-reply address for future commits; removal from existing history may require repository-specific remediation.");
  }
  if (findings.some((f) => f.type === "domain_impersonation_risk")) {
    actions.push("Validate lookalike-domain candidates through the provider and official reporting channels. Do not assume every lookalike is malicious or that this domain research is breach evidence.");
  }
  if (findings.some((f) => f.type === "public_profile")) {
    actions.push("Review public profiles and remove stale contact details or linked identities you did not intend to publish.");
  }
  if (!actions.length) actions.push("No corrective action is indicated by the available results. Missing or unconfigured sources still limit the conclusion.");
  return actions;
}

/**
 * Aggregates only public artefacts an unauthenticated visitor can retrieve:
 * Gravatar, public GitHub profiles behind verified commits, and OpenPGP UIDs.
 * It deliberately does not include account-registration checks or login flows.
 */
export function buildPublicProfile(sources) {
  const profiles = [];
  for (const source of sources) {
    if (source.profile) profiles.push(source.profile);
    if (Array.isArray(source.profiles)) profiles.push(...source.profiles);
  }
  profiles.sort((a, b) =>
    String(a.source).localeCompare(String(b.source)) ||
    String(a.target || "").localeCompare(String(b.target || "")) ||
    String(a.title || "").localeCompare(String(b.title || "")));
  return {
    generatedAt: new Date().toISOString(),
    note: "Public artefacts an unauthenticated visitor can retrieve. A name or photo is a lead, not proof of identity, and may be stale.",
    profiles,
    limits: [
      "No social-platform account enumeration or login/reset probing is performed.",
      "Microsoft/Teams/Skype avatars and other login-gated profiles are not checked.",
    ],
    manualChecks: [{
      label: "Google public profile", audience: "self_only",
      url: "https://myaccount.google.com/personal-info",
      note: "Automated Google profile lookup relies on undocumented endpoints and is not included. Review your public name and photo in Google Account while signed in.",
    }],
  };
}

/**
 * @param {string} inputEmail
 * @param {object} options aliases, credentials, fetchImpl, signal, onEvent,
 * webDepth=standard|thorough, verifyWeb, hibpDelayMs, maxCommitPages.
 */
export async function buildReport(inputEmail, options = {}) {
  const email = normalizeEmail(inputEmail);
  if (!isValidEmail(email)) throw new Error("Enter a valid email address.");
  if (options.aliases?.length > MAX_ALIASES) throw new Error(`Use at most ${MAX_ALIASES} aliases per audit.`);
  const targets = [...new Set([email, ...(options.aliases || []).map(normalizeEmail)])];
  for (const target of targets) if (!isValidEmail(target)) throw new Error(`Invalid alias: ${target}`);
  const webDepth = options.webDepth === "thorough" ? "thorough" : "standard";
  const verifyWeb = options.verifyWeb !== false;
  const ctx = {
    fetchImpl: options.fetchImpl || fetch,
    signal: options.signal,
    keys: credentials(options.credentials || {}),
    webDepth,
    verifyWeb,
    mxLookup: options.mxLookup !== false,
    resolveMx: options.resolveMx,
    mxTimeoutMs: options.mxTimeoutMs,
    hibpDelayMs: options.hibpDelayMs,
    maxCommitPages: options.maxCommitPages,
  };
  const onEvent = options.onEvent || (() => {});
  const startedAt = new Date().toISOString();
  const report = {
    schemaVersion: 3,
    email,
    targets,
    startedAt,
    options: { webDepth, verifyWeb, mxLookup: ctx.mxLookup },
    manualSearches: manualSearches(targets, webDepth),
  };
  const addressProfilesPromise = Promise.all(targets.map((target) => auditAddressProfile(target, ctx)));
  const jobs = [];
  const add = (source, label, target, worker) => jobs.push({ source, label, target, worker });
  // HIBP limits are per key, so do not let aliases bypass its pacing by running
  // several target-specific jobs concurrently in the general worker pool.
  let hibpQueue = Promise.resolve();
  const hibsDomains = new Set();
  for (const target of targets) {
    add("gravatar", "Gravatar", target, () => auditGravatar(target, ctx));
    add("hudson_rock", "Hudson Rock infostealer logs", target, () => auditStealerLogs(target, ctx));
    add("leakcheck", "LeakCheck public corpus", target, () => auditLeakCheck(target, ctx));
    add("openpgp", "OpenPGP keyserver", target, () => auditOpenPGP(target, ctx));
    add("github_commits", "GitHub commit authors", target, () => auditGitHubCommits(target, ctx));
    add("github_mentions", "GitHub issues and pull requests", target, () => auditGitHubMentions(target, ctx));
    add("stackoverflow_mentions", "Stack Overflow question bodies", target, () => auditStackOverflowMentions(target, ctx));
    if (ctx.keys.gitlab) add("gitlab_mentions", "GitLab issues", target, () => auditGitLabMentions(target, ctx));
    const domain = target.split("@")[1];
    if (ctx.keys.hibs && !hibsDomains.has(domain)) {
      hibsDomains.add(domain);
      add("hibs_domain", "Have I Been Squatted domain check", target, () => auditHibsDomain(target, ctx));
    }
    if (ctx.keys.hibp) add("hibp", "Have I Been Pwned", target, () => {
      const next = hibpQueue.then(() => auditHIBP(target, ctx));
      hibpQueue = next.catch(() => {});
      return next;
    });
    if (ctx.keys.brave) add("brave_search", "Brave public-web discovery", target, () => auditWebSearch(target, "brave", ctx));
    if (ctx.keys.googleKey && ctx.keys.googleCx) add("google_search", "Google public-web discovery", target, () => auditWebSearch(target, "google", ctx));
  }
  if (!ctx.keys.hibp) jobs.push({
    source: "hibp", label: "Have I Been Pwned", target: null,
    worker: async () => sourceResult("hibp", "Have I Been Pwned", null, "not_configured", [], { error: "Set HIBP_API_KEY to enable breach and paste lookups." }),
  });
  if (!ctx.keys.brave && !(ctx.keys.googleKey && ctx.keys.googleCx)) jobs.push({
    source: "web_search", label: "Automated public-web discovery", target: null,
    worker: async () => sourceResult("web_search", "Automated public-web discovery", null, "not_configured", [], { error: "Configure Brave Search or Google Custom Search; manual query links remain available." }),
  });
  if (!ctx.keys.gitlab) jobs.push({
    source: "gitlab_mentions", label: "GitLab issues", target: null,
    worker: async () => sourceResult("gitlab_mentions", "GitLab issues", null, "not_configured", [], { error: "Set GITLAB_TOKEN with read_api scope to enable GitLab issue searches." }),
  });
  if (!ctx.keys.hibs) jobs.push({
    source: "hibs_domain", label: "Have I Been Squatted domain check", target: null,
    worker: async () => sourceResult("hibs_domain", "Have I Been Squatted domain check", null, "not_configured", [], { error: "Set HIBS_API_KEY with lookup:squat scope to enable domain-impersonation checks." }),
  });

  const sources = [];
  onEvent({ type: "start", email, targets, startedAt, sourceCount: jobs.length, manualSearches: report.manualSearches });
  await mapPool(jobs, 3, async (job) => {
    options.signal?.throwIfAborted();
    onEvent({ type: "source_start", source: job.source, label: job.label, target: job.target });
    const started = Date.now();
    let result;
    try { result = await job.worker(); }
    catch (error) {
      if (options.signal?.aborted) throw error;
      result = sourceResult(job.source, job.label, job.target, "unavailable", [], { error: messageOf(error) });
    }
    result = decorateSources([result])[0];
    result.durationMs = Date.now() - started;
    sources.push(result);
    onEvent({ type: "source", result });
    return result;
  });

  sources.sort((a, b) => a.label.localeCompare(b.label) || String(a.target).localeCompare(String(b.target)));
  report.sources = decorateSources(sources);
  report.addressProfiles = await addressProfilesPromise;
  report.coverage = buildCoverageLedger(report.sources);
  report.findings = uniqueFindings(report.sources);
  report.summary = summarize(sources, report.findings);
  report.recommendations = recommendations(report.findings);
  report.publicProfile = buildPublicProfile(report.sources);
  report.identity = buildIdentityGraph(report.targets, report.sources);
  report.exposureSummary = buildExposureSummary({
    findings: report.findings, coverage: report.coverage, targets: report.targets, publicProfile: report.publicProfile,
  });
  report.targetComparisons = report.exposureSummary.targetComparisons;
  report.finishedAt = new Date().toISOString();
  report.elapsedMs = Date.parse(report.finishedAt) - Date.parse(startedAt);
  onEvent({ type: "done", report });
  return report;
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

export function reportFilename(email, date = new Date()) {
  const address = email.replace(/[^a-z0-9]/gi, "_");
  const stamp = date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  return `osint-report-${address}-${stamp}.json`;
}
