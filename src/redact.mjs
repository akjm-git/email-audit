import { normalizeExposure } from "./exposure.mjs";
import { buildCoverageLedger, SOURCE_CATALOG } from "./source-catalog.mjs";
import { buildExposureSummary } from "./exposure-summary.mjs";

const SEVERITY = new Set(["high", "warn", "info"]);
const SOURCE_STATES = new Set(["found", "not_found", "unavailable", "not_configured"]);
const GENERIC_CATEGORY = {
  known_breach: "Known breach evidence", infostealer_exposure: "Infostealer exposure",
  public_profile: "Public profile evidence", public_commit: "Public development activity",
  public_document: "Indexed document", public_paste: "Public paste", public_mention: "Public address mention",
  domain_impersonation_risk: "Lookalike-domain threat intelligence",
};
const genericType = (value) => Object.hasOwn(GENERIC_CATEGORY, value) ? value : "public_mention";
const sourceId = (value) => Object.hasOwn(SOURCE_CATALOG, value) ? value : "unknown_legacy_source";

/** Build a new allowlisted document; never spread or recursively sanitize input. */
export function redactReport(report) {
  if (!report || typeof report !== "object" || Array.isArray(report)) throw new Error("A report object is required.");
  const targetIds = new Map();
  const tokenFor = (target) => {
    if (!target) return null;
    const key = String(target).toLowerCase();
    if (!targetIds.has(key)) targetIds.set(key, `[address ${targetIds.size + 1}]`);
    return targetIds.get(key);
  };
  for (const target of report.targets || []) tokenFor(target);
  if (report.email) tokenFor(report.email);
  for (const source of report.sources || []) tokenFor(source.target);
  for (const item of report.findings || []) tokenFor(item.target);

  const sources = (report.sources || []).map((source) => {
    const findings = (source.findings || []).length;
    return {
      source: sourceId(source.source),
      label: Object.hasOwn(SOURCE_CATALOG, source.source) ? SOURCE_CATALOG[source.source].label : "Unclassified older source",
      target: tokenFor(source.target),
      status: SOURCE_STATES.has(source.status) ? source.status : "unavailable",
      findings: [],
      findingCount: findings,
      checkedAt: source.checkedAt || null,
      durationMs: Number.isFinite(source.durationMs) ? source.durationMs : null,
      partial: Boolean(source.partial),
    };
  });
  // Keep explicit fields only; source profiles and errors are never copied.
  const findings = (report.findings || []).map((item, index) => {
    const exposure = normalizeExposure(item.exposure);
    return {
      id: `finding-${String(index + 1).padStart(3, "0")}`,
      source: sourceId(item.source), target: tokenFor(item.target), type: genericType(item.type),
      title: `${GENERIC_CATEGORY[genericType(item.type)]} — supporting details redacted`,
      severity: SEVERITY.has(item.severity) ? item.severity : "info",
      confidence: ["high", "medium", "low", "unrated"].includes(item.confidence) ? item.confidence : "unrated",
      exposure: { ...exposure, pivots: [] },
      evidence: {
        state: ["structured_source", "verified_live", "search_snippet_only", "fetch_unavailable"].includes(item.evidence?.state)
          ? item.evidence.state : "structured_source",
        observedAt: item.evidence?.observedAt || null,
      },
      corroboratingSourceCount: Math.max(1, item.duplicateSources?.length || 1),
    };
  });
  const coverage = buildCoverageLedger(sources);
  const targets = [...targetIds.values()];
  const publicProfileCounts = targets.map((token, index) => {
    const original = [...targetIds.entries()].find(([, value]) => value === token)?.[0];
    return {
      target: token,
      count: (report.publicProfile?.profiles || []).filter((profile) => String(profile.target || "").toLowerCase() === original).length,
    };
  });
  const publicProfile = {
    redacted: true,
    profileCount: (report.publicProfile?.profiles || []).length,
    profilesByTarget: publicProfileCounts,
    profiles: [], manualChecks: [],
    note: "Profile names, photos, biographies, locations, account details, and links are removed from this shareable report.",
    limits: ["Only aggregate counts remain. Consult the original local report for profile evidence."],
  };
  const exposureSummary = buildExposureSummary({ findings, coverage, targets, publicProfile });
  return {
    schemaVersion: 3,
    redaction: {
      applied: true, policyVersion: 1, appliedAt: new Date().toISOString(),
      note: "Allowlisted shareable summary. Addresses are replaced with stable tokens; evidence titles/details, URLs, item records, profiles, identity trails, search links, domain names, DNS hosts, device identifiers, and provider errors are omitted.",
      omitted: ["evidence_text", "record_items", "raw_addresses", "profile_fields", "avatars", "urls", "identity_paths", "manual_searches", "domain_names", "mx_hosts", "source_errors"],
    },
    sourceSchemaVersion: Number(report.schemaVersion) || 2,
    email: report.email ? tokenFor(report.email) : null,
    targets,
    startedAt: report.startedAt || null, finishedAt: report.finishedAt || null,
    elapsedMs: Number.isFinite(report.elapsedMs) ? report.elapsedMs : null,
    options: {
      webDepth: report.options?.webDepth === "thorough" ? "thorough" : "standard",
      verifyWeb: report.options?.verifyWeb !== false,
      mxLookup: report.options?.mxLookup !== false,
    },
    sources,
    findings,
    summary: {
      findings: findings.length,
      severity: {
        high: findings.filter((item) => item.severity === "high").length,
        warn: findings.filter((item) => item.severity === "warn").length,
        info: findings.filter((item) => item.severity === "info").length,
      },
      sources: {
        found: sources.filter((item) => item.status === "found").length,
        notFound: sources.filter((item) => item.status === "not_found" && !item.partial).length,
        unavailable: sources.filter((item) => item.status === "unavailable" || item.partial).length,
        notConfigured: sources.filter((item) => item.status === "not_configured").length,
        partial: sources.filter((item) => item.partial).length,
      },
    },
    publicProfile,
    addressProfiles: (report.addressProfiles || []).map((profile) => ({
      target: tokenFor(profile.target), kind: profile.kind || "unclassified",
      provider: profile.provider ? { label: profile.provider.label, operator: profile.provider.operator } : null,
      addressType: profile.addressType || "unclassified",
      localPartClues: { roleLike: Boolean(profile.localPartClues?.roleLike), hasPlusTag: Boolean(profile.localPartClues?.hasPlusTag ?? profile.localPartClues?.plusTag), identityProof: false },
      aliasSuggestionCount: profile.aliasSuggestions?.length || 0,
      mailRouting: profile.mailRouting ? {
        state: profile.mailRouting.state, operator: profile.mailRouting.operator || null,
        recordCount: profile.mailRouting.records?.length || 0,
      } : null,
      reveals: ["Address structure and provider classification only; domain and local-part values are removed."], manualChecks: [],
    })),
    coverage,
    exposureSummary,
    targetComparisons: exposureSummary.targetComparisons,
    identity: {
      redacted: true, paths: [], nodes: [], edges: [],
      pathCount: report.identity?.paths?.length || 0,
      artefactCount: report.identity?.nodes?.length || 0,
      note: "Identity path labels, links, and relationship details are removed; only aggregate counts remain.",
    },
    manualSearches: [],
    recommendations: ["Review the source-specific recommendations in the original local report. This shareable document intentionally omits the evidence needed for remediation."],
  };
}

export function redactedReportFilename(date = new Date()) {
  const stamp = date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  return `shareable-report-${stamp}.json`;
}
