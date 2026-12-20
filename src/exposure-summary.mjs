import { audienceLabel, dataLabel, discoveryLabel, normalizeExposure, visibilityLabel } from "./exposure.mjs";
import { SOURCE_CATALOG } from "./source-catalog.mjs";
import { buildVerdict } from "./verdict.mjs";

const sourceLabel = (source) => SOURCE_CATALOG[source]?.label || source;
const categoryLabel = (type) => ({
  known_breach: "Known breach evidence", infostealer_exposure: "Infostealer evidence",
  public_profile: "Public profile evidence", public_commit: "Public development activity",
  public_document: "Indexed document", public_paste: "Public paste",
  public_mention: "Public address mention", domain_impersonation_risk: "Lookalike-domain threat intelligence",
}[type] || String(type || "Evidence").replaceAll("_", " "));

export function buildExposureMatrix(findings = [], coverage = null) {
  const evidenceRows = findings.map((item) => {
    const exposure = normalizeExposure(item.exposure);
    const what = exposure.dataExposed.length
      ? exposure.dataExposed.map(dataLabel) : ["Not classified in this report version"];
    return {
      id: `evidence-${item.id}`,
      outcome: "evidence", findingIds: [item.id], findingTitle: item.title,
      source: item.source, sourceLabel: sourceLabel(item.source), target: item.target || null,
      category: item.type, categoryLabel: categoryLabel(item.type),
      audience: exposure.audience, audienceLabel: audienceLabel(exposure.audience),
      visibility: exposure.visibility, visibilityLabel: visibilityLabel(exposure.visibility),
      discoverability: exposure.discoverability, discoveryLabel: discoveryLabel(exposure.discoverability),
      what, identityLinked: exposure.identityLinked, confidence: item.confidence || "unrated",
      severity: item.severity || "info", evidenceState: item.evidence?.state || "structured_source",
      ...(item.url ? { url: item.url } : {}),
    };
  });
  const negativeRows = (coverage?.groups?.confirmedNegative || []).filter((entry) => entry.target).map((entry) => {
    const catalog = SOURCE_CATALOG[entry.source];
    const audience = catalog?.audience || "unknown";
    const discoverability = entry.source === "gravatar" ? "hash_lookup" : entry.source === "hibs_domain" ? "domain_lookup" : "exact_address_search";
    return {
      id: `negative-${entry.id}`, outcome: "not_found", findingIds: [],
      findingTitle: `No evidence returned by ${entry.label}`,
      source: entry.source, sourceLabel: entry.label, target: entry.target,
      category: "source_negative", categoryLabel: "Completed source negative",
      audience, audienceLabel: audienceLabel(audience),
      visibility: catalog?.visibility || "unknown", visibilityLabel: visibilityLabel(catalog?.visibility || "unknown"),
      discoverability, discoveryLabel: `${discoveryLabel(discoverability)} · bounded source scope`,
      what: ["No matching evidence returned — not a universal negative"],
      identityLinked: null, confidence: "bounded_negative", severity: "clear", evidenceState: "completed_negative",
      explanation: entry.meaning,
    };
  });
  return [...evidenceRows, ...negativeRows];
}

export function compareTargets(targets = [], findings = [], publicProfile = null, coverage = null) {
  const rows = targets.map((target) => {
    const own = findings.filter((item) => item.target === target);
    return {
      target,
      findings: own.length,
      high: own.filter((item) => item.severity === "high").length,
      warn: own.filter((item) => item.severity === "warn").length,
      info: own.filter((item) => item.severity === "info").length,
      publicProfiles: (publicProfile?.profiles || []).filter((profile) => profile.target === target).length,
      identityLinked: own.filter((item) => item.exposure?.identityLinked === true).length,
      confirmedNegativeSources: (coverage?.groups?.confirmedNegative || []).filter((entry) => entry.target === target).length,
      incompleteSources: (coverage?.groups?.incomplete || []).filter((entry) => entry.target === target).length,
    };
  });
  const maximum = Math.max(0, ...rows.map((row) => row.findings));
  return rows.map((row) => ({ ...row, mostFindings: maximum > 0 && row.findings === maximum }));
}

export function buildExposureSummary({ findings = [], coverage = null, targets = [], publicProfile = null } = {}) {
  const matrix = buildExposureMatrix(findings, coverage);
  const audienceCounts = {};
  for (const row of matrix.filter((item) => item.outcome === "evidence")) {
    audienceCounts[row.audience] = (audienceCounts[row.audience] || 0) + 1;
  }
  return {
    verdict: buildVerdict({ findings, coverage, targets }),
    matrix,
    audienceCounts,
    targetComparisons: compareTargets(targets, findings, publicProfile, coverage),
    note: "Rows aggregate only returned evidence. A linked identity means an exact artefact association, not proof of who controls the address. Completed negatives are bounded to their source and query plan.",
  };
}
