import { normalizeExposure } from "./exposure.mjs";
import { buildCoverageLedger, decorateSources } from "./source-catalog.mjs";
import { buildExposureSummary } from "./exposure-summary.mjs";

/** Upgrade the rendering surface without changing the evidence in old reports. */
export function normalizeReport(report) {
  if (!report || typeof report !== "object" || Array.isArray(report)) throw new Error("Invalid report document.");
  const loadedFromSchemaVersion = Number(report.schemaVersion) || 2;
  const sources = decorateSources(report.sources || []).map((source) => ({
    ...source,
    findings: (source.findings || []).map((item) => ({ ...item, exposure: normalizeExposure(item.exposure) })),
  }));
  const findings = (report.findings || []).map((item) => ({ ...item, exposure: normalizeExposure(item.exposure) }));
  const targets = report.targets || (report.email ? [report.email] : []);
  const coverage = report.coverage || buildCoverageLedger(sources);
  const publicProfile = report.publicProfile || {
    profiles: [], manualChecks: [], limits: ["This older report has no public-profile snapshot."],
    note: "Profile details were not recorded in this report version.",
  };
  const exposureSummary = report.exposureSummary || buildExposureSummary({ findings, coverage, targets, publicProfile });
  return {
    ...report,
    schemaVersion: 3,
    ...(loadedFromSchemaVersion < 3 ? { loadedFromSchemaVersion } : {}),
    targets,
    manualSearches: report.manualSearches || [],
    sources,
    findings,
    recommendations: report.recommendations || [],
    publicProfile,
    addressProfiles: report.addressProfiles || [],
    coverage,
    exposureSummary,
    identity: report.identity || null,
    targetComparisons: report.targetComparisons || exposureSummary.targetComparisons || [],
  };
}
