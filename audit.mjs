#!/usr/bin/env node
/**
 * Evidence-based email exposure audit. Node 20+, no dependencies.
 * CLI: node audit.mjs you@example.com [alias@example.com ...] [--save] [--redacted] [--no-mx]
 *
 * The pipeline lives in src/. This file is the CLI entry point plus the
 * stable re-export surface used by the server and tests.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { messageOf } from "./src/core.mjs";
import { REPORTS } from "./src/paths.mjs";
import { buildReport, reportFilename } from "./src/report.mjs";
import { redactReport, redactedReportFilename } from "./src/redact.mjs";

export { normalizeEmail, isValidEmail, containsExactEmail } from "./src/core.mjs";
export { integrationStatus } from "./src/config.mjs";
export { auditGravatar } from "./src/checks/gravatar.mjs";
export { auditStealerLogs } from "./src/checks/stealer.mjs";
export { auditLeakCheck } from "./src/checks/leakcheck.mjs";
export { auditHIBP } from "./src/checks/hibp.mjs";
export { auditOpenPGP, parsePgpMachineResponse } from "./src/checks/openpgp.mjs";
export { auditGitHubCommits, auditGitHubMentions } from "./src/checks/github.mjs";
export { auditGitLabMentions } from "./src/checks/gitlab.mjs";
export { auditStackOverflowMentions } from "./src/checks/stackexchange.mjs";
export { auditHibsDomain, parseHibsNdjson } from "./src/checks/hibs.mjs";
export {
  searchQueries, manualSearches, classifyWebResult, safePublicUrl, auditWebSearch,
} from "./src/checks/websearch.mjs";
export { summarize, buildReport, buildPublicProfile, reportFilename, uniqueFindings } from "./src/report.mjs";
export { normalizeExposure, mergeExposure, dataTagsFromClasses } from "./src/exposure.mjs";
export { buildCoverageLedger, SOURCE_CATALOG } from "./src/source-catalog.mjs";
export { analyzeAddress, auditAddressProfile } from "./src/checks/address.mjs";
export { buildExposureSummary, buildExposureMatrix, compareTargets } from "./src/exposure-summary.mjs";
export { buildVerdict } from "./src/verdict.mjs";
export { normalizeReport } from "./src/compat.mjs";
export { buildIdentityGraph } from "./src/identity.mjs";
export { redactReport, redactedReportFilename } from "./src/redact.mjs";
export {
  normalizeBreachName, buildCatalogueIndex, enrichLeakCheckRecords,
} from "./src/hibp-catalogue.mjs";

async function main() {
  const args = process.argv.slice(2);
  const save = args.includes("--save");
  const redacted = args.includes("--redacted");
  const noMx = args.includes("--no-mx");
  const emails = args.filter((arg) => !["--save", "--redacted", "--no-mx"].includes(arg));
  if (!emails.length) {
    console.error("Usage: node audit.mjs you@example.com [alias@example.com ...] [--save] [--redacted] [--no-mx]");
    process.exitCode = 1;
    return;
  }
  const report = await buildReport(emails[0], {
    aliases: emails.slice(1),
    webDepth: process.env.WEB_DEPTH === "thorough" ? "thorough" : "standard",
    mxLookup: !noMx,
    onEvent(event) {
      if (event.type === "source") {
        const r = event.result;
        console.log(`${r.status.padEnd(14)} ${r.label}${r.target ? ` — ${r.target}` : ""}${r.error ? ` — ${r.error}` : ""}`);
      }
    },
  });
  console.log(`\n${report.summary.findings} finding(s): ${report.summary.severity.high} high, ${report.summary.severity.warn} warning, ${report.summary.severity.info} informational.`);
  console.log(`${report.summary.sources.unavailable} unavailable/incomplete source(s); ${report.summary.sources.notConfigured} not configured; ${report.coverage.notChecked.length} intentional coverage limits.`);
  if (report.exposureSummary?.verdict) console.log(`\n${report.exposureSummary.verdict}`);
  for (const action of report.recommendations) console.log(`- ${action}`);
  if (save || redacted) mkdirSync(REPORTS, { recursive: true });
  if (save) {
    const name = reportFilename(emails[0]);
    writeFileSync(join(REPORTS, name), JSON.stringify(report, null, 2));
    console.log(`\nFull JSON report: reports/${name}`);
  }
  if (redacted) {
    const name = redactedReportFilename();
    writeFileSync(join(REPORTS, name), JSON.stringify(redactReport(report), null, 2));
    console.log(`Shareable redacted JSON: reports/${name}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`Audit failed: ${messageOf(error)}`);
    process.exitCode = 1;
  });
}
