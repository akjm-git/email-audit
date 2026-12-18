#!/usr/bin/env node
/**
 * Evidence-based email exposure audit. Node 20+, no dependencies.
 * CLI: node audit.mjs you@example.com [alias@example.com ...] [--save]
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

export { normalizeEmail, isValidEmail } from "./src/core.mjs";
export { integrationStatus } from "./src/config.mjs";
export { auditGravatar } from "./src/checks/gravatar.mjs";
export { auditStealerLogs } from "./src/checks/stealer.mjs";
export { auditLeakCheck } from "./src/checks/leakcheck.mjs";
export { auditHIBP } from "./src/checks/hibp.mjs";
export { auditOpenPGP, parsePgpMachineResponse } from "./src/checks/openpgp.mjs";
export { auditGitHubCommits, auditGitHubMentions } from "./src/checks/github.mjs";
export {
  searchQueries, manualSearches, classifyWebResult, safePublicUrl, auditWebSearch,
} from "./src/checks/websearch.mjs";
export { summarize, buildReport, buildPublicProfile, reportFilename } from "./src/report.mjs";
export {
  normalizeBreachName, buildCatalogueIndex, enrichLeakCheckRecords,
} from "./src/hibp-catalogue.mjs";

async function main() {
  const args = process.argv.slice(2);
  const save = args.includes("--save");
  const emails = args.filter((arg) => arg !== "--save");
  if (!emails.length) {
    console.error("Usage: node audit.mjs you@example.com [alias@example.com ...] [--save]");
    process.exitCode = 1;
    return;
  }
  const report = await buildReport(emails[0], {
    aliases: emails.slice(1),
    webDepth: process.env.WEB_DEPTH === "thorough" ? "thorough" : "standard",
    onEvent(event) {
      if (event.type === "source") {
        const r = event.result;
        console.log(`${r.status.padEnd(14)} ${r.label}${r.target ? ` — ${r.target}` : ""}${r.error ? ` — ${r.error}` : ""}`);
      }
    },
  });
  console.log(`\n${report.summary.findings} finding(s): ${report.summary.severity.high} high, ${report.summary.severity.warn} warning, ${report.summary.severity.info} informational.`);
  console.log(`${report.summary.sources.unavailable} unavailable/incomplete source(s); ${report.summary.sources.notConfigured} not configured.`);
  for (const action of report.recommendations) console.log(`- ${action}`);
  if (save) {
    mkdirSync(REPORTS, { recursive: true });
    const name = reportFilename(email);
    writeFileSync(join(REPORTS, name), JSON.stringify(report, null, 2));
    console.log(`\nJSON report: reports/${name}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`Audit failed: ${messageOf(error)}`);
    process.exitCode = 1;
  });
}
