import { mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { REPORTS } from "../paths.mjs";
import { reportFilename } from "../report.mjs";
import { normalizeReport } from "../compat.mjs";

export const REPORT_RE = /^osint-report-[a-z0-9_]+-\d{8}T\d{6}Z\.json$/i;

function isReportName(name) {
  return REPORT_RE.test(name) && basename(name) === name;
}

export function saveReport(report) {
  mkdirSync(REPORTS, { recursive: true });
  const name = reportFilename(report.email);
  const temporary = `${name}.tmp`;
  // Atomic rename prevents a partially written report appearing in the list.
  writeFileSync(join(REPORTS, temporary), JSON.stringify(report, null, 2));
  renameSync(join(REPORTS, temporary), join(REPORTS, name));
  return name;
}

export function readReportFile(name) {
  if (!isReportName(name)) return null;
  try { return readFileSync(join(REPORTS, name)); } catch { return null; }
}

export function loadReport(name) {
  const body = readReportFile(name);
  if (!body) return null;
  try { return normalizeReport(JSON.parse(body.toString("utf8"))); } catch { return null; }
}

export function listReports() {
  let files;
  try { files = readdirSync(REPORTS); } catch { return []; }
  return files.filter((name) => REPORT_RE.test(name)).map((name) => {
    try {
      const report = JSON.parse(readFileSync(join(REPORTS, name), "utf8"));
      return {
        name, email: report.email, startedAt: report.startedAt, finishedAt: report.finishedAt,
        summary: report.summary,
      };
    } catch {
      return { name, email: null, finishedAt: null, summary: null };
    }
  }).sort((a, b) => String(b.finishedAt).localeCompare(String(a.finishedAt)));
}
