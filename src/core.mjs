import { createHash } from "node:crypto";
import { normalizeExposure } from "./exposure.mjs";

const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export const normalizeEmail = (value) => String(value ?? "").trim().toLowerCase();
export const isValidEmail = (value) => value.length <= 254 && EMAIL_RE.test(value);
const ADJACENT_EMAIL_CHAR = /[a-z0-9@.!#$%&'*+\/=?^_`{|}~-]/i;
/** Prevent person@example.com matching inside notperson@example.com or person@example.com.evil. */
export function containsExactEmail(text, email) {
  const haystack = String(text || "").toLowerCase();
  const needle = normalizeEmail(email);
  if (!needle) return false;
  let offset = 0;
  while (offset <= haystack.length - needle.length) {
    const index = haystack.indexOf(needle, offset);
    if (index < 0) return false;
    const before = index > 0 ? haystack[index - 1] : "";
    const after = haystack[index + needle.length] || "";
    if (!ADJACENT_EMAIL_CHAR.test(before) && !ADJACENT_EMAIL_CHAR.test(after)) return true;
    offset = index + 1;
  }
  return false;
}
export const messageOf = (error) => String(error?.message || error);
export const sha256 = (value) => createHash("sha256").update(value).digest("hex");
export const md5 = (value) => createHash("md5").update(value).digest("hex");
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const findingId = (value) => sha256(value).slice(0, 16);

export function finding(source, target, type, title, detail, options = {}) {
  const id = findingId([source, target, type, options.url || "", title].join("\0"));
  return {
    id, source, target, type, title, detail,
    severity: options.severity || "info",
    confidence: options.confidence || "high",
    exposure: normalizeExposure(options.exposure),
    evidence: options.evidence || { state: "structured_source", observedAt: new Date().toISOString() },
    ...(options.url ? { url: options.url } : {}),
    ...(options.items?.length ? { items: options.items } : {}),
  };
}

export function sourceResult(source, label, target, status, findings = [], extra = {}) {
  return {
    source, label, target, status, findings,
    checkedAt: new Date().toISOString(),
    ...extra,
  };
}

export function canonicalUrl(value) {
  try {
    const url = new URL(value);
    url.hash = "";
    for (const key of [...url.searchParams.keys()]) {
      if (/^(utm_|fbclid$|gclid$)/i.test(key)) url.searchParams.delete(key);
    }
    return url.toString().replace(/\/$/, "");
  } catch { return value; }
}
