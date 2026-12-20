import { finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

const optionalNumber = (...values) => {
  for (const value of values) if (Number.isFinite(Number(value)) && value !== null && value !== "") return Number(value);
  return null;
};

export function parseHibsNdjson(text) {
  const records = new Map();
  const warnings = [];
  let done = false;
  let terminalError = null;
  let timedOut = false;
  let eventCount = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    let event;
    try { event = JSON.parse(line); }
    catch { throw new Error("Have I Been Squatted returned malformed NDJSON"); }
    eventCount++;
    if (event.op === "Meta") {
      const kind = event.data?.kind;
      if (kind === "Done") done = true;
      if (kind === "Timeout") timedOut = true;
      if (kind === "Error") terminalError = String(event.data?.message || event.data?.error || "Provider reported an Error event").slice(0, 240);
      continue;
    }
    const data = event.data && typeof event.data === "object" ? event.data : {};
    const candidate = data.domain || data.Domain || event.domain || event.Domain || event.permutation;
    const domain = String(candidate || "").toLowerCase();
    if (!/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/i.test(domain)) continue;
    if (!records.has(domain) && records.size < 50) records.set(domain, {
      name: domain, kind: "lookalike_domain",
      permutation: event.permutation && event.permutation !== domain ? String(event.permutation).slice(0, 100) : null,
      date: data.registration_metadata?.registration_date || data.registrationDate || null,
      phishingScore: null, hasDns: false, hasMailData: false,
    });
    const record = records.get(domain);
    if (!record) continue;
    if (event.op === "Dns" || event.op === "IpEnumeration") record.hasDns = true;
    if (event.op === "MxCheck") record.hasMailData = true;
    if (event.op === "Classification") {
      record.phishingScore = optionalNumber(
        data.phishing, data.Phishing, data.classification?.phishing, data.classification?.Phishing,
      );
    }
  }
  if (terminalError) throw new Error(`Have I Been Squatted: ${terminalError}`);
  if (!done) warnings.push("The response ended without a Done event; the lookup is incomplete.");
  if (timedOut) warnings.push("The provider reported a Timeout event; the lookup is incomplete.");
  return { records: [...records.values()], done, timedOut, incomplete: !done || timedOut, warnings, eventCount };
}

/** A domain threat-intelligence check, not a breach or exact-address lookup. */
export async function auditHibsDomain(email, ctx) {
  const source = "hibs_domain";
  const label = "Have I Been Squatted domain check";
  const domain = String(email).split("@")[1];
  if (!ctx.keys.hibs) {
    return sourceResult(source, label, null, "not_configured", [], {
      error: "Set HIBS_API_KEY with lookup:squat scope to enable domain-impersonation checks.",
    });
  }
  try {
    const r = await request(`https://api.haveibeensquatted.com/v2/squat/${encodeURIComponent(domain)}`, ctx, {
      headers: { accept: "application/x-ndjson", authorization: `Bearer ${ctx.keys.hibs}` }, timeout: 60000,
    });
    if (r.status !== 200) throw new Error(`Have I Been Squatted returned HTTP ${r.status}`);
    const result = parseHibsNdjson(r.text);
    const exposure = {
      audience: "corpus_subscriber", visibility: "restricted_api", discoverability: "domain_lookup",
      dataExposed: ["domain_security"], identityLinked: false,
    };
    if (!result.records.length) {
      return sourceResult(source, label, email, result.incomplete ? "unavailable" : "not_found", [], {
        targetDomain: domain, events: result.eventCount,
        ...(result.warnings.length ? { warnings: result.warnings, error: result.warnings.join("; ") } : {}),
      });
    }
    const highRisk = result.records.filter((record) => Number(record.phishingScore) >= 0.8).length;
    return sourceResult(source, label, email, "found", [finding(
      source, email, "domain_impersonation_risk", `${result.records.length} lookalike-domain candidate${result.records.length === 1 ? "" : "s"}`,
      `The domain—not the full address—was submitted with lookup:squat scope. ${highRisk ? `${highRisk} candidate(s) have a reported phishing score of at least 0.8. ` : ""}A lookalike domain or classification is a lead for review, not proof of maliciousness or evidence that this exact address was breached.`,
      {
        severity: highRisk ? "warn" : "info", items: result.records, exposure,
      },
    )], {
      targetDomain: domain, events: result.eventCount,
      ...(result.incomplete ? { partial: true, warnings: result.warnings } : {}),
    });
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error), targetDomain: domain });
  }
}
