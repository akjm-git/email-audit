import { finding, messageOf, sleep, sourceResult } from "../core.mjs";
import { dataTagsFromClasses } from "../exposure.mjs";
import { request } from "../http.mjs";

function hibpBreachItems(data) {
  return data.map((b) => ({
    name: b.Title || b.Name,
    domain: b.Domain || null,
    date: b.BreachDate || null,
    accounts: b.PwnCount || 0,
    dataClasses: b.DataClasses || [],
    dataClassesSource: "hibp",
    sensitive: Boolean(b.IsSensitive),
    verified: Boolean(b.IsVerified),
    hasPasswords: (b.DataClasses || []).some((d) => /password/i.test(d)),
    ...(b.Name ? { url: `https://haveibeenpwned.com/breach/${encodeURIComponent(b.Name)}` } : {}),
  }));
}

export async function auditHIBP(email, ctx) {
  const source = "hibp";
  const label = "Have I Been Pwned";
  if (!ctx.keys.hibp) {
    return sourceResult(source, label, null, "not_configured", [], {
      error: "Set HIBP_API_KEY to enable per-address breach and paste searches.",
    });
  }
  const headers = { "hibp-api-key": ctx.keys.hibp, accept: "application/json" };
  const encoded = encodeURIComponent(email);
  let breaches = null;
  let pastes = null;
  const errors = [];
  try {
    const r = await request(`https://haveibeenpwned.com/api/v3/breachedaccount/${encoded}?truncateResponse=false`, ctx, { headers });
    if (r.status === 200 && Array.isArray(r.json)) breaches = hibpBreachItems(r.json);
    else if (r.status === 404) breaches = [];
    else {
      errors.push(`Breach lookup: HTTP ${r.status}`);
      if ([401, 403, 429].includes(r.status)) {
        throw new Error(errors.join("; "));
      }
    }
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    if (!errors.length) errors.push(`Breach lookup: ${messageOf(error)}`);
    if (breaches === null && /HTTP (401|403|429)/.test(errors[0])) {
      return sourceResult(source, label, email, "unavailable", [], { error: errors.join("; ") });
    }
  }

  // Pastes are independent: a 404 for breaches must not suppress this lookup.
  if (ctx.hibpDelayMs !== 0) await sleep(ctx.hibpDelayMs ?? 1600);
  try {
    const r = await request(`https://haveibeenpwned.com/api/v3/pasteaccount/${encoded}`, ctx, { headers });
    if (r.status === 200 && Array.isArray(r.json)) {
      pastes = r.json.map((p) => ({ source: p.Source, id: p.Id, title: p.Title, date: p.Date, emailCount: p.EmailCount }));
    } else if (r.status === 404) pastes = [];
    else errors.push(`Paste lookup: HTTP ${r.status}`);
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    errors.push(`Paste lookup: ${messageOf(error)}`);
  }

  if (breaches === null && pastes === null) {
    return sourceResult(source, label, email, "unavailable", [], { error: errors.join("; ") });
  }
  const findings = [];
  if (breaches?.length) {
    const hasPasswords = breaches.some((b) => b.hasPasswords);
    findings.push(finding(source, email, "known_breach", `${breaches.length} known HIBP breach${breaches.length === 1 ? "" : "es"}`,
      hasPasswords ? "At least one breach includes password data. Rotate every reused password." : "Review the listed breach data classes and affected accounts.",
      {
        severity: hasPasswords ? "high" : "warn", items: breaches,
        exposure: {
          audience: "corpus_subscriber", visibility: "restricted_api", discoverability: "exact_address_search",
          dataExposed: [...new Set(["email_address", "breach_metadata", ...dataTagsFromClasses(breaches.flatMap((item) => item.dataClasses))])],
          identityLinked: true,
        },
      }));
  }
  if (pastes?.length) {
    findings.push(finding(source, email, "public_paste", `${pastes.length} HIBP paste${pastes.length === 1 ? "" : "s"}`,
      "The address appeared in pasted content indexed by HIBP. Review the paste metadata without republishing any exposed secrets.",
      {
        severity: "warn", items: pastes,
        exposure: {
          audience: "corpus_subscriber", visibility: "restricted_api", discoverability: "exact_address_search",
          dataExposed: ["email_address", "paste_mention", "public_mention"], identityLinked: null,
        },
      }));
  }
  return sourceResult(source, label, email, findings.length ? "found" : (errors.length ? "unavailable" : "not_found"), findings, {
    ...(errors.length ? { partial: true, warnings: errors } : {}),
  });
}
