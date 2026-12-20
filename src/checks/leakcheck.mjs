import { finding, messageOf, sourceResult } from "../core.mjs";
import { dataTagsFromClasses } from "../exposure.mjs";
import { request } from "../http.mjs";
import { enrichLeakCheckRecords } from "../hibp-catalogue.mjs";

export async function auditLeakCheck(email, ctx) {
  const source = "leakcheck";
  const label = "LeakCheck public corpus";
  try {
    const r = await request(`https://leakcheck.io/api/public?check=${encodeURIComponent(email)}`, ctx, { timeout: 20000 });
    if (!r.json || r.status !== 200) throw new Error(`LeakCheck returned HTTP ${r.status}`);
    if (r.json.success === false) {
      if (/not found/i.test(r.json.error || "")) return sourceResult(source, label, email, "not_found");
      throw new Error(r.json.error || "LeakCheck rejected the request");
    }
    const count = Number(r.json.found || 0);
    const records = (r.json.sources || []).map((s) => ({ name: s.name, date: s.date }));
    if (!count && !records.length) return sourceResult(source, label, email, "not_found");
    const fields = Array.isArray(r.json.fields) ? r.json.fields.map(String) : [];
    const hasPasswords = fields.some((field) => /pass/i.test(field));
    const items = await enrichLeakCheckRecords(
      [...records].sort((a, b) => String(a.date).localeCompare(String(b.date))),
      ctx,
    );
    const inferred = items.filter((item) => item.dataClassesSource === "hibp-catalogue").length;
    return sourceResult(source, label, email, "found", [finding(
      source, email, "known_breach",
      `${count || records.length} exposed record set${(count || records.length) === 1 ? "" : "s"}`,
      `Reported fields: ${fields.join(", ") || "not specified"}${hasPasswords ? ". Password material was reported; rotate any reused password." : "."}` +
        (inferred ? " Per-source data types are inferred from the public HIBP breach catalogue where names match." : ""),
      {
        severity: hasPasswords ? "high" : "warn",
        items,
        exposure: {
          audience: "corpus_subscriber", visibility: "public_api", discoverability: "exact_address_search",
          dataExposed: [...new Set([
            "email_address", "breach_metadata",
            ...dataTagsFromClasses([...fields, ...items.flatMap((item) => item.dataClasses || [])]),
          ])],
          identityLinked: true,
        },
      },
    )]);
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
