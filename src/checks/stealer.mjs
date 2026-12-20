import { finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

export async function auditStealerLogs(email, ctx) {
  const source = "hudson_rock";
  const label = "Hudson Rock infostealer logs";
  try {
    const url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=" + encodeURIComponent(email);
    const r = await request(url, ctx, { timeout: 25000 });
    if (!r.json || r.status !== 200) throw new Error(`Hudson Rock returned HTTP ${r.status}`);
    const records = (r.json.stealers || []).slice(0, 20).map((s) => ({
      date: s.date_compromised ?? s.date ?? null,
      malware: s.stealer_family ?? s.malware ?? null,
      originUrl: s.top_passwords?.[0]?.origin_url ?? s.origin_url ?? null,
      computerName: s.computer_name ?? null,
      operatingSystem: s.operating_system ?? null,
      ip: s.ip ?? null,
    }));
    if (!(r.json.stealers || []).length) return sourceResult(source, label, email, "not_found");
    return sourceResult(source, label, email, "found", [finding(
      source, email, "infostealer_exposure",
      `${r.json.stealers.length} infostealer capture${r.json.stealers.length === 1 ? "" : "s"}`,
      "Credentials associated with this address were observed in an infostealer corpus. Change reused passwords and check the affected device.",
      {
        severity: "high", items: records,
        exposure: {
          audience: "corpus_subscriber", visibility: "public_api", discoverability: "exact_address_search",
          dataExposed: [
            "email_address", "password_data", "breach_metadata",
            ...(records.some((record) => record.originUrl) ? ["website"] : []),
            ...(records.some((record) => record.ip) ? ["ip_address"] : []),
            ...(records.some((record) => record.computerName || record.operatingSystem) ? ["device_info"] : []),
          ],
          identityLinked: true,
        },
      },
    )]);
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
