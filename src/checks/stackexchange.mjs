import { containsExactEmail, finding, messageOf, sleep, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

async function searchStackOverflow(email, ctx) {
  const params = new URLSearchParams({
    site: "stackoverflow", body: email, pagesize: "30", page: "1",
    order: "desc", sort: "relevance", filter: "withbody",
  });
  const r = await request(`https://api.stackexchange.com/2.3/search/advanced?${params}`, ctx, {
    headers: { accept: "application/json" }, timeout: 25000,
  });
  if (r.status !== 200 || !Array.isArray(r.json?.items)) {
    throw new Error(`Stack Exchange returned HTTP ${r.status}${r.json?.error_message ? `: ${String(r.json.error_message).slice(0, 160)}` : ""}`);
  }
  const backoff = Number(r.json.backoff);
  if (Number.isFinite(backoff) && backoff > 0) ctx.stackBackoffUntil = Math.max(ctx.stackBackoffUntil || 0, Date.now() + Math.min(backoff, 60) * 1000);
  return r.json;
}

export async function auditStackOverflowMentions(email, ctx) {
  const source = "stackoverflow_mentions";
  const label = "Stack Overflow question bodies";
  // The provider can ask every caller to back off, including different aliases.
  // Serialize this source per report so a later request honours that signal.
  ctx.stackQueue ||= Promise.resolve();
  const run = ctx.stackQueue.then(async () => {
    const wait = Math.max(0, (ctx.stackBackoffUntil || 0) - Date.now());
    if (wait) await (ctx.sleepImpl || sleep)(wait);
    return searchStackOverflow(email, ctx);
  });
  ctx.stackQueue = run.catch(() => {});
  try {
    const result = await run;
    const sampled = result.items.length;
    const items = result.items.filter((item) => containsExactEmail(
      String(item.body || "").replace(/&#(?:64|0*64);|&#x0*40;|%40/gi, "@"), email,
    )).slice(0, 30).map((item) => ({
      name: item.title || `Stack Overflow question ${item.question_id || ""}`,
      kind: "question", date: Number.isFinite(item.creation_date) ? new Date(item.creation_date * 1000).toISOString() : null,
      author: item.owner?.display_name || null, url: item.link || null,
    }));
    if (!items.length) return sourceResult(source, label, email, "not_found", [], { sampled });
    return sourceResult(source, label, email, "found", [finding(
      source, email, "public_mention", `${items.length} verified Stack Overflow question mention${items.length === 1 ? "" : "s"}`,
      "The Stack Exchange body-text criterion was used and the exact address was independently confirmed in each returned question body. A mention does not identify the poster or prove account registration.",
      {
        items,
        exposure: {
          audience: "public_web", visibility: "public_api", discoverability: "exact_address_search",
          dataExposed: ["email_address", "public_mention"], identityLinked: null,
        },
      },
    )], {
      sampled,
      ...(Number.isFinite(result.quota_remaining) ? { quotaRemaining: result.quota_remaining } : {}),
    });
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
