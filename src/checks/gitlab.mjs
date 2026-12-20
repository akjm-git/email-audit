import { containsExactEmail, finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

/** GitLab documents authentication for every Search API call. */
export async function auditGitLabMentions(email, ctx) {
  const source = "gitlab_mentions";
  const label = "GitLab issues";
  if (!ctx.keys.gitlab) {
    return sourceResult(source, label, null, "not_configured", [], {
      error: "Set GITLAB_TOKEN with read_api scope to enable GitLab public issue searches.",
    });
  }
  try {
    const params = new URLSearchParams({ scope: "issues", search: email, per_page: "50", confidential: "false" });
    const r = await request(`https://gitlab.com/api/v4/search?${params}`, ctx, {
      headers: { accept: "application/json", "private-token": ctx.keys.gitlab }, timeout: 25000,
    });
    if (r.status !== 200 || !Array.isArray(r.json)) throw new Error(`GitLab issue search returned HTTP ${r.status}`);
    const sampled = r.json.length;
    const items = r.json.filter((item) => containsExactEmail(`${item.title || ""}\n${item.description || ""}`, email)).map((item) => ({
      name: item.title || `GitLab issue ${item.iid || item.id || ""}`,
      kind: "issue", state: item.state || null,
      repository: item.references?.full || (item.project_id ? `project ${item.project_id}` : null),
      date: item.created_at || null, url: item.web_url || null,
    }));
    if (!items.length) return sourceResult(source, label, email, "not_found", [], { sampled });
    return sourceResult(source, label, email, "found", [finding(
      source, email, "public_mention", `${items.length} verified GitLab issue mention${items.length === 1 ? "" : "s"}`,
      "The exact address was confirmed in the returned issue title or description. Only non-confidential issues returned to the supplied token are included.",
      {
        items,
        exposure: {
          audience: "public_web", visibility: "restricted_api", discoverability: "exact_address_search",
          dataExposed: ["email_address", "public_mention"], identityLinked: null,
        },
      },
    )], { sampled });
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
