import { containsExactEmail, finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

const GITHUB_PROFILE_TAGS = {
  Name: "name", Username: "handle", Bio: "bio", Company: "employer",
  Location: "location", Website: "website", "X / Twitter": "social_links",
};
const commitDataExposed = (commits, profiles) => [...new Set([
  "email_address", "commit_metadata",
  ...(commits.some((commit) => commit.author) ? ["name"] : []),
  ...(commits.some((commit) => commit.authorLogin) ? ["handle"] : []),
  ...profiles.flatMap((profile) => [
    ...(profile.avatarUrl ? ["photo"] : []),
    ...(profile.fields || []).map((field) => GITHUB_PROFILE_TAGS[field.label]).filter(Boolean),
  ]),
])];
const profilePivots = (email, profiles) => profiles.flatMap((profile) => [
  { from: email, to: profile.profileUrl, basis: "GitHub verified this profile behind an exact-address public commit.", confidence: "high" },
  ...(profile.links || []).map((link) => ({
    from: profile.profileUrl, to: link.url, basis: `${link.name || "Link"} explicitly published on the linked public GitHub profile.`, confidence: "high",
  })),
]);

function gitHubProfile(user, target) {
  const login = user.login;
  const blog = typeof user.blog === "string" && /^https?:\/\//i.test(user.blog) ? user.blog : null;
  const fields = [
    user.name && { label: "Name", value: user.name },
    user.login && { label: "Username", value: user.login },
    user.bio && { label: "Bio", value: user.bio },
    user.company && { label: "Company", value: user.company },
    user.location && { label: "Location", value: user.location },
    user.blog && { label: "Website", value: user.blog },
    user.twitter_username && { label: "X / Twitter", value: `@${user.twitter_username}` },
    user.created_at && { label: "Joined", value: String(user.created_at).slice(0, 10) },
    Number.isFinite(user.public_repos) && { label: "Public repos", value: String(user.public_repos) },
  ].filter(Boolean);
  return {
    source: "github", label: "GitHub", target,
    title: user.name || login,
    profileUrl: user.html_url || `https://github.com/${encodeURIComponent(login)}`,
    avatarUrl: user.avatar_url || null,
    avatar: { provider: "github", login },
    fields,
    links: [
      ...(blog ? [{ name: "Website", url: blog }] : []),
      ...(user.twitter_username ? [{ name: "X / Twitter", url: `https://x.com/${encodeURIComponent(user.twitter_username)}` }] : []),
    ],
  };
}

export async function auditGitHubCommits(email, ctx) {
  const source = "github_commits";
  const label = "GitHub commit authors";
  const headers = { accept: "application/vnd.github+json", ...(ctx.keys.github ? { authorization: `Bearer ${ctx.keys.github}` } : {}) };
  const commits = [];
  const authorLogins = new Set();
  const errors = [];
  let sampled = 0;
  const pageLimit = Math.max(1, Math.min(3, Number(ctx.maxCommitPages) || 3));
  try {
    for (let page = 1; page <= pageLimit; page++) {
      const q = encodeURIComponent(`author-email:"${email}"`);
      const r = await request(`https://api.github.com/search/commits?q=${q}&per_page=100&page=${page}`, ctx, { headers, timeout: 25000 });
      if (r.status !== 200 || !r.json) {
        const error = `GitHub commit search returned HTTP ${r.status}`;
        if (!commits.length) throw new Error(error);
        errors.push(error);
        break;
      }
      const items = r.json.items || [];
      sampled += items.length;
      for (const c of items) {
        if ((c.commit?.author?.email || "").toLowerCase() !== email) continue;
        if (c.author?.login) authorLogins.add(c.author.login);
        commits.push({
          name: c.commit?.message?.split("\n")[0]?.slice(0, 160) || "Public commit",
          repository: c.repository?.full_name || null,
          author: c.commit?.author?.name || null,
          authorLogin: c.author?.login || null,
          date: c.commit?.author?.date || null,
          url: c.html_url,
        });
      }
      if (items.length < 100) break;
    }
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
  if (!commits.length) return sourceResult(source, label, email, "not_found", [], {
    sampled, ...(errors.length ? { partial: true, warnings: errors } : {}),
  });

  // The public GitHub profile behind a verified commit address gives the
  // "stranger view" photo/name/handle without touching any auth flow.
  const profiles = [];
  const profileWarnings = [];
  for (const login of [...authorLogins].slice(0, 5)) {
    try {
      const r = await request(`https://api.github.com/users/${encodeURIComponent(login)}`, ctx, { headers, timeout: 15000 });
      if (r.status === 200 && r.json?.login) profiles.push(gitHubProfile(r.json, email));
      else profileWarnings.push(`Profile ${login}: HTTP ${r.status}`);
    } catch (error) {
      if (ctx.signal?.aborted) throw error;
      profileWarnings.push(`Profile ${login}: ${messageOf(error)}`);
    }
  }
  const warnings = [...errors, ...profileWarnings];
  return sourceResult(source, label, email, "found", [finding(
    source, email, "public_commit", `${commits.length} verified public commit${commits.length === 1 ? "" : "s"}`,
    `Exact author-address matches from ${sampled} sampled search results. This is a bounded search, not necessarily a complete history.`,
    {
      severity: "warn", items: commits.slice(0, 100),
      exposure: {
        audience: "public_web", visibility: "public_api", discoverability: "exact_address_search",
        dataExposed: commitDataExposed(commits, profiles), pivots: profilePivots(email, profiles), identityLinked: true,
      },
    },
  )], {
    sampled,
    profiles,
    ...(errors.length ? { partial: true } : {}),
    ...(warnings.length ? { warnings } : {}),
  });
}

export async function auditGitHubMentions(email, ctx) {
  const source = "github_mentions";
  const label = "GitHub issues and pull requests";
  const headers = { accept: "application/vnd.github+json", ...(ctx.keys.github ? { authorization: `Bearer ${ctx.keys.github}` } : {}) };
  try {
    const q = encodeURIComponent(`"${email}" in:title,body`);
    const r = await request(`https://api.github.com/search/issues?q=${q}&per_page=50`, ctx, { headers, timeout: 25000 });
    if (r.status !== 200 || !r.json) throw new Error(`GitHub mention search returned HTTP ${r.status}`);
    const items = (r.json.items || []).filter((item) => containsExactEmail(`${item.title || ""}\n${item.body || ""}`, email)).map((item) => ({
      name: item.title,
      kind: item.pull_request ? "pull_request" : "issue",
      repository: item.repository_url?.split("/repos/")[1] || null,
      state: item.state,
      date: item.created_at,
      url: item.html_url,
    }));
    if (!items.length) return sourceResult(source, label, email, "not_found", [], { sampled: (r.json.items || []).length });
    return sourceResult(source, label, email, "found", [finding(
      source, email, "public_mention", `${items.length} verified GitHub issue or pull-request mention${items.length === 1 ? "" : "s"}`,
      "The exact address was confirmed in the returned title or body.",
      {
        items,
        exposure: {
          audience: "public_web", visibility: "public_api", discoverability: "exact_address_search",
          dataExposed: ["email_address", "public_mention"], identityLinked: null,
        },
      },
    )]);
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
