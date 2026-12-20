import { finding, md5, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

export async function auditGravatar(email, ctx) {
  const source = "gravatar";
  const label = "Gravatar";
  try {
    const hash = md5(email);
    const r = await request(`https://gravatar.com/${hash}.json`, ctx, { timeout: 12000 });
    if (r.status === 404) return sourceResult(source, label, email, "not_found");
    if (r.status !== 200 || !Array.isArray(r.json?.entry)) {
      throw new Error(`Gravatar returned HTTP ${r.status}`);
    }
    if (!r.json.entry.length) return sourceResult(source, label, email, "not_found");
    const entry = r.json.entry[0];
    const accounts = (entry.accounts || []).map((a) => ({ name: a.shortname || a.domain, url: a.url }));
    const links = (entry.urls || []).map((u) => ({ name: u.title || u.type || "Link", url: u.value }));
    const profileUrl = `https://gravatar.com/${entry.hash || hash}`;
    const aboutMe = entry.aboutMe ? String(entry.aboutMe).slice(0, 240) : null;
    const details = [
      entry.displayName && `Name: ${entry.displayName}`,
      entry.currentLocation && `Location: ${entry.currentLocation}`,
      aboutMe && `Bio: ${aboutMe}`,
    ].filter(Boolean).join("\n") || "A public Gravatar profile is associated with this address.";
    const profile = {
      source, label, target: email,
      title: entry.displayName || null,
      profileUrl,
      avatarUrl: entry.thumbnailUrl || null,
      avatar: { provider: "gravatar", hash },
      fields: [
        entry.displayName && { label: "Name", value: entry.displayName },
        entry.currentLocation && { label: "Location", value: entry.currentLocation },
        aboutMe && { label: "Bio", value: aboutMe },
      ].filter(Boolean),
      links,
      accounts,
    };
    const dataExposed = ["email_address", "photo"];
    if (links.length) dataExposed.push("website");
    if (entry.displayName) dataExposed.push("name");
    if (entry.currentLocation) dataExposed.push("location");
    if (aboutMe) dataExposed.push("bio");
    if (accounts.length) dataExposed.push("linked_accounts", "social_links", "handle");
    const pivots = [
      { from: email, to: profileUrl, basis: "Gravatar returned this profile for the address hash.", confidence: "high" },
      ...[...accounts, ...links].filter((item) => item.url).map((item) => ({
        from: profileUrl, to: item.url,
        basis: "Link explicitly declared on the public Gravatar profile.", confidence: "high",
      })),
    ];
    return sourceResult(source, label, email, "found", [finding(
      source, email, "public_profile", "Public Gravatar profile",
      details,
      {
        url: profileUrl, items: [...accounts, ...links], severity: accounts.length ? "warn" : "info",
        exposure: {
          audience: "public_web", visibility: "public_api", discoverability: "hash_lookup",
          dataExposed, pivots, identityLinked: true,
        },
      },
    )], { profile });
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
