import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import {
  auditGitHubCommits, auditHIBP, auditLeakCheck, auditWebSearch, buildReport,
  normalizeBreachName,
} from "../audit.mjs";
import { createAuditServer } from "../server.mjs";

const noKeys = { hibp: "", github: "", gitlab: "", hibs: "", brave: "", googleKey: "", googleCx: "" };
const context = (fetchImpl, extra = {}) => ({ fetchImpl, keys: noKeys, hibpDelayMs: 0, ...extra });

test("breach name normalisation matches domains, casing, and spacing variants", () => {
  assert.equal(normalizeBreachName("Cafepress.com"), normalizeBreachName("CafePress"));
  assert.equal(normalizeBreachName("Collection 1"), normalizeBreachName("Collection1"));
  assert.equal(normalizeBreachName("MyFitnessPal.com"), normalizeBreachName("MyFitnessPal"));
});

test("LeakCheck sources inherit HIBP catalogue data classes when names match", async () => {
  const catalogue = [
    { Name: "CafePress", Title: "CafePress", Domain: "cafepress.com", BreachDate: "2019-02-20", PwnCount: 617093, DataClasses: ["Email addresses", "Passwords", "Phone numbers"], IsVerified: true, IsSensitive: false },
    { Name: "Collection1", Title: "Collection #1", Domain: "", BreachDate: "2019-01-07", PwnCount: 772904991, DataClasses: ["Email addresses", "Passwords"], IsVerified: true, IsSensitive: false },
  ];
  let catalogueFetches = 0;
  const fetchImpl = async (input) => {
    const url = String(input);
    if (url.startsWith("https://leakcheck.io/")) {
      return Response.json({
        success: true, found: 3, fields: ["password", "ip"],
        sources: [
          { name: "Cafepress.com", date: "2019-02" },
          { name: "Collection 1", date: "2019-01" },
          { name: "NoSuchSite", date: "2020-01" },
        ],
      });
    }
    if (url === "https://haveibeenpwned.com/api/v3/breaches") {
      catalogueFetches++;
      return Response.json(catalogue);
    }
    throw new Error(`Unexpected URL ${url}`);
  };
  const ctx = context(fetchImpl);
  const result = await auditLeakCheck("person@example.com", ctx);
  assert.equal(result.status, "found");
  const items = result.findings[0].items;
  const cafe = items.find((item) => item.name === "Cafepress.com");
  assert.deepEqual(cafe.dataClasses, ["Email addresses", "Passwords", "Phone numbers"]);
  assert.equal(cafe.dataClassesSource, "hibp-catalogue");
  assert.equal(cafe.matchedBreach.name, "CafePress");
  const collection = items.find((item) => item.name === "Collection 1");
  assert.deepEqual(collection.dataClasses, ["Email addresses", "Passwords"]);
  const unknown = items.find((item) => item.name === "NoSuchSite");
  assert.equal(unknown.dataClassesSource, "unavailable");

  // The catalogue is fetched once per report context, shared across aliases.
  const second = await auditLeakCheck("other@example.com", ctx);
  assert.equal(second.status, "found");
  assert.equal(catalogueFetches, 1);
});

test("web search suppresses low-confidence hits without the address", async () => {
  const fetchImpl = async (url) => {
    const value = String(url);
    if (value.startsWith("https://api.search.brave.com/")) {
      return Response.json({
        web: {
          results: [
            { title: "About me", url: "https://myaccount.google.com/intro/profile", description: "Choose what personal info to show" },
            { title: "Contact person@example.com", url: "https://example.com/contact", description: "Reach person@example.com for support" },
            { title: "Email Finder", url: "https://finder.example.com/", description: "Find anyone's email" },
          ],
        },
      });
    }
    throw new Error(`Unexpected URL ${value}`);
  };
  const result = await auditWebSearch("person@example.com", "brave", context(fetchImpl, {
    keys: { ...noKeys, brave: "key" }, verifyWeb: false,
  }));
  assert.equal(result.status, "found");
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].url, "https://example.com/contact");
  assert.equal(result.findings[0].confidence, "medium");
});

test("HIBP breach items carry per-breach data classes", async () => {
  const fetchImpl = async (url) => {
    const value = String(url);
    if (value.includes("breachedaccount")) {
      return Response.json([{
        Name: "LinkedIn", Title: "LinkedIn", Domain: "linkedin.com", BreachDate: "2012-05-05",
        PwnCount: 164611595, DataClasses: ["Email addresses", "Passwords"], IsVerified: true,
      }]);
    }
    if (value.includes("pasteaccount")) return new Response(null, { status: 404 });
    throw new Error(`Unexpected URL ${value}`);
  };
  const result = await auditHIBP("person@example.com", context(fetchImpl, { keys: { ...noKeys, hibp: "key" } }));
  assert.equal(result.status, "found");
  const breach = result.findings.find((finding) => finding.type === "known_breach");
  assert.equal(breach.items[0].dataClassesSource, "hibp");
  assert.deepEqual(breach.items[0].dataClasses, ["Email addresses", "Passwords"]);
});

test("verified GitHub commit emails resolve to public profiles", async () => {
  const fetchImpl = async (url) => {
    const value = String(url);
    if (value.includes("/search/commits")) {
      return Response.json({
        items: [{
          repository: { full_name: "octocat/hello" },
          commit: { message: "Hello\nbody", author: { name: "The Octocat", email: "person@example.com", date: "2024-01-02T03:04:05Z" } },
          author: { login: "octocat" },
          html_url: "https://github.com/octocat/hello/commit/abc",
        }],
      });
    }
    if (value === "https://api.github.com/users/octocat") {
      return Response.json({
        login: "octocat", name: "The Octocat",
        avatar_url: "https://avatars.githubusercontent.com/u/583231",
        html_url: "https://github.com/octocat", bio: "GitHub mascot",
        company: "@github", location: "San Francisco", blog: "https://github.blog",
        twitter_username: "github", created_at: "2011-01-25T18:44:36Z", public_repos: 8,
      });
    }
    throw new Error(`Unexpected URL ${value}`);
  };
  const result = await auditGitHubCommits("person@example.com", context(fetchImpl));
  assert.equal(result.status, "found");
  assert.equal(result.profiles.length, 1);
  const profile = result.profiles[0];
  assert.equal(profile.source, "github");
  assert.equal(profile.title, "The Octocat");
  assert.deepEqual(profile.avatar, { provider: "github", login: "octocat" });
  assert.equal(profile.profileUrl, "https://github.com/octocat");
  assert.ok(profile.fields.some((field) => field.label === "Username" && field.value === "octocat"));
});

test("public profile snapshot aggregates public artefacts without account checks", async () => {
  const fetchImpl = async (url) => {
    const value = String(url);
    if (value.startsWith("https://gravatar.com/")) {
      return Response.json({
        entry: [{
          hash: "abc", displayName: "Person Example", currentLocation: "London", aboutMe: "Hello",
          thumbnailUrl: "https://secure.gravatar.com/avatar/abc",
          accounts: [{ shortname: "github", url: "https://github.com/person", domain: "github.com" }],
          urls: [{ title: "Site", value: "https://example.com" }],
        }],
      });
    }
    if (value.startsWith("https://cavalier.hudsonrock.com/")) return Response.json({ stealers: [] });
    if (value.startsWith("https://leakcheck.io/")) return Response.json({ success: false, error: "not found" });
    if (value.startsWith("https://keys.openpgp.org/")) return new Response(null, { status: 404 });
    if (value.startsWith("https://api.github.com/search/commits")) return Response.json({ items: [] });
    if (value.startsWith("https://api.github.com/search/issues")) return Response.json({ items: [] });
    throw new Error(`Unexpected URL ${value}`);
  };
  const report = await buildReport("person@example.com", { fetchImpl, credentials: noKeys, mxLookup: false });
  assert.equal(report.publicProfile.profiles.length, 1);
  const profile = report.publicProfile.profiles[0];
  assert.equal(profile.source, "gravatar");
  assert.equal(profile.title, "Person Example");
  assert.equal(profile.avatar.provider, "gravatar");
  assert.match(profile.avatar.hash, /^[a-f0-9]{32}$/);
  assert.equal(profile.accounts[0].name, "github");
  assert.ok(report.publicProfile.manualChecks.some((check) => /Google/.test(check.label)));
});

test("server proxies allowlisted avatars and rejects arbitrary URLs", async () => {
  const hash = "0123456789abcdef0123456789abcdef";
  const avatarCalls = [];
  const avatarFetch = async (url) => {
    avatarCalls.push(String(url));
    return new Response(new Uint8Array([137, 80, 78, 71]), {
      status: 200, headers: { "content-type": "image/png" },
    });
  };
  const server = createAuditServer({ audit: async () => {}, avatarFetch });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /What a stranger can see/);
    const ok = await fetch(`${base}/api/avatar?provider=gravatar&hash=${hash}`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("content-type"), "image/png");
    assert.deepEqual([...new Uint8Array(await ok.arrayBuffer())], [137, 80, 78, 71]);
    assert.equal(avatarCalls[0], `https://secure.gravatar.com/avatar/${hash}?s=160&r=g`);
    const cached = await fetch(`${base}/api/avatar?provider=gravatar&hash=${hash}`);
    assert.equal(cached.status, 200);
    assert.equal(avatarCalls.length, 1);
    const bad = await fetch(`${base}/api/avatar?provider=http&url=http://127.0.0.1/`);
    assert.equal(bad.status, 404);
    assert.equal(avatarCalls.length, 1);
    const github = await fetch(`${base}/api/avatar?provider=github&login=octocat`);
    assert.equal(github.status, 200);
    assert.equal(avatarCalls[1], "https://github.com/octocat.png?size=160");
  } finally {
    server.closeAllConnections();
    server.close();
    await once(server, "close");
  }
});
