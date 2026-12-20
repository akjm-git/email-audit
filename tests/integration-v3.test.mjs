import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { buildReport } from "../audit.mjs";

const primary = "person@gmail.com";
const alias = "alias@example.org";
const md5 = (value) => createHash("md5").update(value).digest("hex");
const jsonLine = (value) => `${JSON.stringify(value)}\n`;

test("multi-alias pipeline assembles a bounded, evidence-linked v3 report entirely from mocks", async () => {
  const calls = [];
  const fetchImpl = async (input) => {
    const raw = String(input);
    const url = decodeURIComponent(raw);
    calls.push(url);
    const target = url.includes(alias) ? alias : primary;

    if (url === "https://haveibeenpwned.com/api/v3/breaches") {
      return Response.json([{ Name: "ExampleBreach", Title: "Example Breach", Domain: "example.test", BreachDate: "2024-01-01", DataClasses: ["Email addresses", "Passwords"], IsVerified: true }]);
    }
    if (url.startsWith("https://gravatar.com/")) {
      if (url.includes(md5(alias))) return new Response(null, { status: 404 });
      assert.ok(url.includes(md5(primary)));
      return Response.json({ entry: [{
        hash: md5(primary), displayName: "Person Example", aboutMe: "Public bio", currentLocation: "Example City",
        thumbnailUrl: "https://secure.gravatar.com/avatar/example",
        accounts: [{ shortname: "github", url: "https://github.com/octocat" }],
        urls: [{ title: "Website", value: "https://public.example/" }],
      }] });
    }
    if (url.startsWith("https://cavalier.hudsonrock.com/")) {
      return Response.json({ stealers: target === primary ? [{ date_compromised: "2024-02-01", stealer_family: "ExampleStealer", computer_name: "TEST-PC", ip: "192.0.2.1" }] : [] });
    }
    if (url.startsWith("https://leakcheck.io/")) {
      return target === primary
        ? Response.json({ success: false, error: "not found" })
        : Response.json({ success: true, found: 1, fields: ["email", "password"], sources: [{ name: "Example Breach", date: "2024-01" }] });
    }
    if (url.startsWith("https://keys.openpgp.org/")) {
      if (target === primary) return new Response(null, { status: 404 });
      return new Response(`info:1:1\npub:ABCDEF0123456789:1:2048:1700000000::\nuid:Alias Person <${alias}>:\n`, { status: 200, headers: { "content-type": "text/plain" } });
    }
    if (url === "https://api.github.com/users/octocat") {
      return Response.json({
        login: "octocat", name: "Person Example", bio: "Developer", company: "Example Org", location: "Example City",
        blog: "https://public.example/", twitter_username: "person", html_url: "https://github.com/octocat",
        avatar_url: "https://avatars.githubusercontent.com/u/1", public_repos: 1, created_at: "2020-01-01T00:00:00Z",
      });
    }
    if (url.startsWith("https://api.github.com/search/commits")) {
      return Response.json({ items: target === primary ? [{
        repository: { full_name: "example/project" },
        commit: { message: "Public commit\nbody", author: { name: "Person Example", email: primary, date: "2024-01-02T00:00:00Z" } },
        author: { login: "octocat" }, html_url: "https://github.com/example/project/commit/abc",
      }] : [] });
    }
    if (url.startsWith("https://api.github.com/search/issues")) {
      return Response.json({ items: target === primary ? [{
        title: `Contact ${primary}`, body: "Public issue", repository_url: "https://api.github.com/repos/example/project",
        state: "open", created_at: "2024-01-03T00:00:00Z", html_url: "https://github.com/example/project/issues/1",
      }] : [] });
    }
    if (url.startsWith("https://api.stackexchange.com/")) {
      return Response.json({ items: target === primary ? [{ title: "Public question", body: `Reach ${primary}`, link: "https://stackoverflow.com/q/1", creation_date: 1700000000 }] : [], backoff: 0, quota_remaining: 999 });
    }
    if (url.startsWith("https://gitlab.com/")) {
      return Response.json(target === alias ? [{ title: "Alias mention", description: `Contact ${alias}`, state: "opened", web_url: "https://gitlab.com/example/project/-/issues/1", references: { full: "example/project#1" } }] : []);
    }
    if (url.startsWith("https://api.haveibeensquatted.com/")) {
      if (url.includes("gmail.com")) return new Response(jsonLine({ op: "Meta", data: { kind: "Done" } }), { status: 200 });
      return new Response(
        jsonLine({ op: "Classification", data: { domain: "exaample.org", phishing: 0.1 } }) +
        jsonLine({ op: "Meta", data: { kind: "Done" } }),
        { status: 200 },
      );
    }
    if (url.startsWith("https://haveibeenpwned.com/api/v3/breachedaccount/")) {
      return Response.json(target === primary ? [{
        Name: "ExampleBreach", Title: "Example Breach", Domain: "example.test", BreachDate: "2024-01-01",
        PwnCount: 100, DataClasses: ["Email addresses", "Passwords"], IsVerified: true,
      }] : []);
    }
    if (url.startsWith("https://haveibeenpwned.com/api/v3/pasteaccount/")) return Response.json([]);
    throw new Error(`Unexpected mocked URL: ${url}`);
  };
  const mxQueries = [];
  const report = await buildReport(primary, {
    aliases: [alias], fetchImpl,
    credentials: { hibp: "hibp-test", github: "", gitlab: "gitlab-test", hibs: "hibs-test", brave: "", googleKey: "", googleCx: "" },
    hibpDelayMs: 0,
    resolveMx: async (domain) => {
      mxQueries.push(domain);
      assert.equal(domain, "example.org");
      return [{ exchange: "example-org.mail.protection.outlook.com", priority: 0 }];
    },
  });

  assert.equal(report.schemaVersion, 3);
  assert.deepEqual(report.targets, [primary, alias]);
  assert.equal(report.manualSearches.length, 8);
  assert.equal(report.addressProfiles.length, 2);
  assert.deepEqual(mxQueries, ["example.org"]);
  assert.equal(report.addressProfiles.find((profile) => profile.target === alias).mailRouting.operator, "Microsoft");
  assert.equal(report.summary.sources.notConfigured, 1, "only automated web discovery is unconfigured");
  assert.deepEqual(report.sources.filter((source) => source.status === "unavailable").map((source) => `${source.label}: ${source.error}`), []);
  assert.ok(report.findings.length >= 8);
  assert.ok(report.findings.every((item) => item.exposure && item.exposure.audience !== "unknown"));
  assert.ok(report.exposureSummary.matrix.some((row) => row.audience === "public_web" && row.what.includes("Password data") === false));
  assert.ok(report.exposureSummary.matrix.some((row) => row.audience === "corpus_subscriber" && row.category === "known_breach"));
  assert.ok(report.exposureSummary.matrix.some((row) => row.category === "domain_impersonation_risk"));
  assert.match(report.exposureSummary.verdict, /blind spots/i);
  assert.equal(report.targetComparisons.length, 2);
  assert.ok(report.publicProfile.profiles.length >= 3, "Gravatar, GitHub, and OpenPGP artefacts");
  assert.ok(report.identity.paths.some((path) => path.target === primary && path.steps.some((step) => step.url === "https://github.com/octocat")));
  assert.ok(report.identity.paths.some((path) => path.target === alias && path.steps.some((step) => step.kind === "public key")));
  assert.ok(report.coverage.notChecked.some((item) => item.id === "people_brokers"));
  assert.ok(report.sources.every((source) => source.help?.whatChecks));
  assert.ok(calls.some((url) => url.includes("api.stackexchange.com")));
  assert.equal(calls.filter((url) => url.includes("api.haveibeensquatted.com")).length, 2, "one query per distinct domain");
  assert.ok(calls.filter((url) => url.includes("api.haveibeensquatted.com")).every((url) => !url.includes("person") && !url.includes("alias")));
});
