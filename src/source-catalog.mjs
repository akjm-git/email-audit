/**
 * User-facing source registry. Connectors produce evidence; this catalogue
 * explains its meaning and keeps coverage, help text, and integrations aligned.
 */
export const SOURCE_CATALOG = Object.freeze({
  gravatar: {
    label: "Gravatar", keyless: true, audience: "public_web", visibility: "public_api",
    whatChecks: "Looks up the address's MD5 hash in Gravatar's public profile API.",
    hitMeans: "A public avatar, name, bio, location, links, or declared accounts can be associated with the address hash.",
    negativeMeans: "The completed hash lookup returned no Gravatar profile. It says nothing about other avatar or social services.",
  },
  hudson_rock: {
    label: "Hudson Rock infostealer logs", keyless: true, audience: "corpus_subscriber", visibility: "public_api",
    whatChecks: "Queries the public Hudson Rock OSINT endpoint for infostealer records associated with the exact address.",
    hitMeans: "A stealer-log corpus reports credential capture associated with the address; this warrants urgent password and device remediation.",
    negativeMeans: "This corpus returned no matching stealer record, not proof that the device or credentials were never compromised.",
  },
  leakcheck: {
    label: "LeakCheck public corpus", keyless: true, audience: "corpus_subscriber", visibility: "public_api",
    whatChecks: "Searches LeakCheck's keyless public breach-corpus response for the exact address.",
    hitMeans: "One or more public corpus records associate the address with known breach sources and reported fields.",
    negativeMeans: "LeakCheck's public response found no matching record; other breach corpora may still contain the address.",
  },
  hibp: {
    label: "Have I Been Pwned", credential: "hibp", audience: "corpus_subscriber", visibility: "restricted_api",
    whatChecks: "Uses your HIBP key to query independent breach and paste-account endpoints for the exact address.",
    hitMeans: "HIBP associates the address with named breach records or indexed paste metadata. Exposed data classes describe the breach, not every individual row.",
    negativeMeans: "Both completed HIBP account queries returned no evidence for this address.",
    enable: "Set HIBP_API_KEY to enable per-address breach and paste searches.",
    documentation: "https://haveibeenpwned.com/API/Key",
  },
  openpgp: {
    label: "OpenPGP keyserver", keyless: true, audience: "public_web", visibility: "public_api",
    whatChecks: "Searches keys.openpgp.org for public keys with a UID containing the exact address.",
    hitMeans: "A public key and its UID can connect a published name or identity to the address.",
    negativeMeans: "This keyserver returned no matching verified UID; keys on other servers or without a published email remain outside the result.",
  },
  github_commits: {
    label: "GitHub commit authors", keyless: true, audience: "public_web", visibility: "public_api",
    whatChecks: "Runs a bounded public GitHub commit-author search and resolves profiles behind verified commit addresses.",
    hitMeans: "An exact public commit address can lead to repository activity and a public profile with identity details and links.",
    negativeMeans: "The bounded search sampled no exact commit-author match; it is not a complete account or history check.",
  },
  github_mentions: {
    label: "GitHub issues and pull requests", keyless: true, audience: "public_web", visibility: "public_api",
    whatChecks: "Searches issue and pull-request titles and bodies, then retains only exact-address matches.",
    hitMeans: "The exact address is visible in public development discussion or contact information.",
    negativeMeans: "The completed public search returned no exact mention within its bounded search scope.",
  },
  brave_search: {
    label: "Brave public-web discovery", credential: "brave", audience: "public_web", visibility: "public_indexed",
    whatChecks: "Runs exact-address query templates through Brave Search and can verify accessible public HTML/text pages.",
    hitMeans: "A public result contains the address in its snippet or on a safely fetched page; indexing does not prove account ownership.",
    negativeMeans: "No retained exact-address result was returned by these bounded queries, not that no public page exists.",
  },
  google_search: {
    label: "Google public-web discovery", credential: "google", audience: "public_web", visibility: "public_indexed",
    whatChecks: "Runs exact-address query templates through Google Programmable Search and can verify accessible public HTML/text pages.",
    hitMeans: "A public result contains the address in its snippet or on a safely fetched page; indexing does not prove account ownership.",
    negativeMeans: "No retained exact-address result was returned by these bounded queries, not that no public page exists.",
  },
  web_search: {
    label: "Automated public-web discovery", credential: "publicSearch", audience: "public_web", visibility: "public_indexed",
    whatChecks: "Runs exact-address web discovery when Brave or Google Programmable Search is configured.",
    hitMeans: "Indexed results can reveal public profiles, documents, pastes, commits, or other mentions containing the address.",
    negativeMeans: "No matching result was retained for the configured provider and bounded query plan.",
    enable: "Set BRAVE_SEARCH_API_KEY, or both GOOGLE_SEARCH_API_KEY and GOOGLE_SEARCH_CX.",
  },
  gitlab_mentions: {
    label: "GitLab issues", credential: "gitlab", audience: "public_web", visibility: "restricted_api",
    whatChecks: "Uses GitLab's authenticated public Search API for non-confidential issues and retains exact-address matches in titles or descriptions.",
    hitMeans: "The address appears in a public development issue visible to the supplied token.",
    negativeMeans: "The completed bounded authenticated search returned no exact public issue match.",
    enable: "Set GITLAB_TOKEN with read_api scope to enable GitLab issue searches.",
    documentation: "https://docs.gitlab.com/api/search/",
  },
  stackoverflow_mentions: {
    label: "Stack Overflow question bodies", keyless: true, audience: "public_web", visibility: "public_api",
    whatChecks: "Uses the Stack Exchange question body-text criterion and retains only exact-address matches in returned bodies.",
    hitMeans: "The address appears in a public Stack Overflow question. This does not identify the poster or prove account registration.",
    negativeMeans: "The completed bounded question-body search returned no exact match, not a negative for answers, comments, or other Stack Exchange sites.",
    documentation: "https://api.stackexchange.com/docs/advanced-search",
  },
  hibs_domain: {
    label: "Have I Been Squatted domain check", credential: "hibs", audience: "corpus_subscriber", visibility: "restricted_api",
    whatChecks: "Sends only the address's domain to the authenticated lookup:squat service for lookalike-domain analysis; the local part is not sent.",
    hitMeans: "Threat-intelligence signals identify reviewed lookalike-domain candidates. This is not a stealer-log result or an exact-address breach match.",
    negativeMeans: "A completed lookup returned no candidate in its own scope; missing signals do not prove that no lookalike or malicious domain exists.",
    enable: "Set HIBS_API_KEY with lookup:squat scope to enable domain-impersonation checks.",
    documentation: "https://docs.haveibeensquatted.com/guides/api/lookup/",
  },
});

export function sourceGuidance(source) {
  const item = SOURCE_CATALOG[source];
  if (!item) return null;
  return {
    whatChecks: item.whatChecks,
    hitMeans: item.hitMeans,
    negativeMeans: item.negativeMeans,
    ...(item.enable ? { enable: item.enable } : {}),
    ...(item.documentation ? { documentation: item.documentation } : {}),
  };
}

export function decorateSources(sources) {
  return (sources || []).map((source) => {
    const help = sourceGuidance(source.source);
    return help ? { ...source, help } : source;
  });
}

export const INTENTIONAL_LIMITS = Object.freeze([
  {
    id: "auth_flows", label: "Login, registration, and password-reset probing", audience: "address_holder",
    reason: "Not performed. These flows can be intrusive, unreliable, and contrary to provider rules; no private account result is inferred.",
  },
  {
    id: "social_enumeration", label: "Social-platform account enumeration", audience: "public_web",
    reason: "Not performed. Public links and search results may be shown, but the tool does not probe social platforms for registered accounts.",
  },
  {
    id: "google_profile", label: "Google public name and photo automation", audience: "self_only",
    reason: "Automated lookup depends on undocumented endpoints and is intentionally excluded. Review Google Account personal information yourself.",
    url: "https://myaccount.google.com/personal-info",
  },
  {
    id: "microsoft_profiles", label: "Microsoft, Teams, and Skype profile checks", audience: "address_holder",
    reason: "Not checked because relevant views may be login-gated or undocumented; no negative inference is made.",
  },
  {
    id: "verification_limits", label: "Blocked pages, PDFs, scripts, and non-standard ports", audience: "public_web",
    reason: "Live verification only handles accessible public HTTP/HTTPS HTML/text on standard ports. Such results may remain snippet-only or unavailable.",
  },
  {
    id: "gitlab_commits", label: "GitLab global commit-authorship automation", audience: "public_web",
    reason: "GitLab documents global commit search as unavailable on GitLab.com. Existing web-discovery queries still include public GitLab pages; no false API negative is reported.",
    url: "https://docs.gitlab.com/user/search/advanced_search/",
  },
  {
    id: "keybase_email", label: "Keybase exact-email identity lookup", audience: "public_web",
    reason: "The documented Keybase lookup API supports usernames, domains, external handles, and key fingerprints—not exact email lookup. Fuzzy autocomplete is not treated as identity evidence.",
    url: "https://keybase.io/docs/api/1.0/call/user/lookup",
  },
  {
    id: "people_brokers", label: "People-search and data-broker databases", audience: "corpus_subscriber",
    reason: "Not queried. Coverage, legality, retention, and terms require separate review; no integrated broker result is claimed. Written evaluation notes are in docs/source-evaluation.md.",
  },
]);

export function buildCoverageLedger(sources) {
  const entries = decorateSources(sources).map((source) => {
    const partial = Boolean(source.partial);
    const state = partial ? "partial" : source.status;
    return {
      id: `${source.source}|${source.target || ""}`,
      source: source.source, label: source.label, target: source.target || null,
      state, rawState: source.status, partial,
      whatChecks: source.help?.whatChecks || "No source explanation is available for this older or unknown source.",
      meaning: state === "found" ? source.help?.hitMeans : state === "not_found" ? source.help?.negativeMeans : null,
      enable: state === "not_configured" ? source.help?.enable || source.error || null : null,
      error: ["unavailable", "partial"].includes(state) ? source.error || source.warnings?.join("; ") || "Some work did not complete." : null,
      evidenceCount: (source.findings || []).length,
    };
  });
  const inState = (...states) => entries.filter((entry) => states.includes(entry.state));
  return {
    entries,
    groups: {
      evidence: inState("found"),
      confirmedNegative: inState("not_found"),
      incomplete: inState("partial", "unavailable"),
      notConfigured: inState("not_configured"),
    },
    notChecked: INTENTIONAL_LIMITS.map((item) => ({ ...item })),
    note: "A negative applies only to one completed source and its bounded scope. Unavailable, partial, unconfigured, and intentionally unchecked areas remain limits on the report.",
  };
}
