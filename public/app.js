"use strict";

const $ = (selector) => document.querySelector(selector);
const ui = {
  form: $("#audit-form"), email: $("#email"), aliases: $("#aliases"), depth: $("#depth"),
  verify: $("#verify"), save: $("#save"), run: $("#run"), meta: $("#run-meta"),
  integrations: $("#integrations"), summary: $("#summary"), sources: $("#sources"),
  findings: $("#findings"), progress: $("#source-progress"), download: $("#download"),
  publicSection: $("#public-profile"), publicProfiles: $("#public-profiles"),
  publicCount: $("#public-count"), publicLimits: $("#public-limits"),
  actionsSection: $("#actions-section"), actions: $("#actions"),
  manualSection: $("#manual-section"), manualLinks: $("#manual-links"),
  saved: $("#saved"), refresh: $("#refresh"), mx: $("#mx"),
  exposureSection: $("#exposure-section"), exposureCount: $("#exposure-count"),
  exposureNote: $("#exposure-note"), verdict: $("#verdict"), matrixBody: $("#matrix-body"),
  matrixAudience: $("#matrix-audience"), matrixTarget: $("#matrix-target"), matrixNegatives: $("#matrix-negatives"),
  targetComparisons: $("#target-comparisons"), findingFilterNote: $("#finding-filter-note"),
  downloadActions: $("#download-actions"), downloadRedacted: $("#download-redacted"),
  coverageSection: $("#coverage-section"), coverageCount: $("#coverage-count"),
  coverageGroups: $("#coverage-groups"), coverageLimits: $("#coverage-limits"),
  addressSection: $("#address-section"), addressCount: $("#address-count"),
  addressProfiles: $("#address-profiles"), aliasSuggestions: $("#alias-suggestions"),
  identitySection: $("#identity-section"), identityCount: $("#identity-count"), identityTrails: $("#identity-trails"),
};
const state = {
  es: null, timer: null, started: 0, running: false, expected: 0,
  sources: [], report: null, currentName: null,
  filters: { audience: "", target: "", negatives: false },
};
const STATUS = {
  found: "Evidence found", not_found: "Not found", unavailable: "Unavailable",
  not_configured: "Not configured", running: "Checking",
};
const AUDIENCE = {
  public_web: "Anyone on the public web", corpus_subscriber: "Breach, leak-corpus, or threat-intelligence users",
  address_holder: "People or services with your address", self_only: "Only you / signed-in provider",
  unknown: "Audience not classified",
};
const DISCOVERY = {
  exact_address_search: "Exact-address search", hash_lookup: "Address-hash lookup",
  username_pivot: "Public username pivot", domain_lookup: "Domain lookup",
  already_holds_address: "Already holds the address", not_applicable: "Not a discovery check",
  unknown: "Discovery route not classified",
};
const DATA_LABEL = {
  name: "name", handle: "handle", photo: "photo", bio: "bio", location: "location",
  employer: "employer", website: "website", social_links: "social links", linked_accounts: "linked accounts",
  email_address: "email address", password_data: "password data", phone_number: "phone number",
  physical_address: "physical address", date_of_birth: "date of birth", ip_address: "IP address",
  device_info: "device information", financial_data: "financial data", government_id: "government identity data",
  employment_data: "employment data", health_data: "health data", auth_tokens: "authentication tokens",
  breach_metadata: "breach details", paste_mention: "paste mention", document_mention: "document mention",
  commit_metadata: "commit metadata", public_mention: "public mention", key_metadata: "public-key metadata", domain_security: "lookalike-domain security signals",
};
const CATEGORY = {
  known_breach: "Known breach", infostealer_exposure: "Infostealer exposure",
  public_profile: "Public profile", public_commit: "Public development activity",
  public_document: "Indexed document", public_paste: "Public paste",
  public_mention: "Public mention", domain_impersonation_risk: "Lookalike-domain risk",
};

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}
function empty(element) { element.replaceChildren(); }
function safeUrl(value) {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) ? url.href : null;
  } catch { return null; }
}
function externalLink(value, text, className) {
  const url = safeUrl(value);
  if (!url) return node("span", className, text || value);
  const link = node("a", className, text || value);
  link.href = url; link.target = "_blank"; link.rel = "noreferrer noopener";
  return link;
}
function stopStream() {
  if (state.es) state.es.close();
  state.es = null;
  clearInterval(state.timer);
  state.timer = null;
  state.running = false;
  ui.run.disabled = false;
}
function clearOutput() {
  stopStream();
  state.sources = []; state.report = null; state.currentName = null; state.expected = 0;
  $(".error-box")?.remove();
  empty(ui.summary); empty(ui.sources); empty(ui.findings); empty(ui.actions);
  empty(ui.manualLinks); empty(ui.publicProfiles); empty(ui.publicLimits);
  empty(ui.matrixBody); empty(ui.verdict); empty(ui.targetComparisons); empty(ui.coverageGroups); empty(ui.coverageLimits);
  empty(ui.addressProfiles); empty(ui.aliasSuggestions); empty(ui.identityTrails);
  for (const section of [ui.publicSection, ui.exposureSection, ui.coverageSection, ui.addressSection, ui.identitySection]) section.classList.add("hidden");
  ui.publicCount.textContent = ""; ui.exposureCount.textContent = ""; ui.addressCount.textContent = "";
  ui.identityCount.textContent = ""; ui.findingFilterNote.textContent = "";
  state.filters = { audience: "", target: "", negatives: false };
  ui.matrixNegatives.checked = false;
  ui.meta.textContent = "";
  ui.progress.textContent = ""; ui.downloadActions.classList.add("hidden");
  ui.actionsSection.classList.add("hidden"); ui.manualSection.classList.add("hidden");
  ui.findings.append(node("div", "empty", "Run an audit or load a saved report."));
}
function setError(message) {
  const old = $(".error-box");
  if (old) old.remove();
  const box = node("div", "error-box", message);
  box.setAttribute("role", "alert");
  ui.meta.after(box);
}

/* ── Summary and source availability ───────────────────────────────────── */

function isNoisySearchFinding(item) {
  return /_search$/.test(item.source || "") && item.confidence === "low" && item.evidence?.state !== "verified_live";
}
function baseFindings() {
  if (state.report) return (state.report.findings || []).filter((item) => !isNoisySearchFinding(item));
  const unique = new Map();
  for (const source of state.sources) {
    if (source.status === "running") continue;
    for (const item of source.findings || []) {
      if (isNoisySearchFinding(item)) continue;
      const key = item.url ? `${item.type}|${item.target}|${item.url}` : item.id;
      if (!unique.has(key)) unique.set(key, item);
    }
  }
  return [...unique.values()].sort((a, b) =>
    ({ high: 0, warn: 1, info: 2 }[a.severity] ?? 9) - ({ high: 0, warn: 1, info: 2 }[b.severity] ?? 9));
}
function currentFindings() {
  return baseFindings().filter((item) => {
    if (state.filters.audience && (item.exposure?.audience || "unknown") !== state.filters.audience) return false;
    if (state.filters.target && item.target !== state.filters.target) return false;
    return true;
  });
}
function counts() {
  const findings = baseFindings();
  return {
    findings: findings.length,
    high: findings.filter((f) => f.severity === "high").length,
    warn: findings.filter((f) => f.severity === "warn").length,
    notFound: state.sources.filter((s) => s.status === "not_found" && !s.partial).length,
    unavailable: state.sources.filter((s) => s.status === "unavailable" || ((s.status === "not_found" || s.status === "found") && s.partial)).length,
  };
}
function metric(value, label, className) {
  const element = node("div", `metric ${className || ""}`);
  element.append(node("b", null, value), node("span", null, label));
  return element;
}
function renderSummary() {
  empty(ui.summary);
  if (!state.sources.length && !state.report) return;
  const c = counts();
  const banner = node("div", "summary-banner");
  const main = node("div", "summary-main");
  let verdict = state.running ? "Audit in progress" : c.high ? "High-priority exposure found" : c.findings ? "Exposure findings need review" : "No findings in completed sources";
  main.append(node("strong", null, verdict));
  if (c.unavailable) main.append(node("span", null, `${c.unavailable} source${c.unavailable === 1 ? "" : "s"} unavailable or incomplete — this is not a clean bill of health.`));
  else if (!state.running && state.sources.some((s) => s.status === "not_configured")) main.append(node("span", null, "Some optional sources were not configured."));
  banner.append(main);
  const metrics = node("div", "metrics");
  metrics.append(metric(c.findings, "Evidence findings", ""), metric(c.high, "High priority", "high"), metric(c.warn, "Review", "warn"), metric(c.notFound, "Confirmed negative sources", "clear"));
  ui.summary.append(banner, metrics);
}
function sourceKey(source) { return `${source.source}|${source.target || ""}`; }
function renderSources() {
  empty(ui.sources);
  for (const source of state.sources) {
    const card = node("div", `source${source.status === "running" ? " running" : ""}`);
    card.dataset.status = source.partial && source.status === "not_found" ? "unavailable" : source.status;
    const top = node("div", "source-top");
    const stateLabel = source.partial ? "Partial result" : STATUS[source.status] || source.status;
    top.append(node("span", "source-name", source.label), node("span", "source-state", stateLabel));
    card.append(top);
    if (source.target) card.append(node("span", "source-target", source.target));
    if (source.partial) card.append(node("p", "source-detail", `${(source.findings || []).length} finding(s) · some queries failed`));
    const detail = source.error || source.warnings?.join("; ");
    if (detail) card.append(node("p", "source-detail", detail));
    if (source.help) {
      const help = node("details", "source-help");
      help.append(node("summary", null, "About this check"));
      help.append(node("p", "source-detail", source.help.whatChecks));
      const meaning = source.status === "not_found" ? source.help.negativeMeans : source.help.hitMeans;
      if (meaning) help.append(node("p", "source-detail", meaning));
      if (source.help.enable) help.append(node("p", "source-detail", source.help.enable));
      card.append(help);
    }
    ui.sources.append(card);
  }
  const finished = state.sources.filter((s) => s.status !== "running").length;
  ui.progress.textContent = state.expected ? `${finished} / ${state.expected}` : `${finished} checked`;
}
function renderProgress() {
  renderSummary(); renderSources();
}

/* ── Evidence cards ────────────────────────────────────────────────────── */

function itemLabel(item) {
  return item.name || item.title || item.repository || item.malware || item.identity || item.source || item.originUrl || "Record";
}
function itemMeta(item) {
  if (typeof item === "string") return "";
  const parts = [];
  if (item.repository) parts.push(item.repository);
  if (item.kind) parts.push(item.kind.replaceAll("_", " "));
  if (item.date) parts.push(item.date);
  if (item.created) parts.push(`created ${item.created}`);
  if (item.expires) parts.push(`expires ${item.expires}`);
  if (item.domain) parts.push(item.domain);
  if (item.accounts) parts.push(`${Number(item.accounts).toLocaleString()} accounts`);
  if (item.permutation) parts.push(item.permutation);
  if (typeof item.phishingScore === "number") parts.push(`phishing score ${item.phishingScore}`);
  if (item.hasDns) parts.push("DNS observed");
  if (item.hasMailData) parts.push("mail service signals");
  if (item.hasPasswords) parts.push("password data");
  if (item.operatingSystem) parts.push(item.operatingSystem);
  if (item.computerName) parts.push(item.computerName);
  if (item.ip) parts.push(item.ip);
  if (item.state && !item.kind) parts.push(item.state);
  return parts.filter(Boolean).join(" · ");
}
function dataClassChip(value) {
  const text = String(value);
  const sensitive = /pass|credit|security|token|pin|bank|card|phone|address|birth|dob|government|passport|ssn|social security|drivers|licen[cs]e|ip address/i.test(text);
  return node("span", `data-chip${sensitive ? " sensitive" : ""}`, text);
}
function breachDetails(item, findingSource) {
  const details = node("details", "breach-row");
  const summary = node("summary", "breach-summary");
  summary.append(node("span", "item-title", itemLabel(item)));
  const meta = itemMeta(item);
  if (meta) summary.append(node("span", "item-meta", meta));
  details.append(summary);
  const body = node("div", "breach-body");
  if (Array.isArray(item.dataClasses) && item.dataClasses.length) {
    body.append(node("div", "data-label", "Exposed data types"));
    const chips = node("div", "data-classes");
    for (const value of item.dataClasses) chips.append(dataClassChip(value));
    body.append(chips);
  } else {
    body.append(node("p", "data-note", "Per-source data types were not available for this record."));
  }
  const source = item.dataClassesSource || (findingSource === "hibp" ? "hibp" : null);
  if (source === "hibp-catalogue") {
    body.append(node("p", "data-note", "Inferred from the public HIBP breach catalogue by matching the source name; LeakCheck's public API does not return per-site fields."));
    if (item.matchedBreach?.name) {
      const line = node("p", "data-note");
      line.append(document.createTextNode("HIBP catalogue match: " + item.matchedBreach.name + (item.matchedBreach.verified ? " (verified breach)" : "")));
      body.append(line);
    }
  } else if (source === "hibp") {
    body.append(node("p", "data-note", "Data types reported by HIBP for this breach; not confirmation that every leaked row contained each field."));
  }
  const linkUrl = item.url || item.matchedBreach?.url;
  if (linkUrl) body.append(externalLink(linkUrl, "Breach details", "public-link"));
  details.append(body);
  return details;
}
function renderItem(item, findingSource, forceBreach = false) {
  if (typeof item === "string") return node("li", null, item);
  const breachLike = forceBreach || Object.prototype.hasOwnProperty.call(item, "dataClasses") || Boolean(item.dataClassesSource);
  if (breachLike) {
    const li = node("li", "breach-item");
    li.append(breachDetails(item, findingSource));
    return li;
  }
  const li = node("li");
  const title = item.url ? externalLink(item.url, itemLabel(item), "item-title") : node("span", "item-title", itemLabel(item));
  li.append(title);
  if (item.originUrl && item.originUrl !== item.url) li.append(externalLink(item.originUrl, item.originUrl, "item-meta"));
  const meta = itemMeta(item);
  if (meta) li.append(node("span", "item-meta", meta));
  return li;
}
function itemList(items, findingSource = null, visibleLimit = Infinity, forceBreach = false) {
  const list = node("ul", "items");
  for (const item of items.slice(0, visibleLimit)) list.append(renderItem(item, findingSource, forceBreach));
  return list;
}
function findingCard(item) {
  const card = node("article", `finding ${item.severity || "info"}`);
  card.dataset.findingId = item.id || "";
  card.tabIndex = -1;
  const head = node("div", "finding-head");
  head.append(node("h3", "finding-title", item.title), node("span", `pill ${item.severity || "info"}`, item.severity || "info"));
  card.append(head);
  const meta = node("div", "finding-meta");
  meta.append(node("span", "pill", CATEGORY[item.type] || item.type), node("span", "pill", `${item.confidence || "unrated"} confidence`), node("span", "pill", item.source));
  if (item.target) meta.append(node("span", "pill", item.target));
  card.append(meta);
  if (item.exposure) {
    const exposure = node("div", "finding-exposure");
    exposure.append(node("span", "exposure-label", AUDIENCE[item.exposure.audience] || AUDIENCE.unknown));
    exposure.append(node("span", "exposure-route", DISCOVERY[item.exposure.discoverability] || DISCOVERY.unknown));
    const tags = item.exposure.dataExposed || [];
    if (tags.length) exposure.append(node("span", "exposure-data", `Reveals: ${tags.map((tag) => DATA_LABEL[tag] || tag.replaceAll("_", " ")).join(", ")}`));
    else exposure.append(node("span", "exposure-data", "Exposed data was not classified in this report version."));
    card.append(exposure);
  }
  if (item.detail) card.append(node("p", "finding-detail", item.detail));
  if (item.url) {
    const linkLine = node("p", "finding-detail");
    linkLine.append(externalLink(item.url, item.url));
    card.append(linkLine);
  }
  if (item.items?.length) {
    const limit = 3;
    const forceBreach = item.type === "known_breach";
    const list = itemList(item.items, item.source, limit, forceBreach);
    card.append(list);
    if (item.items.length > limit) {
      const more = node("button", "load-more", `Show all ${item.items.length} records`);
      more.type = "button";
      more.setAttribute("aria-expanded", "false");
      let expanded = false;
      more.addEventListener("click", () => {
        expanded = !expanded;
        if (expanded) {
          for (const record of item.items.slice(limit)) list.append(renderItem(record, item.source, forceBreach));
          more.textContent = "Show fewer";
        } else {
          while (list.children.length > limit) list.lastElementChild.remove();
          more.textContent = `Show all ${item.items.length} records`;
        }
        more.setAttribute("aria-expanded", String(expanded));
      });
      card.append(more);
    }
  }
  const evidence = item.evidence || {};
  const evidenceParts = [evidence.state || "structured_source"];
  if (evidence.observedAt) evidenceParts.push(`observed ${evidence.observedAt}`);
  if (evidence.queries?.length) evidenceParts.push(`matched: ${evidence.queries.join(", ")}`);
  if (item.duplicateSources?.length) evidenceParts.push(`also reported by ${item.duplicateSources.join(", ")}`);
  card.append(node("p", "evidence", evidenceParts.join(" · ")));
  return card;
}
function renderFindings() {
  empty(ui.findings);
  const findings = currentFindings();
  const filtered = Boolean(state.filters.audience || state.filters.target);
  ui.findingFilterNote.textContent = filtered ? `· filtered to ${findings.length} of ${baseFindings().length}` : "";
  if (!findings.length) {
    ui.findings.append(node("div", "empty", filtered && baseFindings().length
      ? "No supporting findings match the selected matrix filters."
      : state.running ? "No evidence yet. Sources are still running." : "No findings were returned by the completed sources. Review unavailable and unconfigured checks below."));
    return;
  }
  for (const item of findings) ui.findings.append(findingCard(item));
}

/* ── What a stranger can see ───────────────────────────────────────────── */

function avatarUrl(avatar) {
  if (!avatar) return null;
  if (avatar.provider === "gravatar" && /^[a-f0-9]{32}$/i.test(avatar.hash || "")) {
    return `/api/avatar?provider=gravatar&hash=${encodeURIComponent(avatar.hash.toLowerCase())}`;
  }
  if (avatar.provider === "github" && /^[a-z0-9-]+$/i.test(avatar.login || "")) {
    return `/api/avatar?provider=github&login=${encodeURIComponent(avatar.login)}`;
  }
  return null;
}
function renderPublicCard(profile) {
  const card = node("article", "public-card");
  const src = avatarUrl(profile.avatar);
  if (src) {
    const img = document.createElement("img");
    img.className = "public-avatar";
    img.src = src;
    img.alt = "";
    img.width = 72; img.height = 72;
    img.loading = "lazy";
    img.referrerPolicy = "no-referrer";
    img.addEventListener("error", () => img.remove());
    card.append(img);
  }
  const body = node("div", "public-body");
  const head = node("div", "public-head");
  head.append(node("h3", "public-name", profile.title || profile.label || "Public profile"));
  head.append(node("span", "pill", profile.label || profile.source));
  if (profile.target) head.append(node("span", "pill", profile.target));
  body.append(head);
  if (Array.isArray(profile.fields) && profile.fields.length) {
    const dl = node("dl", "public-fields");
    for (const field of profile.fields) {
      if (!field?.value) continue;
      dl.append(node("dt", null, field.label || "Field"), node("dd", null, field.value));
    }
    body.append(dl);
  }
  if (Array.isArray(profile.links) && profile.links.length) {
    const wrap = node("div", "public-links");
    for (const link of profile.links) {
      const anchor = externalLink(link.url, link.name || link.url, "public-link");
      if (anchor.tagName === "A") wrap.append(anchor);
    }
    if (wrap.childNodes.length) body.append(wrap);
  }
  if (Array.isArray(profile.accounts) && profile.accounts.length) {
    const wrap = node("div", "public-accounts");
    wrap.append(node("span", "public-label", "Declared accounts"));
    for (const account of profile.accounts) {
      const anchor = externalLink(account.url, account.name || account.url, "public-link");
      if (anchor.tagName === "A") wrap.append(anchor);
      else wrap.append(node("span", "public-link", account.name || ""));
    }
    body.append(wrap);
  }
  if (profile.profileUrl) {
    const line = node("p", "public-source");
    line.append(externalLink(profile.profileUrl, "View public profile", "public-link"));
    body.append(line);
  }
  card.append(body);
  return card;
}
function renderPublicProfile(publicProfile) {
  empty(ui.publicProfiles); empty(ui.publicLimits);
  if (!publicProfile) {
    ui.publicSection.classList.add("hidden");
    ui.publicCount.textContent = "";
    return;
  }
  ui.publicSection.classList.remove("hidden");
  const profiles = publicProfile.profiles || [];
  ui.publicCount.textContent = `${profiles.length} public profile${profiles.length === 1 ? "" : "s"} found`;
  if (profiles.length) {
    for (const profile of profiles) ui.publicProfiles.append(renderPublicCard(profile));
  } else {
    ui.publicProfiles.append(node("div", "empty", "No public profile artefacts were found in Gravatar, OpenPGP, or GitHub-derived profiles."));
  }
  for (const check of publicProfile.manualChecks || []) {
    const line = node("p", "public-manual");
    line.append(node("span", null, `${check.label}: `));
    line.append(externalLink(check.url, check.url, "public-link"));
    if (check.note) line.append(node("span", null, ` — ${check.note}`));
    ui.publicLimits.append(line);
  }
  if (publicProfile.note) ui.publicLimits.append(node("p", "public-note", publicProfile.note));
  for (const limit of publicProfile.limits || []) ui.publicLimits.append(node("p", "public-note", limit));
}

/* ── Exposure, coverage, address context, and identity trails ────────────── */

function audienceOrder(value) {
  return ["public_web", "corpus_subscriber", "address_holder", "self_only", "unknown"].indexOf(value);
}
function fillSelect(select, values, labelFor) {
  while (select.options.length > 1) select.lastElementChild.remove();
  for (const value of values) {
    const option = node("option", null, labelFor(value));
    option.value = value;
    select.append(option);
  }
}
function revealFinding(id) {
  const card = [...document.querySelectorAll(".finding")].find((element) => element.dataset.findingId === id);
  if (!card) return;
  card.scrollIntoView({ behavior: "smooth", block: "center" });
  card.focus({ preventScroll: true });
}
function renderExposureMatrix() {
  empty(ui.matrixBody);
  const summary = state.report?.exposureSummary;
  if (!summary) return;
  const rows = (summary.matrix || []).filter((row) => {
    if (row.outcome !== "evidence" && !state.filters.negatives) return false;
    if (state.filters.audience && row.audience !== state.filters.audience) return false;
    if (state.filters.target && row.target !== state.filters.target) return false;
    return true;
  });
  for (const row of rows) {
    const tr = node("tr", row.outcome === "evidence" ? "matrix-evidence" : "matrix-negative");
    const what = node("td");
    what.append(node("strong", "matrix-category", row.findingTitle || row.categoryLabel));
    for (const value of row.what || []) what.append(node("span", "data-chip", value));
    if (row.target) what.append(node("span", "matrix-target", row.target));
    if (row.explanation) what.append(node("span", "matrix-explanation", row.explanation));
    tr.append(what);
    const who = node("td");
    who.append(node("span", "matrix-audience-label", row.audienceLabel || AUDIENCE[row.audience] || AUDIENCE.unknown));
    who.append(node("span", "matrix-subtext", row.visibilityLabel || row.visibility));
    tr.append(who);
    const how = node("td", null, row.discoveryLabel || DISCOVERY[row.discoverability] || DISCOVERY.unknown);
    tr.append(how);
    const evidence = node("td");
    evidence.append(node("span", "matrix-source", row.sourceLabel || row.source));
    evidence.append(node("span", `pill ${row.severity === "clear" ? "" : row.severity}`,
      row.outcome === "evidence" ? `${row.confidence} confidence · ${row.evidenceState}` : "Completed, bounded negative"));
    tr.append(evidence);
    if (row.findingIds?.length) {
      tr.tabIndex = 0;
      tr.setAttribute("role", "button");
      tr.setAttribute("aria-label", `Inspect supporting finding: ${row.findingTitle}`);
      const reveal = () => revealFinding(row.findingIds[0]);
      tr.addEventListener("click", reveal);
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); reveal(); }
      });
    }
    ui.matrixBody.append(tr);
  }
  if (!rows.length) {
    const tr = node("tr");
    const td = node("td", "empty", "No matrix rows match these filters. Completed negatives can be included with the checkbox above.");
    td.colSpan = 4;
    tr.append(td);
    ui.matrixBody.append(tr);
  }
}
function renderTargetComparisons(comparisons) {
  empty(ui.targetComparisons);
  if (!comparisons || comparisons.length < 2) return;
  for (const comparison of comparisons) {
    const card = node("article", `target-comparison${comparison.mostFindings ? " most" : ""}`);
    card.append(node("strong", null, comparison.target));
    card.append(node("span", null, `${comparison.findings} finding(s) · ${comparison.high} high · ${comparison.publicProfiles} public profile(s)`));
    card.append(node("small", null, `${comparison.confirmedNegativeSources} completed negative sources · ${comparison.incompleteSources} incomplete${comparison.mostFindings ? " · most findings in this report" : ""}`));
    ui.targetComparisons.append(card);
  }
  ui.targetComparisons.append(node("p", "public-note", "Alias result counts are a comparison within this report, not proof that a lower-count alias is safer or unused."));
}
function renderExposure(summary) {
  empty(ui.verdict); empty(ui.matrixBody);
  if (!summary) { ui.exposureSection.classList.add("hidden"); return; }
  ui.exposureSection.classList.remove("hidden");
  ui.verdict.append(node("strong", null, state.report.loadedFromSchemaVersion ? "Compatibility view of an older report" : "Plain-language exposure summary"));
  ui.verdict.append(node("p", null, summary.verdict));
  if (state.report.loadedFromSchemaVersion) {
    ui.verdict.append(node("p", "legacy-note", `Loaded schema v${state.report.loadedFromSchemaVersion}. Findings without exposure metadata are explicitly unclassified; rerun the audit to populate the full model.`));
  }
  const evidence = (summary.matrix || []).filter((row) => row.outcome === "evidence");
  ui.exposureCount.textContent = `${evidence.length} evidence row${evidence.length === 1 ? "" : "s"}`;
  const audiences = [...new Set((summary.matrix || []).map((row) => row.audience))].sort((a, b) => audienceOrder(a) - audienceOrder(b));
  fillSelect(ui.matrixAudience, audiences, (value) => AUDIENCE[value] || value);
  fillSelect(ui.matrixTarget, [...new Set((summary.matrix || []).map((row) => row.target).filter(Boolean))], (value) => value);
  ui.matrixAudience.value = state.filters.audience;
  ui.matrixTarget.value = state.filters.target;
  ui.matrixNegatives.checked = state.filters.negatives;
  ui.exposureNote.textContent = summary.note || "Exposure rows describe returned evidence, not identity proof.";
  renderTargetComparisons(summary.targetComparisons || state.report.targetComparisons);
  renderExposureMatrix();
}
function onMatrixFilter() {
  state.filters.audience = ui.matrixAudience.value;
  state.filters.target = ui.matrixTarget.value;
  state.filters.negatives = ui.matrixNegatives.checked;
  renderExposureMatrix();
  renderFindings();
}
for (const control of [ui.matrixAudience, ui.matrixTarget, ui.matrixNegatives]) control.addEventListener("change", onMatrixFilter);

function coverageGroup(title, description, entries, className) {
  const group = node("section", `coverage-group ${className || ""}`);
  group.append(node("h3", null, `${title} · ${entries.length}`));
  group.append(node("p", "section-help", description));
  if (!entries.length) { group.append(node("p", "public-note", "None in this report.")); return group; }
  for (const entry of entries) {
    const detail = node("details", "coverage-entry");
    detail.append(node("summary", null, `${entry.label}${entry.target ? ` — ${entry.target}` : ""}`));
    detail.append(node("p", null, entry.whatChecks));
    if (entry.meaning) detail.append(node("p", null, entry.meaning));
    if (entry.enable) detail.append(node("p", "coverage-action", entry.enable));
    if (entry.error) detail.append(node("p", "coverage-error", entry.error));
    group.append(detail);
  }
  return group;
}
function renderCoverage(coverage) {
  empty(ui.coverageGroups); empty(ui.coverageLimits);
  if (!coverage) { ui.coverageSection.classList.add("hidden"); return; }
  ui.coverageSection.classList.remove("hidden");
  const groups = coverage.groups || {};
  const incomplete = groups.incomplete?.length || 0;
  const notConfigured = groups.notConfigured?.length || 0;
  ui.coverageCount.textContent = `${incomplete + notConfigured} limitation${incomplete + notConfigured === 1 ? "" : "s"} requiring attention`;
  ui.coverageGroups.append(
    coverageGroup("Evidence returned", "A hit has the source-specific meaning explained in each entry.", groups.evidence || [], "coverage-evidence"),
    coverageGroup("Completed negative sources", "Negative only within the named source, completed request, and bounded search scope.", groups.confirmedNegative || [], "coverage-negative"),
    coverageGroup("Unavailable or incomplete", "These sources could not establish a reliable result. Nothing here counts as negative.", groups.incomplete || [], "coverage-incomplete"),
    coverageGroup("Not configured", "Optional checks that can be enabled. They did not produce a result in this run.", groups.notConfigured || [], "coverage-unconfigured"),
  );
  ui.coverageLimits.append(node("h3", null, "Intentionally not checked"));
  for (const item of coverage.notChecked || []) {
    const limit = node("details", "coverage-entry");
    limit.append(node("summary", null, `${item.label} · ${AUDIENCE[item.audience] || AUDIENCE.unknown}`));
    limit.append(node("p", null, item.reason));
    if (item.url) {
      const line = node("p");
      line.append(externalLink(item.url, "Open the manual self-review page", "public-link"));
      limit.append(line);
    }
    ui.coverageLimits.append(limit);
  }
  if (coverage.note) ui.coverageLimits.append(node("p", "public-note", coverage.note));
}

function renderAliasSuggestions(profiles) {
  empty(ui.aliasSuggestions);
  const primary = String(ui.email.value || "").trim().toLowerCase();
  const suggestions = [];
  const seen = new Set([primary, ...ui.aliases.value.split(",").map((value) => value.trim().toLowerCase()).filter(Boolean)]);
  for (const profile of profiles || []) {
    for (const suggestion of profile.aliasSuggestions || []) {
      if (seen.has(suggestion.address)) continue;
      seen.add(suggestion.address);
      suggestions.push(suggestion);
    }
  }
  if (!suggestions.length) { ui.aliasSuggestions.classList.add("hidden"); return; }
  ui.aliasSuggestions.classList.remove("hidden");
  ui.aliasSuggestions.append(node("strong", null, "Suggested aliases — select before running a new audit"));
  for (const suggestion of suggestions) {
    const row = node("div", "alias-suggestion");
    const copy = node("span");
    copy.append(node("code", null, suggestion.address), document.createTextNode(` — ${suggestion.reason}`));
    const use = node("button", "secondary", "Use alias");
    use.type = "button";
    use.addEventListener("click", () => {
      const aliases = ui.aliases.value.split(",").map((value) => value.trim().toLowerCase()).filter(Boolean);
      if (aliases.includes(suggestion.address)) { use.textContent = "Added"; use.disabled = true; return; }
      if (aliases.length >= 3) { setError("Use at most three aliases. Remove one before adding this suggestion."); return; }
      aliases.push(suggestion.address);
      ui.aliases.value = aliases.join(", ");
      use.textContent = "Added"; use.disabled = true;
      $(".error-box")?.remove();
    });
    row.append(copy, use);
    ui.aliasSuggestions.append(row);
  }
}
function renderAddress(addressProfiles) {
  empty(ui.addressProfiles);
  if (!addressProfiles?.length) { ui.addressSection.classList.add("hidden"); renderAliasSuggestions([]); return; }
  ui.addressSection.classList.remove("hidden");
  ui.addressCount.textContent = `${addressProfiles.length} address profile${addressProfiles.length === 1 ? "" : "s"}`;
  for (const profile of addressProfiles) {
    const card = node("article", "address-card");
    const heading = node("div", "public-head");
    heading.append(node("h3", "public-name", profile.target), node("span", "pill", profile.kind.replaceAll("_", " ")));
    card.append(heading);
    const fields = node("dl", "public-fields");
    const add = (label, value) => { if (value) { fields.append(node("dt", null, label), node("dd", null, value)); } };
    add("Mailbox", profile.provider?.label || "Custom or unrecognised provider");
    add("Operator", profile.provider?.operator || profile.mailRouting?.operator);
    add("Domain", profile.domain);
    add("Type clue", profile.addressType.replaceAll("_", " "));
    add("Canonical", profile.normalization?.canonicalAddress);
    card.append(fields);
    const reveals = node("ul", "address-reveals");
    for (const text of profile.reveals || []) reveals.append(node("li", null, text));
    card.append(reveals);
    if (profile.mailRouting) {
      const routing = node("div", "mail-routing");
      const labels = { completed: "DNS lookup completed", unavailable: "DNS unavailable — not a negative", not_needed: "Provider already known", not_checked: "MX lookup disabled", };
      routing.append(node("strong", null, labels[profile.mailRouting.state] || "Mail routing"));
      routing.append(node("p", null, profile.mailRouting.note));
      for (const record of profile.mailRouting.records || []) routing.append(node("code", "mx-record", `${record.exchange} · priority ${record.priority}`));
      if (profile.mailRouting.error) routing.append(node("p", "coverage-error", profile.mailRouting.error));
      card.append(routing);
    }
    for (const check of profile.manualChecks || []) {
      const line = node("p", "public-manual");
      line.append(externalLink(check.url, check.label, "public-link"), document.createTextNode(` — ${check.note}`));
      card.append(line);
    }
    ui.addressProfiles.append(card);
  }
  renderAliasSuggestions(addressProfiles);
}

function renderIdentity(identity) {
  empty(ui.identityTrails);
  if (!identity) { ui.identitySection.classList.add("hidden"); return; }
  ui.identitySection.classList.remove("hidden");
  const paths = identity.paths || [];
  ui.identityCount.textContent = `${paths.length} exact artefact path${paths.length === 1 ? "" : "s"}`;
  if (!paths.length) {
    ui.identityTrails.append(node("div", "empty", "No exact public-artefact trail was recorded. This is not proof that no trail exists."));
    return;
  }
  for (const path of paths) {
    const card = node("article", "identity-trail");
    card.append(node("span", "public-label", path.target || "Audited address"));
    const steps = node("ol", "trail-steps");
    for (const step of path.steps || []) {
      const li = node("li");
      const label = step.url ? externalLink(step.url, step.label, "public-link") : node("strong", null, step.label);
      li.append(label, node("span", "trail-kind", step.kind || "artefact"));
      if (step.facts?.length) {
        const facts = node("dl", "trail-facts");
        for (const fact of step.facts) facts.append(node("dt", null, fact.label), node("dd", null, fact.value));
        li.append(facts);
      }
      if (step.basis) li.append(node("small", null, `${step.basis} · ${step.confidence || "high"} link confidence`));
      steps.append(li);
    }
    card.append(steps);
    ui.identityTrails.append(card);
  }
  if (identity.note) ui.identityTrails.append(node("p", "public-note", identity.note));
}

/* ── Reports and manual searches ───────────────────────────────────────── */

function renderManual(searches) {
  empty(ui.manualLinks);
  if (!searches?.length) { ui.manualSection.classList.add("hidden"); return; }
  const groups = new Map();
  for (const search of searches) {
    const audience = search.audience || "public_web";
    if (!groups.has(audience)) groups.set(audience, []);
    groups.get(audience).push(search);
  }
  for (const [audience, items] of groups) {
    const group = node("section", "manual-group");
    group.append(node("h3", null, AUDIENCE[audience] || AUDIENCE.unknown));
    const links = node("div", "manual-group-links");
    for (const search of items) {
      const link = externalLink(search.url, "", null);
      link.append(node("span", null, search.label), document.createTextNode(search.target));
      link.title = search.query;
      links.append(link);
    }
    group.append(links);
    ui.manualLinks.append(group);
  }
  ui.manualSection.classList.remove("hidden");
}
function renderActions(actions) {
  empty(ui.actions);
  if (!actions?.length) { ui.actionsSection.classList.add("hidden"); return; }
  for (const action of actions) ui.actions.append(node("li", null, action));
  ui.actionsSection.classList.remove("hidden");
}
function adaptLiveReport() {
  if (state.report) return state.report;
  return {
    email: ui.email.value.trim(),
    options: { verifyWeb: ui.verify.checked, webDepth: ui.depth.value, mxLookup: ui.mx.checked },
    targets: [...new Set(state.sources.map((source) => source.target).filter(Boolean))],
    sources: state.sources.filter((s) => s.status !== "running"),
    findings: baseFindings(),
  };
}
function saveBlob(body, name, type = "application/json") {
  const blob = new Blob([body], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url; anchor.download = name;
  document.body.append(anchor); anchor.click(); anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function reportStem(report) {
  return String(report.email || "partial").replace(/[^a-z0-9]/gi, "_");
}
function downloadJson() {
  const report = state.report || adaptLiveReport();
  if (!report.findings) return;
  saveBlob(JSON.stringify(report, null, 2), state.currentName || `email-audit-${reportStem(report)}.json`);
}
async function downloadRedactedJson() {
  const report = state.report || adaptLiveReport();
  if (!report.findings) return;
  ui.downloadRedacted.disabled = true;
  $(".error-box")?.remove();
  try {
    const response = await fetch("/api/redact", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(report),
    });
    if (!response.ok) throw new Error((await response.json()).error || `HTTP ${response.status}`);
    const stamp = new Date().toISOString().slice(0, 19).replaceAll(":", "-");
    saveBlob(JSON.stringify(await response.json(), null, 2), `shareable-email-audit-${stamp}.json`);
  } catch (error) {
    setError(`Could not create redacted report: ${error.message}`);
  } finally {
    ui.downloadRedacted.disabled = false;
  }
}
function displayReport(report, name = null) {
  stopStream();
  state.report = report; state.sources = report.sources || []; state.expected = state.sources.length;
  state.currentName = name;
  if (name) {
    ui.email.value = report.email || ui.email.value;
    ui.aliases.value = (report.targets || []).filter((target) => target !== report.email).join(", ");
    ui.depth.value = report.options?.webDepth === "thorough" ? "thorough" : "standard";
    ui.verify.checked = report.options?.verifyWeb !== false;
    ui.mx.checked = report.options?.mxLookup !== false;
  }
  renderProgress();
  renderExposure(report.exposureSummary);
  renderIdentity(report.identity);
  renderAddress(report.addressProfiles);
  renderPublicProfile(report.publicProfile);
  renderFindings();
  renderCoverage(report.coverage);
  renderManual(report.manualSearches); renderActions(report.recommendations);
  ui.downloadActions.classList.remove("hidden");
}
async function loadSavedList(preselect) {
  const current = preselect || state.currentName || ui.saved.value;
  try {
    const response = await fetch("/api/reports", { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    empty(ui.saved); const first = node("option", null, "Load a previous report…"); first.value = ""; ui.saved.append(first);
    for (const report of data.reports || []) {
      const when = report.finishedAt ? report.finishedAt.slice(0, 16).replace("T", " ") : "unknown date";
      const option = node("option", null, `${report.email || report.name} · ${when} · ${report.summary?.findings ?? "?"} findings`);
      option.value = report.name; ui.saved.append(option);
    }
    if (current) ui.saved.value = current;
  } catch {
    empty(ui.saved); ui.saved.append(node("option", null, "Saved reports unavailable"));
  }
}
ui.saved.addEventListener("change", async () => {
  const name = ui.saved.value;
  if (!name) return;
  clearOutput(); ui.meta.textContent = `Loading ${name}…`;
  try {
    const response = await fetch(`/api/report?name=${encodeURIComponent(name)}`, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    displayReport(await response.json(), name);
    ui.meta.textContent = "Saved report loaded from reports/.";
  } catch (error) { setError(`Could not load report: ${error.message}`); ui.meta.textContent = ""; }
});
ui.download.addEventListener("click", downloadJson);
ui.downloadRedacted.addEventListener("click", downloadRedactedJson);
ui.refresh.addEventListener("click", () => loadSavedList());

/* ── Live audit stream ─────────────────────────────────────────────────── */

ui.form.addEventListener("submit", (event) => {
  event.preventDefault();
  const email = ui.email.value.trim();
  if (!email || !ui.form.reportValidity()) return;
  clearOutput();
  state.running = true; ui.run.disabled = true; ui.saved.value = "";
  state.started = performance.now();
  ui.meta.textContent = "Starting audit…";
  const params = new URLSearchParams({ email, depth: ui.depth.value, verify: ui.verify.checked ? "1" : "0", mx: ui.mx.checked ? "1" : "0" });
  if (ui.aliases.value.trim()) params.set("aliases", ui.aliases.value.trim());
  if (ui.save.checked) params.set("save", "1");
  let eventSource;
  try { eventSource = new EventSource(`/api/audit?${params}`); }
  catch { setError("Could not open the local audit stream."); stopStream(); return; }
  state.es = eventSource;
  state.timer = setInterval(() => {
    if (state.running) ui.meta.textContent = `Auditing ${email} · ${((performance.now() - state.started) / 1000).toFixed(1)}s · ${state.sources.filter((s) => s.status !== "running").length}/${state.expected || "?"} sources complete`;
  }, 200);
  eventSource.addEventListener("step", (message) => {
    let data;
    try { data = JSON.parse(message.data); } catch { return; }
    if (data.type === "start") {
      state.expected = data.sourceCount;
      renderManual(data.manualSearches);
      return;
    }
    if (data.type === "source_start") {
      const item = { source: data.source, label: data.label, target: data.target, status: "running", findings: [] };
      if (!state.sources.some((s) => sourceKey(s) === sourceKey(item) && s.status === "running")) state.sources.push(item);
      renderProgress(); renderFindings();
      return;
    }
    if (data.type === "source") {
      const result = data.result;
      const index = state.sources.findIndex((s) => sourceKey(s) === sourceKey(result) && s.status === "running");
      if (index >= 0) state.sources[index] = result; else state.sources.push(result);
      renderProgress(); renderFindings();
      return;
    }
    if (data.type === "done") {
      const name = data.savedAs || null;
      displayReport(data.report, name);
      ui.meta.textContent = `Completed in ${(data.report.elapsedMs / 1000).toFixed(1)}s${name ? ` · saved reports/${name}` : data.saveError ? ` · save failed: ${data.saveError}` : " · JSON was not saved to disk"}`;
      if (name) loadSavedList(name);
      return;
    }
    if (data.type === "error") {
      stopStream(); state.sources = state.sources.filter((s) => s.status !== "running");
      renderProgress(); renderFindings(); setError(data.message || "The audit failed."); ui.meta.textContent = "";
    }
  });
  eventSource.onerror = () => {
    if (!state.es || state.es !== eventSource) return;
    stopStream();
    state.sources = state.sources.filter((s) => s.status !== "running");
    renderProgress(); renderFindings();
    setError("The audit stream disconnected before completion. Is server.mjs still running?");
    ui.meta.textContent = "";
  };
});

async function boot() {
  clearOutput();
  await Promise.all([
    loadSavedList(),
    fetch("/api/config", { cache: "no-store" }).then(async (response) => {
      if (!response.ok) throw new Error("Configuration unavailable");
      const { integrations, connectors = [] } = await response.json();
      empty(ui.integrations);
      const optional = connectors.filter((item) => !item.keyless && !["web_search", "brave_search", "google_search"].includes(item.source));
      const badges = [
        [true, "Keyless evidence sources"],
        [integrations.publicSearch, integrations.publicSearch ? "Automated web discovery" : "Web discovery: manual only"],
        ...optional.map((item) => [item.ready, `${item.label}${item.ready ? " enabled" : ": optional key"}`]),
        [integrations.githubToken, integrations.githubToken ? "GitHub authenticated" : "GitHub unauthenticated"],
      ];
      for (const [ready, label] of badges) ui.integrations.append(node("span", `integration${ready ? " ready" : ""}`, label));
    }).catch((error) => { ui.integrations.textContent = error.message; }),
  ]);
}
boot();
