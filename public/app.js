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
  saved: $("#saved"), refresh: $("#refresh"),
};
const state = {
  es: null, timer: null, started: 0, running: false, expected: 0,
  sources: [], report: null, currentName: null,
};
const STATUS = {
  found: "Evidence found", not_found: "Not found", unavailable: "Unavailable",
  not_configured: "Not configured", running: "Checking",
};
const CATEGORY = {
  known_breach: "Known breach", infostealer_exposure: "Infostealer exposure",
  public_profile: "Public profile", public_commit: "Public development activity",
  public_document: "Indexed document", public_paste: "Public paste",
  public_mention: "Public mention",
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
  ui.publicSection.classList.add("hidden"); ui.publicCount.textContent = "";
  ui.meta.textContent = "";
  ui.progress.textContent = ""; ui.download.classList.add("hidden");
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

function currentFindings() {
  if (state.report) return state.report.findings || [];
  const unique = new Map();
  for (const source of state.sources) {
    if (source.status === "running") continue;
    for (const item of source.findings || []) {
      const key = item.url ? `${item.type}|${item.target}|${item.url}` : item.id;
      if (!unique.has(key)) unique.set(key, item);
    }
  }
  return [...unique.values()].sort((a, b) =>
    ({ high: 0, warn: 1, info: 2 }[a.severity] ?? 9) - ({ high: 0, warn: 1, info: 2 }[b.severity] ?? 9));
}
function counts() {
  const findings = currentFindings();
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
function itemList(items, start = 0, findingSource = null) {
  const list = node("ul", "items");
  for (const item of items.slice(start)) {
    if (typeof item === "string") {
      list.append(node("li", null, item));
      continue;
    }
    const breachLike = Object.prototype.hasOwnProperty.call(item, "dataClasses") || Boolean(item.dataClassesSource);
    if (breachLike) {
      const li = node("li", "breach-item");
      li.append(breachDetails(item, findingSource));
      list.append(li);
      continue;
    }
    const li = node("li");
    const title = item.url ? externalLink(item.url, itemLabel(item), "item-title") : node("span", "item-title", itemLabel(item));
    li.append(title);
    if (item.originUrl && item.originUrl !== item.url) li.append(externalLink(item.originUrl, item.originUrl, "item-meta"));
    const meta = itemMeta(item);
    if (meta) li.append(node("span", "item-meta", meta));
    list.append(li);
  }
  return list;
}
function findingCard(item) {
  const card = node("article", `finding ${item.severity || "info"}`);
  const head = node("div", "finding-head");
  head.append(node("h3", "finding-title", item.title), node("span", `pill ${item.severity || "info"}`, item.severity || "info"));
  card.append(head);
  const meta = node("div", "finding-meta");
  meta.append(node("span", "pill", CATEGORY[item.type] || item.type), node("span", "pill", `${item.confidence || "unrated"} confidence`), node("span", "pill", item.source));
  if (item.target) meta.append(node("span", "pill", item.target));
  card.append(meta);
  if (item.detail) card.append(node("p", "finding-detail", item.detail));
  if (item.url) {
    const linkLine = node("p", "finding-detail");
    linkLine.append(externalLink(item.url, item.url));
    card.append(linkLine);
  }
  if (item.items?.length) {
    card.append(itemList(item.items.slice(0, 5), 0, item.source));
    if (item.items.length > 5) {
      const more = node("details");
      more.append(node("summary", "load-more", `Show all ${item.items.length} records`));
      more.append(itemList(item.items, 0, item.source));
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
  if (!findings.length) {
    ui.findings.append(node("div", "empty", state.running ? "No evidence yet. Sources are still running." : "No findings were returned by the completed sources. Review unavailable and unconfigured checks below."));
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

/* ── Reports and manual searches ───────────────────────────────────────── */

function renderManual(searches) {
  empty(ui.manualLinks);
  if (!searches?.length) { ui.manualSection.classList.add("hidden"); return; }
  for (const search of searches) {
    const link = externalLink(search.url, "", null);
    link.append(node("span", null, search.label), document.createTextNode(search.target));
    link.title = search.query;
    ui.manualLinks.append(link);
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
  return { sources: state.sources.filter((s) => s.status !== "running"), findings: currentFindings() };
}
function downloadJson() {
  const report = state.report || adaptLiveReport();
  if (!report.findings) return;
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = state.currentName || `email-audit-${String(report.email || "partial").replace(/[^a-z0-9]/gi, "_")}.json`;
  document.body.append(anchor); anchor.click(); anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function displayReport(report, name = null) {
  stopStream();
  state.report = report; state.sources = report.sources || []; state.expected = state.sources.length;
  state.currentName = name;
  renderProgress(); renderFindings(); renderPublicProfile(report.publicProfile);
  renderManual(report.manualSearches); renderActions(report.recommendations);
  ui.download.classList.remove("hidden");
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
  const params = new URLSearchParams({ email, depth: ui.depth.value, verify: ui.verify.checked ? "1" : "0" });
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
      const { integrations } = await response.json();
      empty(ui.integrations);
      const badges = [
        [true, "Keyless breach sources"],
        [integrations.publicSearch, integrations.publicSearch ? "Automated web discovery" : "Web discovery: manual only"],
        [integrations.hibp, integrations.hibp ? "HIBP enabled" : "HIBP: optional key"],
        [integrations.githubToken, integrations.githubToken ? "GitHub authenticated" : "GitHub unauthenticated"],
      ];
      for (const [ready, label] of badges) ui.integrations.append(node("span", `integration${ready ? " ready" : ""}`, label));
    }).catch((error) => { ui.integrations.textContent = error.message; }),
  ]);
}
boot();
