import { canonicalUrl, findingId } from "./core.mjs";

function artefactUrl(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    return canonicalUrl(url.toString());
  } catch { return null; }
}

function linkKind(link, url) {
  const text = `${link?.name || ""} ${url}`.toLowerCase();
  if (/openpgp|keyserver|keys\.openpgp|0x[a-f0-9]/i.test(text)) return "public key";
  if (/github\.com|gitlab\.com|bitbucket\.org/.test(text)) return "development profile";
  if (/twitter|x\.com|linkedin|keybase|mastodon|social/.test(text)) return "declared social account";
  if (/website|site|blog/.test(text)) return "declared website";
  return "declared public account or link";
}

/**
 * Correlate only exact artefacts returned by providers. There is deliberately
 * no name-similarity, avatar-similarity, or shared-domain identity heuristic.
 */
export function buildIdentityGraph(targets = [], sources = []) {
  const nodes = new Map();
  const edges = new Map();
  const addNode = (node) => {
    if (!nodes.has(node.id)) nodes.set(node.id, { ...node, facts: node.facts || [], sources: node.sources || [] });
    const existing = nodes.get(node.id);
    const facts = new Map([...existing.facts, ...(node.facts || [])].map((fact) => [`${fact.label}\0${fact.value}`, fact]));
    existing.facts = [...facts.values()].slice(0, 20);
    existing.sources = [...new Set([...existing.sources, ...(node.sources || [])])];
    if (!existing.url && node.url) existing.url = node.url;
    return existing;
  };
  const addEdge = (from, to, basis, confidence = "high") => {
    if (from === to || confidence !== "high") return;
    const id = findingId([from, to, basis, confidence].join("\0"));
    if (!edges.has(id)) edges.set(id, { id, from, to, basis, confidence });
  };
  const addLink = (profileId, link, source, basis) => {
    const url = artefactUrl(link?.url || link?.value);
    if (!url) return null;
    let label = link?.name || link?.title || link?.type || url;
    if (["Website", "Link", "link"].includes(label)) {
      try { label = new URL(url).hostname; } catch { /* retain label */ }
    }
    const id = `url:${url}`;
    addNode({ id, label: String(label).slice(0, 240), kind: linkKind(link, url), url, sources: [source] });
    addEdge(profileId, id, basis || "Link explicitly declared on the returned public profile.");
    return id;
  };

  for (const source of sources) {
    const sourceProfiles = [...(source.profile ? [source.profile] : []), ...(Array.isArray(source.profiles) ? source.profiles : [])];
    for (const profile of sourceProfiles) {
      if (!targets.includes(profile.target)) continue;
      const url = artefactUrl(profile.profileUrl);
      const fallback = [profile.source, profile.target, profile.title || profile.label].join("|");
      const id = url ? `url:${url}` : `profile:${findingId(fallback)}`;
      const fields = (profile.fields || []).filter((field) => field?.label && field?.value)
        .map((field) => ({ label: String(field.label).slice(0, 80), value: String(field.value).slice(0, 240) }));
      addNode({
        id, label: String(profile.title || profile.label || profile.source).slice(0, 240),
        kind: `${profile.label || profile.source} public profile`, ...(url ? { url } : {}), facts: fields, sources: [profile.source],
      });
      const addressId = `address:${profile.target}`;
      addNode({ id: addressId, label: profile.target, kind: "audited address", sources: [] });
      addEdge(addressId, id, `Exact-address evidence from ${profile.label || profile.source} returned this public artefact.`);
      for (const link of profile.links || []) {
        addLink(id, link, profile.source, `Link explicitly returned on the ${profile.label || profile.source} public artefact.`);
      }
      for (const account of profile.accounts || []) {
        addLink(id, account, profile.source, `Account explicitly declared on the ${profile.label || profile.source} public profile.`);
      }
    }
  }

  const adjacency = new Map();
  for (const edge of edges.values()) {
    if (!adjacency.has(edge.from)) adjacency.set(edge.from, []);
    adjacency.get(edge.from).push(edge);
  }
  for (const list of adjacency.values()) list.sort((a, b) => String(nodes.get(a.to)?.label).localeCompare(String(nodes.get(b.to)?.label)));
  const paths = [];
  const pathKeys = new Set();
  for (const target of targets) {
    let targetPathCount = 0;
    const addressId = `address:${target}`;
    if (!adjacency.has(addressId)) continue;
    const visit = (nodeId, visited, steps) => {
      if (targetPathCount >= 40 || steps.length > 5) return;
      const outgoing = steps.length >= 5 ? [] : (adjacency.get(nodeId) || []).filter((edge) => !visited.has(edge.to));
      if (!outgoing.length && steps.length > 1) {
        const pathKey = `${target}\0${steps.map((step) => step.id).join("\0")}`;
        if (!pathKeys.has(pathKey)) {
          pathKeys.add(pathKey);
          paths.push({ id: findingId(pathKey), target, confidence: "high", steps });
          targetPathCount++;
        }
        return;
      }
      for (const edge of outgoing) {
        const node = nodes.get(edge.to);
        if (!node) continue;
        const step = {
          id: node.id, label: node.label, kind: node.kind, ...(node.url ? { url: node.url } : {}),
          basis: edge.basis, confidence: edge.confidence,
          ...(node.facts.length ? { facts: node.facts } : {}),
        };
        visit(node.id, new Set([...visited, node.id]), [...steps, step]);
      }
    };
    const address = nodes.get(addressId);
    visit(addressId, new Set([addressId]), [{ id: addressId, label: target, kind: address?.kind || "audited address" }]);
  }
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...edges.values()].sort((a, b) => a.id.localeCompare(b.id)),
    paths,
    note: "Automatic trails use only exact-address evidence and links explicitly returned on public artefacts. Names and domains are not used as identity guesses; a link still does not prove who controls an address or account.",
  };
}
