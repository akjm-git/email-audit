import { containsExactEmail, finding, messageOf, sourceResult } from "../core.mjs";
import { request } from "../http.mjs";

function decodeHkp(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

export function parsePgpMachineResponse(text, email) {
  const identities = [];
  let currentKey = null;
  const keys = [];
  for (const line of text.split(/\r?\n/)) {
    const parts = line.split(":");
    if (parts[0] === "pub") {
      currentKey = {
        keyId: parts[1], algorithm: parts[2] || null, bits: parts[3] || null,
        created: parts[4] && Number(parts[4]) ? new Date(Number(parts[4]) * 1000).toISOString() : null,
        expires: parts[5] && Number(parts[5]) ? new Date(Number(parts[5]) * 1000).toISOString() : null,
        flags: parts[6] || null,
      };
      keys.push(currentKey);
    } else if (parts[0] === "uid") {
      const identity = decodeHkp(parts.slice(1).join(":").split(":")[0]);
      if (containsExactEmail(identity, email)) {
        identities.push({ keyId: currentKey?.keyId || null, identity });
      }
    }
  }
  return { keys, identities };
}

export async function auditOpenPGP(email, ctx) {
  const source = "openpgp";
  const label = "OpenPGP keyserver";
  try {
    const query = `https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=${encodeURIComponent(email)}`;
    const r = await request(query, ctx, { timeout: 15000, headers: { accept: "text/plain" } });
    if (r.status === 404) return sourceResult(source, label, email, "not_found");
    if (r.status !== 200) throw new Error(`Keyserver returned HTTP ${r.status}`);
    const { keys, identities } = parsePgpMachineResponse(r.text, email);
    if (!identities.length) return sourceResult(source, label, email, "not_found");
    const keyItems = keys.map((k) => ({
      name: k.keyId,
      created: k.created,
      expires: k.expires,
      flags: k.flags,
      url: `https://keys.openpgp.org/pks/lookup?op=get&options=mr&search=0x${encodeURIComponent(k.keyId)}`,
    }));
    const profile = {
      source, label, target: email,
      title: identities[0]?.identity || null,
      profileUrl: null,
      fields: identities.map((identity) => ({ label: "UID", value: identity.identity })),
      links: keyItems.map((key) => ({ name: key.name, url: key.url })),
    };
    return sourceResult(source, label, email, "found", [finding(
      source, email, "public_profile", "Public OpenPGP identity",
      `${identities.length} matching key identity${identities.length === 1 ? "" : "ies"}: ${identities.map((i) => i.identity).join("; ")}`,
      {
        items: keyItems,
        exposure: {
          audience: "public_web", visibility: "public_api", discoverability: "exact_address_search",
          dataExposed: ["email_address", "name", "key_metadata"], identityLinked: true,
          pivots: identities.flatMap((item) => {
            const key = keyItems.find((candidate) => candidate.name === item.keyId);
            return key ? [{ from: email, to: key.url, basis: "The public keyserver returned this key UID for the exact address.", confidence: "high" }] : [];
          }),
        },
      },
    )], { profile });
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    return sourceResult(source, label, email, "unavailable", [], { error: messageOf(error) });
  }
}
