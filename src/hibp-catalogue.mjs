import { HIBP_CATALOGUE_URL } from "./config.mjs";
import { request } from "./http.mjs";

// LeakCheck returns human source names such as "Cafepress.com" or
// "Collection 1"; the HIBP catalogue uses names like "CafePress" and
// "Collection1". Normalising both sides lets us infer the data classes that
// the breached site exposed without pretending LeakCheck supplied them.
const TLD_RE = /\.(?:com|net|org|io|co|me|tv|app|info|biz|us|uk|de|fr|ru|xyz|gg|dev|edu|gov|ca|au|nl|se|no|fi|eu|ai|to|cc|link|site|online|store|shop|tech|email|pro)$/i;

export function normalizeBreachName(value) {
  return String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/.*$/, "")
    .replace(TLD_RE, "")
    .replace(/[^a-z0-9]/g, "");
}

export function buildCatalogueIndex(catalogue) {
  const index = new Map();
  const ambiguous = new Set();
  const add = (raw, entry) => {
    const key = normalizeBreachName(raw);
    if (!key) return;
    if (index.has(key) && index.get(key) !== entry) {
      ambiguous.add(key);
      return;
    }
    index.set(key, entry);
  };
  for (const entry of catalogue || []) {
    if (!entry || typeof entry !== "object") continue;
    add(entry.Name, entry);
    add(entry.Title, entry);
    add(entry.Domain, entry);
  }
  for (const key of ambiguous) index.delete(key);
  return index;
}

export async function getHibpCatalogue(ctx) {
  if (!ctx) return null;
  if (!ctx.cataloguePromise) {
    ctx.cataloguePromise = (async () => {
      try {
        const r = await request(HIBP_CATALOGUE_URL, ctx, {
          timeout: 30000,
          headers: { accept: "application/json" },
        });
        return r.status === 200 && Array.isArray(r.json) ? r.json : null;
      } catch (error) {
        if (ctx.signal?.aborted) throw error;
        return null;
      }
    })();
  }
  return ctx.cataloguePromise;
}

export async function enrichLeakCheckRecords(records, ctx) {
  if (!records.length) return records;
  const catalogue = await getHibpCatalogue(ctx);
  const index = catalogue ? buildCatalogueIndex(catalogue) : null;
  return records.map((record) => {
    const hit = index?.get(normalizeBreachName(record.name));
    if (!hit) return { ...record, dataClassesSource: "unavailable" };
    const dataClasses = Array.isArray(hit.DataClasses) ? hit.DataClasses.map(String) : [];
    return {
      ...record,
      dataClasses,
      dataClassesSource: "hibp-catalogue",
      hasPasswords: dataClasses.some((value) => /password/i.test(value)),
      matchedBreach: {
        name: hit.Name || hit.Title || null,
        date: hit.BreachDate || null,
        verified: Boolean(hit.IsVerified),
        ...(hit.Name ? { url: `https://haveibeenpwned.com/breach/${encodeURIComponent(hit.Name)}` } : {}),
      },
    };
  });
}
