/**
 * Shared exposure vocabulary. This describes how an artefact can be reached,
 * not whether a person behind an address has been identified.
 */
export const AUDIENCES = Object.freeze(["public_web", "corpus_subscriber", "address_holder", "self_only", "unknown"]);
export const VISIBILITIES = Object.freeze(["public_indexed", "public_api", "restricted_api", "paid_corpus", "not_applicable", "unknown"]);
export const DISCOVERY_METHODS = Object.freeze([
  "exact_address_search", "hash_lookup", "username_pivot", "domain_lookup",
  "already_holds_address", "not_applicable", "unknown",
]);
export const DATA_TAGS = Object.freeze([
  "name", "handle", "photo", "bio", "location", "employer", "website",
  "social_links", "linked_accounts", "email_address", "password_data",
  "phone_number", "physical_address", "date_of_birth", "ip_address",
  "device_info", "financial_data", "government_id", "employment_data",
  "health_data", "auth_tokens", "breach_metadata", "paste_mention",
  "document_mention", "commit_metadata", "public_mention", "key_metadata", "domain_security",
]);

export const AUDIENCE_LABELS = Object.freeze({
  public_web: "Anyone on the public web",
  corpus_subscriber: "Breach, leak-corpus, or threat-intelligence users",
  address_holder: "People or services with your address",
  self_only: "Only you or a signed-in provider",
  unknown: "Audience not classified",
});
export const VISIBILITY_LABELS = Object.freeze({
  public_indexed: "Publicly indexed",
  public_api: "Public, unauthenticated API",
  restricted_api: "Account, key, or subscription required",
  paid_corpus: "Paid or restricted corpus",
  not_applicable: "Not an external visibility check",
  unknown: "Visibility not classified",
});
export const DISCOVERY_LABELS = Object.freeze({
  exact_address_search: "Exact-address search",
  hash_lookup: "Address-hash lookup",
  username_pivot: "Follow a public username",
  domain_lookup: "Domain lookup",
  already_holds_address: "Already holds the address",
  not_applicable: "Not a discovery check",
  unknown: "Discovery route not classified",
});
export const DATA_LABELS = Object.freeze({
  name: "Name", handle: "Username or handle", photo: "Photo or avatar", bio: "Biography",
  location: "Location", employer: "Employer or organisation", website: "Website",
  social_links: "Social links", linked_accounts: "Linked accounts", email_address: "Email address",
  password_data: "Password data", phone_number: "Phone number", physical_address: "Physical address",
  date_of_birth: "Date of birth", ip_address: "IP address", device_info: "Device information",
  financial_data: "Financial data", government_id: "Government identity data",
  employment_data: "Employment data", health_data: "Health data", auth_tokens: "Authentication tokens",
  breach_metadata: "Breach details", paste_mention: "Address mentioned in a paste",
  document_mention: "Address mentioned in a document", commit_metadata: "Commit and repository metadata",
  public_mention: "Public address mention", key_metadata: "Public-key metadata", domain_security: "Lookalike-domain security signals",
});

const enumValue = (values, fallback, value) => values.includes(value) ? value : fallback;
const shortText = (value) => String(value ?? "").trim().slice(0, 240);
export function normalizePivots(pivots) {
  if (!Array.isArray(pivots)) return [];
  const unique = new Map();
  for (const pivot of pivots.slice(0, 12)) {
    if (!pivot || typeof pivot !== "object") continue;
    const normalized = {
      from: shortText(pivot.from), to: shortText(pivot.to), basis: shortText(pivot.basis),
      confidence: ["high", "medium", "low"].includes(pivot.confidence) ? pivot.confidence : "low",
    };
    if (!normalized.from || !normalized.to || !normalized.basis) continue;
    unique.set(`${normalized.from}\0${normalized.to}\0${normalized.basis}`, normalized);
  }
  return [...unique.values()];
}

export function normalizeDataTags(tags) {
  if (!Array.isArray(tags)) return [];
  return [...new Set(tags.filter((tag) => DATA_TAGS.includes(tag)))].slice(0, DATA_TAGS.length);
}

/** Unknown is explicit: older reports must never look positively safe. */
export function normalizeExposure(value = {}) {
  const input = value && typeof value === "object" ? value : {};
  return {
    audience: enumValue(AUDIENCES, "unknown", input.audience),
    visibility: enumValue(VISIBILITIES, "unknown", input.visibility),
    discoverability: enumValue(DISCOVERY_METHODS, "unknown", input.discoverability),
    dataExposed: normalizeDataTags(input.dataExposed),
    pivots: normalizePivots(input.pivots),
    identityLinked: typeof input.identityLinked === "boolean" ? input.identityLinked : null,
  };
}

export function dataTagsFromClasses(classes) {
  const tags = new Set();
  for (const raw of Array.isArray(classes) ? classes : []) {
    const value = String(raw).toLowerCase();
    if (/email/.test(value)) tags.add("email_address");
    if (/pass(word|code)|bcrypt|hash/.test(value)) tags.add("password_data");
    if (/phone|mobile/.test(value)) tags.add("phone_number");
    if (/physical|postal|home address|street|geographic/.test(value)) tags.add("physical_address");
    if (/birth|dob/.test(value)) tags.add("date_of_birth");
    if (/^ip$|ip address/.test(value)) tags.add("ip_address");
    if (/credit|debit|bank|card|payment|financial/.test(value)) tags.add("financial_data");
    if (/passport|social security|ssn|government|driver|licen[cs]e|national insurance/.test(value)) tags.add("government_id");
    if (/employer|employment|job title|occupation|company/.test(value)) tags.add("employment_data");
    if (/health|medical/.test(value)) tags.add("health_data");
    if (/token|cookie|session|auth/.test(value)) tags.add("auth_tokens");
    if (/(^|\s)names?|full name|username|user name/.test(value)) tags.add("name");
  }
  return normalizeDataTags([...tags]);
}

const audienceRank = { public_web: 0, corpus_subscriber: 1, address_holder: 2, self_only: 3, unknown: 4 };
const visibilityRank = { public_indexed: 0, public_api: 1, restricted_api: 2, paid_corpus: 3, not_applicable: 4, unknown: 5 };
const discoveryRank = { exact_address_search: 0, hash_lookup: 1, domain_lookup: 2, username_pivot: 3, already_holds_address: 4, not_applicable: 5, unknown: 6 };
const mostAccessible = (left, right, ranks) => (ranks[left] ?? 99) <= (ranks[right] ?? 99) ? left : right;

/** Deduplication keeps the most accessible route and the union of exposed data. */
export function mergeExposure(leftValue, rightValue) {
  const left = normalizeExposure(leftValue);
  const right = normalizeExposure(rightValue);
  return normalizeExposure({
    audience: mostAccessible(left.audience, right.audience, audienceRank),
    visibility: mostAccessible(left.visibility, right.visibility, visibilityRank),
    discoverability: mostAccessible(left.discoverability, right.discoverability, discoveryRank),
    dataExposed: [...left.dataExposed, ...right.dataExposed],
    pivots: [...left.pivots, ...right.pivots],
    identityLinked: left.identityLinked === true || right.identityLinked === true
      ? true : left.identityLinked === false || right.identityLinked === false ? false : null,
  });
}

export const audienceLabel = (value) => AUDIENCE_LABELS[value] || AUDIENCE_LABELS.unknown;
export const discoveryLabel = (value) => DISCOVERY_LABELS[value] || DISCOVERY_LABELS.unknown;
export const visibilityLabel = (value) => VISIBILITY_LABELS[value] || VISIBILITY_LABELS.unknown;
export const dataLabel = (value) => DATA_LABELS[value] || String(value).replaceAll("_", " ");
