import { resolveMx } from "node:dns/promises";

const PROVIDERS = {
  gmail: { label: "Gmail", operator: "Google", kind: "free_mailbox", plusTags: true, dotInsensitive: true },
  googlemail: { label: "Gmail", operator: "Google", kind: "free_mailbox", plusTags: true, dotInsensitive: true },
  outlook: { label: "Outlook", operator: "Microsoft", kind: "free_mailbox", plusTags: true },
  hotmail: { label: "Outlook / Hotmail", operator: "Microsoft", kind: "free_mailbox", plusTags: true },
  live: { label: "Microsoft Live", operator: "Microsoft", kind: "free_mailbox", plusTags: true },
  msn: { label: "MSN", operator: "Microsoft", kind: "free_mailbox", plusTags: true },
  icloud: { label: "iCloud Mail", operator: "Apple", kind: "free_mailbox", plusTags: true },
  me: { label: "iCloud Mail", operator: "Apple", kind: "free_mailbox", plusTags: true },
  mac: { label: "iCloud Mail", operator: "Apple", kind: "free_mailbox", plusTags: true },
  proton: { label: "Proton Mail", operator: "Proton", kind: "free_mailbox", plusTags: true },
  protonmail: { label: "Proton Mail", operator: "Proton", kind: "free_mailbox", plusTags: true },
  pm: { label: "Proton Mail", operator: "Proton", kind: "free_mailbox", plusTags: true },
  yahoo: { label: "Yahoo Mail", operator: "Yahoo", kind: "free_mailbox", plusTags: true },
  ymail: { label: "Yahoo Mail", operator: "Yahoo", kind: "free_mailbox", plusTags: true },
  aol: { label: "AOL Mail", operator: "Yahoo", kind: "free_mailbox", plusTags: true },
  fastmail: { label: "Fastmail", operator: "Fastmail", kind: "paid_mailbox", plusTags: true },
  gmx: { label: "GMX", operator: "GMX", kind: "free_mailbox", plusTags: true },
  zoho: { label: "Zoho Mail", operator: "Zoho", kind: "hosted_mailbox", plusTags: true },
};
const ROLE_NAMES = new Set([
  "info", "information", "contact", "sales", "support", "admin", "administrator",
  "office", "hello", "help", "helpdesk", "billing", "accounts", "security",
  "privacy", "abuse", "postmaster", "webmaster", "enquiries", "inquiries", "team",
]);

function mxOperator(records) {
  const hosts = records.map((record) => record.exchange.toLowerCase()).join(" ");
  const patterns = [
    [/google\.com|googlemail\.com/, "Google"], [/outlook\.com/, "Microsoft"],
    [/protonmail\.ch|proton\.me/, "Proton"], [/icloud\.com/, "Apple"],
    [/yahoodns\.net/, "Yahoo"], [/messagingengine\.com/, "Fastmail"],
    [/zoho\.com|zoho\.eu/, "Zoho"], [/proofpoint\.com/, "Proofpoint (mail filtering)"],
    [/mimecast\.com/, "Mimecast (mail filtering)"], [/barracudanetworks\.com/, "Barracuda (mail filtering)"],
  ];
  return patterns.find(([pattern]) => pattern.test(hosts))?.[1] || null;
}

export function analyzeAddress(email) {
  const normalized = String(email || "").trim().toLowerCase();
  const [local = "", domain = ""] = normalized.split("@");
  const domainParts = domain.split(".");
  const provider = PROVIDERS[domainParts[0]] && domainParts.length === 2
    ? PROVIDERS[domainParts[0]] : null;
  const plusAt = local.indexOf("+");
  const hasPlusTag = plusAt >= 0;
  const tag = hasPlusTag ? local.slice(plusAt + 1) : null;
  const baseWithDots = plusAt >= 0 ? local.slice(0, plusAt) : local;
  const canonicalLocal = provider?.dotInsensitive ? baseWithDots.replaceAll(".", "") : baseWithDots;
  const canonicalDomain = domainParts[0] === "googlemail" && domainParts.length === 2
    ? `gmail.${domainParts[1]}` : domain;
  const canonicalAddress = `${canonicalLocal}@${canonicalDomain}`;
  const roleAddress = ROLE_NAMES.has(baseWithDots);
  const kind = roleAddress ? "role_address" : provider ? provider.kind : "custom_domain";
  const aliasSuggestions = [];
  if ((hasPlusTag || (provider?.dotInsensitive && baseWithDots.includes(".")) || canonicalDomain !== domain) && canonicalAddress !== normalized) {
    aliasSuggestions.push({
      address: canonicalAddress,
      reason: provider?.dotInsensitive
        ? "Canonical Gmail form with dots and any +tag removed; normally equivalent for delivery."
        : "Address with the +tag removed. Tag handling is provider-dependent; only audit this if you use it.",
      canonicalEquivalent: Boolean(provider?.dotInsensitive),
    });
  }
  const reveals = [];
  if (provider) {
    reveals.push(`The domain identifies ${provider.label} as the mailbox service and ${provider.operator} as its operator.`);
  } else {
    reveals.push("The custom domain may identify an employer, organisation, personal project, or mail host. The domain alone does not prove which applies.");
  }
  if (roleAddress) reveals.push("The local part resembles a shared role or function rather than a person's mailbox; this is a naming clue, not proof of access.");
  else reveals.push("A non-role local part may be chosen for any reason and must not be treated as a legal name or identity.");
  if (hasPlusTag) reveals.push("The address contains a +tag, which may reveal how or where it was used. Delivery support depends on the provider.");
  if (provider?.dotInsensitive && local.includes(".")) reveals.push("For Gmail, dots in the local part normally do not distinguish a different mailbox.");
  return {
    target: normalized, domain, kind,
    provider: provider ? { label: provider.label, operator: provider.operator } : null,
    addressType: roleAddress ? "role" : provider ? "individual_or_unclassified" : "individual_role_or_shared_unclassified",
    localPartClues: { roleLike: roleAddress, hasPlusTag, plusTag: tag, identityProof: false },
    normalization: {
      canonicalAddress,
      plusAddressingRecognized: hasPlusTag,
      dotInsensitive: Boolean(provider?.dotInsensitive),
      providerDependent: !provider?.dotInsensitive,
    },
    aliasSuggestions,
    reveals,
  };
}

export async function auditAddressProfile(email, ctx = {}) {
  const profile = analyzeAddress(email);
  profile.manualChecks = [];
  if (!profile.provider) {
    profile.manualChecks.push({
      label: "Review custom-domain registration", audience: "public_web",
      url: `https://lookup.icann.org/en/lookup?name=${encodeURIComponent(profile.domain)}`,
      note: "Registration data may be redacted. This opens a public lookup; the audit does not scrape it.",
    });
    profile.manualChecks.push({
      label: "Review the domain's public website", audience: "public_web",
      url: `https://${profile.domain}/`,
      note: "A website may explain the organisation or project behind the address. Review it yourself; no automated visit is made by this check.",
    });
  }
  const resolver = ctx.resolveMx || resolveMx;
  const enabled = ctx.mxLookup !== false && !profile.provider && typeof resolver === "function";
  if (!enabled) {
    profile.mailRouting = {
      state: profile.provider ? "not_needed" : ctx.mxLookup === false ? "not_checked" : "unavailable",
      operator: profile.provider?.operator || null,
      records: [],
      note: profile.provider ? "The mailbox domain already identifies the known provider; no MX lookup was needed."
        : ctx.mxLookup === false ? "MX lookup was disabled for this audit."
          : "No DNS resolver was available; mail routing remains unknown.",
    };
    return profile;
  }
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("MX lookup timed out")), ctx.mxTimeoutMs ?? 5000);
      timer.unref?.();
    });
    const answer = await Promise.race([resolver(profile.domain), timeout]);
    const records = (Array.isArray(answer) ? answer : [])
      .filter((record) => record && typeof record.exchange === "string")
      .map((record) => ({ exchange: record.exchange, priority: Number(record.priority) || 0 }))
      .sort((a, b) => a.priority - b.priority).slice(0, 8);
    profile.mailRouting = {
      state: "completed", operator: mxOperator(records), records,
      note: records.length
        ? "DNS MX records show where mail for the domain is routed. A filtering provider may hide the final mailbox platform."
        : "DNS completed with no MX records. This is not proof that the address is unused; mail configuration can vary.",
    };
  } catch (error) {
    if (ctx.signal?.aborted) throw error;
    profile.mailRouting = {
      state: "unavailable", operator: null, records: [],
      error: String(error?.message || error).slice(0, 240),
      note: "Mail routing could not be established; this is not a negative result.",
    };
  } finally {
    clearTimeout(timer);
  }
  return profile;
}
