import { dataLabel } from "./exposure.mjs";
import { SOURCE_CATALOG } from "./source-catalog.mjs";

const humanList = (items) => {
  const values = [...new Set(items.filter(Boolean))];
  if (values.length <= 1) return values[0] || "";
  if (values.length === 2) return `${values[0]} and ${values[1]}`;
  return `${values.slice(0, -1).join(", ")}, and ${values.at(-1)}`;
};
const plural = (count, singular, pluralForm = `${singular}s`) => `${count} ${count === 1 ? singular : pluralForm}`;

/** A deterministic summary: no embellishment and no identity inference. */
export function buildVerdict({ findings = [], coverage = null, targets = [] } = {}) {
  const sentences = [];
  const publicIdentity = findings.filter((item) => item.exposure?.audience === "public_web" && item.exposure?.identityLinked === true);
  const publicMentions = findings.filter((item) => item.exposure?.audience === "public_web" && item.exposure?.identityLinked !== true);
  const corpora = findings.filter((item) => ["known_breach", "infostealer_exposure"].includes(item.type) || (item.type === "public_paste" && item.exposure?.audience === "corpus_subscriber"));
  const domainIntel = findings.filter((item) => item.type === "domain_impersonation_risk");
  const unavailable = coverage?.groups?.incomplete?.length || 0;
  const notConfigured = coverage?.groups?.notConfigured?.length || 0;
  const negative = coverage?.groups?.confirmedNegative?.length || 0;
  const addressWord = targets.length > 1 ? "audited addresses" : "audited address";

  if (publicIdentity.length) {
    const data = [...new Set(publicIdentity.flatMap((item) => item.exposure?.dataExposed || []))]
      .filter((tag) => !["email_address", "public_mention"].includes(tag)).slice(0, 7).map(dataLabel);
    const sources = publicIdentity.slice(0, 4).map((item) => SOURCE_CATALOG[item.source]?.label || item.source);
    sentences.push(`Across the checked public sources, exact-address evidence associated with the ${addressWord} can reveal ${data.length ? humanList(data.map((item) => item.toLowerCase())) : "public artefacts"}. The reachable sources include ${humanList(sources)}; each matrix row shows precisely what that source exposes.`);
  } else if (publicMentions.length) {
    sentences.push(`Public-web results contain exact-address mentions, but the returned evidence does not by itself prove a linked personal identity or account login.`);
  }

  if (corpora.length) {
    const password = corpora.some((item) => item.exposure?.dataExposed?.includes("password_data"));
    const stealer = corpora.some((item) => item.type === "infostealer_exposure");
    sentences.push(`${stealer ? "Infostealer and breach-corpus" : "Breach or leak-corpus"} evidence was reported in ${plural(corpora.length, "finding")}${password ? ", including password-related data" : ""}. Review the affected services and remediation steps rather than treating the corpus evidence as a current password dump.`);
  }

  if (domainIntel.length) {
    const candidates = domainIntel.reduce((sum, item) => sum + (Array.isArray(item.items) ? item.items.length : 1), 0);
    sentences.push(`The optional domain threat-intelligence check returned ${plural(candidates, "lookalike-domain candidate")}. These candidates are separate from breach evidence and require validation before drawing conclusions about maliciousness.`);
  }

  const limits = unavailable + notConfigured;
  if (!findings.length) {
    sentences.push(`No evidence findings were returned by the completed checks. ${negative ? `${plural(negative, "completed source")} returned negative results within their own bounded scopes. ` : ""}This does not establish that the ${addressWord} cannot be found elsewhere.`);
  }
  if (limits) {
    sentences.push(`${unavailable ? `${plural(unavailable, "source check")} ${unavailable === 1 ? "was" : "were"} incomplete or unavailable` : ""}${unavailable && notConfigured ? " and " : ""}${notConfigured ? `${plural(notConfigured, "optional source")} ${notConfigured === 1 ? "was" : "were"} not configured` : ""}; these remain blind spots, not clean results.`);
  } else if (findings.length) {
    sentences.push("These findings describe the checked evidence and its stated confidence; they do not prove identity or enumerate every account.");
  } else {
    sentences.push("The intentional limits and the scope of each negative result are listed in the coverage ledger.");
  }
  return sentences.join(" ");
}
