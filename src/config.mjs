export const UA = "email-exposure-audit/3.0 (local personal audit)";
export const MAX_ALIASES = 3;
export const SEVERITY_ORDER = { high: 0, warn: 1, info: 2 };
export const HIBP_CATALOGUE_URL = "https://haveibeenpwned.com/api/v3/breaches";

export function credentials(overrides = {}) {
  return {
    hibp: overrides.hibp ?? process.env.HIBP_API_KEY ?? "",
    github: overrides.github ?? process.env.GITHUB_TOKEN ?? "",
    gitlab: overrides.gitlab ?? process.env.GITLAB_TOKEN ?? "",
    hibs: overrides.hibs ?? process.env.HIBS_API_KEY ?? "",
    brave: overrides.brave ?? process.env.BRAVE_SEARCH_API_KEY ?? "",
    googleKey: overrides.googleKey ?? process.env.GOOGLE_SEARCH_API_KEY ?? "",
    googleCx: overrides.googleCx ?? process.env.GOOGLE_SEARCH_CX ?? "",
  };
}

export function integrationStatus(keys = credentials()) {
  return {
    hibp: Boolean(keys.hibp),
    githubToken: Boolean(keys.github),
    gitlab: Boolean(keys.gitlab),
    hibs: Boolean(keys.hibs),
    brave: Boolean(keys.brave),
    google: Boolean(keys.googleKey && keys.googleCx),
    publicSearch: Boolean(keys.brave || (keys.googleKey && keys.googleCx)),
  };
}
