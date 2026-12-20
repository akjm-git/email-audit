# Discovery source evaluation

Status: Decision record for the exposure rehaul
Method: Documentation review only. No real addresses were submitted and no live provider audits were used to make these decisions.

The addition test is: documented public access, an exact-address or explicitly domain-scoped query, bounded requests, compatible terms, and useful evidence that can be represented without confusing a fuzzy lead with identity proof.

| Candidate | Decision | Reason and implementation boundary |
| --- | --- | --- |
| Stack Exchange / Stack Overflow | **Implemented, keyless** | `/2.3/search/advanced` documents a question `body` text criterion and the built-in `withbody` filter. The connector caps one request at 30 questions per address, independently confirms the exact address in each body, and serializes aliases if a `backoff` response is returned. Questions only; answers, comments, and other Stack Exchange sites are explicitly outside a negative result. |
| GitLab issues | **Implemented, optional credentials** | GitLab documents authentication for every Search API call. `GITLAB_TOKEN` is used server-side with `read_api` scope; only `confidential=false` issue results are retained, followed by exact-address confirmation in title or description. |
| GitLab global commits | **Not implemented** | GitLab's advanced-search documentation states that global code, commit, and wiki search are not enabled on GitLab.com. A project-scoped commit API cannot discover arbitrary projects by author email without first inventing or probing projects. Existing Brave/Google queries can still discover public GitLab pages. A global GitLab negative would therefore be misleading. |
| Keybase exact-email identities | **Not implemented** | Documented `user/lookup` parameters cover usernames, domains, external handles, and fingerprints, not exact email. `user/autocomplete` is fuzzy search and its public components do not establish exact-email evidence. Login/salt endpoints are authentication flows and are intentionally never used for membership checks. |
| Have I Been Squatted | **Implemented as domain threat intelligence, optional credentials** | This service is **not** a stealer-log or email-breach corpus. A token with `lookup:squat` scope calls `/v2/squat/{domain}` using only the domain. NDJSON is not considered complete without `Done`; `Timeout` is incomplete and `Error` is failure. Findings are labelled lookalike-domain leads, not breach or exact-address evidence. |
| npm publishers | **No direct connector** | npm package search is relevance-oriented rather than a documented exact reverse-email search. Publisher email metadata is not a reliable universal public field. Thorough configured web discovery includes npmjs.com without claiming registry enumeration. |
| PyPI publishers | **No direct connector** | Package metadata can contain author/maintainer email fields, but there is no suitable documented public reverse-email search across packages. Thorough web discovery includes pypi.org; no account-negative inference is made. |
| RubyGems / Packagist | **No direct connector at present** | Package metadata may be useful when a package is already known, but a bounded exact reverse-address discovery route was not established in this documentation review. Thorough web discovery includes both registries. |
| Mastodon / federated social profiles | **Not implemented** | There is no single service-wide database, and probing servers for an address would amount to social account enumeration. Public exact-address web results remain eligible; login and account-existence probing remain out of scope. |
| People-search and data-broker databases | **No integration** | These services raise disproportionate privacy, terms, retention, jurisdiction, accuracy, and consent issues. There is no default integration, credential variable, or hidden fallback. Any future proposal requires a separate documented legal/ToS and data-minimisation review and explicit opt-in; it is not covered by approval of this rehaul. |

## Documentation references

- Stack Exchange advanced search: https://api.stackexchange.com/docs/advanced-search
- Stack Exchange filters: https://api.stackexchange.com/docs/filters
- Stack Exchange throttles: https://api.stackexchange.com/docs/throttle
- GitLab Search API: https://docs.gitlab.com/api/search/
- GitLab advanced-search scope limitations: https://docs.gitlab.com/user/search/advanced_search/
- GitLab Commits API: https://docs.gitlab.com/api/commits/
- Keybase lookup: https://keybase.io/docs/api/1.0/call/user/lookup
- Keybase user objects (including self-only email fields): https://keybase.io/docs/api/1.0/user_objects
- Have I Been Squatted API and authentication: https://docs.haveibeensquatted.com/guides/api/
- Have I Been Squatted lookup completion semantics: https://docs.haveibeensquatted.com/guides/api/lookup/

## Manual alternatives

The configured/manual exact-address searches are the preferred route for providers without a supported reverse-address API. They return leads for user review rather than automatic account claims. For data brokers, use the provider's own published search and opt-out process if it is relevant to you; the application does not submit addresses to those services.
