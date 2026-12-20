# Exposure Rehaul Plan — "Who Can Find What"

Status: Implemented in V3 — see the implementation-status section below
Scope: The `email-audit` app (`src/`, `public/`, `server.mjs`, `audit.mjs`, `tests/`)
Goal: Make the report answer **"who can find out what about me, by doing what?"** instead of only **"was this address found in source X?"**

---

## Implementation status

The recommended defaults were approved and the rehaul was implemented in V3.
The workstreams and stories below remain the original breakdown and acceptance
reference; this section records the small evidence-based deviations.

- **Completed:** exposure metadata and schema v3, v2 compatibility, coverage
  ledger, exposure matrix/verdict/filtering, address and alias analysis, optional
  custom-domain MX analysis, exact-artefact trails, alias comparison, grouped
  manual searches, source help, and full/redacted exports.
- **Completed discovery additions:** keyless exact-address Stack Overflow
  question-body search, token-gated GitLab public issue search, scoped Have I
  Been Squatted domain threat intelligence, and nine-query thorough discovery.
- **Evidence-based changes to the draft:** GitLab global commits and Keybase
  exact-email lookup were not implemented because their documented APIs do not
  support the required result on GitLab.com / exact-email evidence respectively.
  These sit in the intentional coverage ledger. Have I Been Squatted was
  correctly classified as domain threat intelligence, not a stealer-log corpus.
- **Not added:** people-search/data-broker integrations, social account probing,
  or authentication-flow checks. Their evaluation is documented instead.
- **Validation:** mocked-provider, injected-resolver/backoff, model, redaction,
  compatibility, multi-alias integration, and loopback-server tests live under
  `tests/`. No real addresses or live provider audits are used by the test suite.

Detailed source decisions and references: `docs/source-evaluation.md`.

---

## Epic: "Who can find what" exposure rehaul

Turn every finding into an exposure statement (who can see it, how they find it, what
they learn), add an exposure matrix and plain-language verdict to the report, explain
what the address itself reveals, show identity pivot trails, and make blind spots
explicit. Then widen safe discovery sources behind the same model.

### Epic-level definition of done

- [ ] Every finding carries a complete `exposure` block (audience, visibility, discoverability, dataExposed, pivots, identityLinked).
- [ ] Report contains an exposure matrix, a plain-language verdict, a coverage ledger, and identity pivot trails.
- [ ] Address analysis explains provider, role, alias variants, and what the address alone reveals.
- [ ] v2 saved reports still load and render (unclassified findings labelled, not broken).
- [ ] Redacted/shareable export exists and is tested against the redaction policy.
- [ ] All existing result semantics hold: failure is never a negative; no login, signup, or reset probing.
- [ ] Unit tests cover the new model, matrix, linker, address analysis, redaction, and backward compatibility.
- [ ] README documents the audience model, new sources, and redaction.

### Non-goals (keep as guardrails)

- No login, registration, or password-reset probing.
- No social-platform account enumeration.
- No scraping that violates a provider's terms.
- No automated Google profile lookup via undocumented endpoints.
- No collection or storage of exposed passwords or paste bodies.

### Decisions to confirm before coding

1. Final names for the audience buckets (proposed below).
2. Whether to keep an explicit `address_holder` bucket that only explains limits.
3. Which new connectors are in scope for the first release (proposed: GitLab, Keybase, Have I Been Squatted).
4. Whether redacted export is a secondary button or replaces Download JSON as the default.
5. Approval to bump report `schemaVersion` from 2 to 3 with a v2 normalizer.

---

## Proposed audience taxonomy

| Bucket | Meaning | Examples |
| --- | --- | --- |
| `public_web` | Anonymous internet user, no account needed | Search engines, GitHub, Gravatar, keyservers, public paste pages |
| `corpus_subscriber` | Someone querying a breach or leak corpus | HIBP (key/subscription), LeakCheck, Hudson Rock stealer-log consumers |
| `address_holder` | Someone or some service that already has the address | Explains what can be confirmed without login probing; currently mostly a limit, not a finding |
| `self_only` | Only the account holder can see it | Manual checks such as Google Account personal info |

Supporting fields on each finding:

- `visibility`: `public_indexed`, `public_api`, `restricted_api`, `paid_corpus`, `not_applicable`
- `discoverability`: `exact_address_search`, `hash_lookup`, `username_pivot`, `domain_lookup`, `already_holds_address`
- `dataExposed`: normalized tags (name, handle, photo, bio, location, employer, website, social_links, email_address, password_data, ip_address, device_info, breach_metadata, paste_mention, document_mention, commit_metadata, ...)
- `pivots`: `{ from, to, basis, confidence }[]`
- `identityLinked`: boolean or `null` when unknown

---

## Workstream overview

| ID | Workstream | Outcome | Size | Depends on |
| --- | --- | --- | --- | --- |
| WS-1 | Exposure model & schema v3 | Every finding says who/how/what | M | — |
| WS-2 | Coverage ledger | Explicit checked / unavailable / not-checked | S | WS-1 |
| WS-3 | Exposure matrix & verdict UI | Main view answers "who can find what" | L | WS-1, WS-2, WS-4 |
| WS-4 | Address analysis | What the address itself reveals | M | — |
| WS-5 | Identity linking & pivot paths | "Follow the trail" chains | L | WS-1 |
| WS-6 | Sharing, aliases, UI polish | Redacted export, alias comparison, help text | M | WS-1, WS-3 |
| WS-7 | New connectors & discovery | GitLab, Keybase, HIBS, better queries | L | WS-1, WS-2 |
| WS-8 | Tests, docs & hardening | Confidence, regression safety, documentation | M (ongoing) | All |

---

## WS-1 — Exposure model & schema v3

### Story 1.1 Define the taxonomy and constants — S
- [ ] Finalize audience, visibility, discoverability, and dataExposed tag lists; write them in a doc comment or `src/exposure.mjs`.
- [ ] Define the unknown/fallback value for old or unannotated findings.
- [ ] Acceptance: enums are documented and exported for tests and connectors.

### Story 1.2 Extend `finding()` and add an exposure helper — S
- [ ] Add an `exposure` option to `finding()` in `src/core.mjs` with safe defaults.
- [ ] Add a small normalizer/validator so connectors cannot emit malformed or unbounded metadata.
- [ ] Acceptance: existing callsites keep working; unannotated findings get an explicit unknown exposure.

### Story 1.3 Annotate every connector — M
- [ ] Gravatar: `public_web` / `public_api` / `hash_lookup`; name, photo, bio, location, links, accounts.
- [ ] GitHub commits: `public_web` / `public_api` / `exact_address_search`; name, handle, photo, company, location, website, social; profile pivot.
- [ ] GitHub mentions: `public_web` / `public_api` / `exact_address_search`; mention metadata.
- [ ] OpenPGP: `public_web` / `public_api` / `exact_address_search`; UID name/email, key metadata.
- [ ] LeakCheck: `corpus_subscriber` / `public_api`; breach metadata and `password_data` flag; per-source fields as inferred.
- [ ] HIBP: `corpus_subscriber` / `restricted_api`; breach data classes and paste metadata.
- [ ] Hudson Rock: `corpus_subscriber` / `public_api`; stealer metadata (passwords, device, IP) marked sensitive.
- [ ] Web search: `public_web` / `public_indexed`; per category (document, paste, profile, commit, mention); confidence stays as today.
- [ ] Acceptance: tests assert every source's findings have a complete exposure block.

### Story 1.4 Define merge semantics for deduplicated findings — S
- [ ] In `uniqueFindings()`, merge `dataExposed` as a union and pivots as a deduplicated union.
- [ ] Use a documented rule for audience/visibility when duplicates disagree (proposed: show the most publicly accessible audience, keep all duplicate sources).
- [ ] Preserve the existing severity, confidence, and verified-evidence update rules.
- [ ] Acceptance: test with the same result returned by Brave and Google.

### Story 1.5 Schema version bump and v2 compatibility — S
- [ ] Bump `schemaVersion` to 3 and add the new report-level fields (exposure summary, coverage ledger, address profile, identity graph as applicable).
- [ ] Add a normalizer for v2 reports so saved reports load with "not classified (older report)" exposure.
- [ ] Acceptance: existing files in `reports/` load and render; new reports validate against the intended shape.

---

## WS-2 — Coverage ledger

### Story 2.1 Build the ledger model — S
- [ ] Map each source/result to a ledger entry: what it checks, what a hit means, what a negative means, how to enable it, current state.
- [ ] Add a static "intentionally not checked" list: login/reset flows, social account enumeration, Google profile endpoints, Microsoft/Teams/Skype avatars, people-search brokers, PDF live verification limits.
- [ ] Reuse existing `found` / `not_found` / `unavailable` / `not_configured` / `partial` semantics; do not invent a second status system.
- [ ] Acceptance: ledger covers every job in `buildReport`, including unconfigured placeholders.

### Story 2.2 Render the ledger — S
- [ ] Add a report section grouped by: checked and negative, not configured, unavailable/incomplete, intentionally out of scope.
- [ ] Show what each missing check would have revealed and how to enable it.
- [ ] Acceptance: an all-negative run still explains its blind spots.

### Story 2.3 Include the ledger in JSON and CLI — S
- [ ] Add the ledger to the report JSON.
- [ ] Print a short coverage line in `audit.mjs` (checked, unavailable, not configured, not checked).
- [ ] Acceptance: CLI output stays concise; JSON contains the full ledger.

---

## WS-3 — Exposure matrix & verdict UI

### Story 3.1 Verdict generator — S/M
- [ ] Generate a deterministic plain-language summary from findings, exposure metadata, and coverage.
- [ ] Example shape: "A stranger searching your address can reach a GitHub profile naming your employer and city. Breach records include password data from 2 services. 3 checks could not run, so this is not a clean bill of health."
- [ ] Never claim more than the evidence supports; mention missing/unavailable sources.
- [ ] Add a `src/verdict.mjs` module plus tests with fixture reports.
- [ ] Acceptance: fixtures produce expected wording; no findings + unavailable sources never reads as "clean".

### Story 3.2 Exposure matrix component — M
- [ ] Build a table with rows grouped by audience and columns: What they learn / Who can see it / How they find it / Evidence / Confidence.
- [ ] Include rows for public sources that completed with no evidence ("no public evidence found via X").
- [ ] Link each row to its finding/profile detail; collapse long groups.
- [ ] Acceptance: matrix is populated from report JSON only (no recomputation in the browser that diverges from the report).

### Story 3.3 Filters and navigation — M
- [ ] Add filters for audience and identity-linked; show counts per audience.
- [ ] Clicking a matrix row jumps to or expands the matching finding.
- [ ] Acceptance: filters work for single and multi-alias reports; state survives re-render of live sources.

### Story 3.4 Per-finding exposure line — S
- [ ] Add the audience, discoverability, and data-exposed chips to each finding card (in addition to severity/confidence pills).
- [ ] Update `public/app.js` rendering helpers without introducing HTML injection (keep using `node()`/`textContent`).
- [ ] Acceptance: every finding card shows who can see it.

---

## WS-4 — Address analysis

### Story 4.1 Provider and domain classification — S
- [ ] New module (proposed `src/checks/address.mjs`) with local-only classification: Gmail/Googlemail, Outlook/Hotmail/Live/MSN, iCloud/Me/Mac, Proton, Yahoo, Fastmail, GMX, unknown custom/corporate domain.
- [ ] Detect likely role addresses (`info@`, `sales@`, `admin@`, `support@`, ...).
- [ ] Keep custom-domain conclusions cautious ("custom domain — could be personal, employer, or hosted").
- [ ] Acceptance: table-driven tests for known providers, role local parts, and custom domains.

### Story 4.2 Alias normalization and suggestions — S
- [ ] For Gmail/Googlemail: detect dot-insensitivity and `+tag` variants; for other providers: detect `+tag` only where documented.
- [ ] Produce suggested audit aliases (respect `MAX_ALIASES`), marked canonical-equivalent, in the report.
- [ ] Do not automatically audit more addresses without the user selecting them (provider/cost limits).
- [ ] Acceptance: tests for Gmail dots/plus, generic plus tags, no false normalization for custom domains.

### Story 4.3 "What your address itself reveals" section — S
- [ ] Build an `addressProfile` object: provider, kind (free/corporate/custom), role vs personal, domain, local-part identity hints, canonical/alias variants.
- [ ] Optional: MX/DNS lookup for "who receives your mail" using Node DNS only; no HTTP and no extra key.
- [ ] Add manual links for custom domains (WHOIS, website) instead of scraping them.
- [ ] Acceptance: report and UI include the section; MX failure is `unavailable`, not a negative.

### Story 4.4 Integrate into report and options UI — S
- [ ] Surface provider/alias findings as informational entries (not severity inflation).
- [ ] Show alias suggestions in the options panel with copy-to-aliases actions.
- [ ] Acceptance: existing audits without alias suggestions behave unchanged.

---

## WS-5 — Identity linking & pivot paths

### Story 5.1 Build canonical identity nodes — M
- [ ] Collect nodes from public profiles and findings: target addresses, GitHub logins, Gravatar accounts/links, OpenPGP UIDs, websites, X handles.
- [ ] Normalize handles and URLs (reuse `canonicalUrl`), drop non-public/unsafe URLs.
- [ ] Acceptance: node list is derived only from existing report data in M1 (no new requests).

### Story 5.2 Linker rules with explicit confidence — M
- [ ] High-confidence links: same target address across sources; same handle/login; exact URL match.
- [ ] Low-confidence links (name similarity, same domain) are never presented as fact; either omit or label as unverified leads.
- [ ] Each edge records `from`, `to`, `basis`, `confidence`.
- [ ] Acceptance: tests for positive links, weak signals rejected, no duplicate edges.

### Story 5.3 "Follow the trail" rendering — M
- [ ] Render pivot chains per target, e.g. commit email → GitHub profile @handle → name/company/site → X handle.
- [ ] Include confidence and basis per edge, with links to the underlying finding/profile.
- [ ] Show "no public trail found" when public profiles are absent, without implying safety.
- [ ] Acceptance: chain matches linker output; multiple targets do not mix.

### Story 5.4 Linker tests — S
- [ ] Mocked profiles/findings covering commit→profile, Gravatar→links, OpenPGP UID, and no-link cases.
- [ ] Acceptance: tests fail if confidence labels are dropped or weak links become automatic.

---

## WS-6 — Sharing, aliases, UI polish

### Story 6.1 Redacted/shareable export — M
- [ ] Define and document a redaction policy: mask addresses, personal names, IPs, computer names, profile links, and stealer detail while keeping source names, categories, severity, confidence, and aggregate counts.
- [ ] Implement `redactReport()` as a pure function in its own module.
- [ ] Add a "Download redacted JSON" button (and optional CLI flag if cheap) alongside the full export.
- [ ] Acceptance: tests cover each sensitive field; redacted output contains no target address or stealer identifiers.

### Story 6.2 Alias comparison — M
- [ ] For multi-target reports, produce per-target counts and highlight which alias has more public artefacts.
- [ ] Add a target filter in the matrix/findings.
- [ ] Acceptance: single-target reports unchanged; multi-target reports clearly separate aliases.

### Story 6.3 Group manual checks by audience — S
- [ ] Extend manual checks/searches with audience labels and concise notes; group them in the UI.
- [ ] Acceptance: links remain `https`-only/validated as today.

### Story 6.4 Source help text — S
- [ ] Add a source catalog: "what this checks", "what a hit means", "what a negative means", "who can see it".
- [ ] Render in the source panel and coverage ledger so jargon is explained in place.
- [ ] Acceptance: every source in `buildReport` has catalog text.

---

## WS-7 — New connectors & discovery

### Story 7.0 Connector metadata registry — S/M
- [ ] Add a registry describing each connector: id, label, requiresKey, audience/visibility default, what it reveals, rate limits, reference URLs.
- [ ] Drive coverage ledger, source help text, and integration badges from the registry.
- [ ] Acceptance: adding a connector updates ledger/help/badges from one place.

### Story 7.1 GitLab public commit/mention search — M
- [ ] New check module using GitLab's public API (optional token env var); exact address confirmed in returned data.
- [ ] Exposure metadata: public web, exact-address search, commit metadata/name/handle.
- [ ] Mocked-provider tests, README, and integration status.
- [ ] Acceptance: failure is `unavailable`; no result is `not_found` only on a successful empty response.

### Story 7.2 Keybase public proofs — S/M
- [ ] Lookup by exact address via public API; treat proofs as declared identities with links.
- [ ] Exposure metadata: public web, exact-address search, linked accounts.
- [ ] Tests and README.
- [ ] Acceptance: only exact identity matches count as findings.

### Story 7.3 Have I Been Squatted (domain check) — S/M
- [ ] Derive domain from the address; query the public domain endpoint; present stealer-log domain results with the same caution as Hudson Rock.
- [ ] Exposure metadata: corpus subscriber, domain lookup, stealer metadata (sensitive).
- [ ] Tests with mocked responses; README privacy note.
- [ ] Acceptance: domain-only query does not send the full address; failure is `unavailable`.

### Story 7.4 Source evaluation spike (npm, PyPI, Stack Exchange, Mastodon, ...) — S
- [ ] Evaluate candidate sources for legality/ToS, rate limits, keylessness, data value, and exact-address support.
- [ ] Produce a short written recommendation; only build sources that pass.
- [ ] Acceptance: decision note added to docs; no code required if none pass.

### Story 7.5 Expand search query templates — S/M
- [ ] Add bounded templates for resume/CV sites, forum profiles, additional paste sites, and code-hosting sites.
- [ ] Keep standard/thorough split; record which template found each result in `evidence.queries`.
- [ ] Update README query counts and cost notes.
- [ ] Acceptance: tests assert query plan bounds for both depths.

### Story 7.6 Optional gated data-broker / people-search connectors — spike only
- [ ] Evaluate legal/ToS and privacy implications; only proceed with credential-gated, opt-in integrations.
- [ ] If approved: each is its own connector with exposure metadata and explicit enable flag.
- [ ] Acceptance: nothing is added by default; documentation explains the opt-in.

---

## WS-8 — Tests, docs & hardening

### Story 8.1 Fixture report coverage
- [ ] Add a rich fixture report (multi-alias, all exposure audiences, partial/unavailable sources, pivots) for UI/verdict tests.
- [ ] Add a v2 fixture for backward compatibility.

### Story 8.2 Unit test matrix
- [ ] Exposure normalization/merge, ledger completeness, verdict wording, address classification/aliases, linker rules, redaction policy, matrix grouping helpers.
- [ ] Keep tests mocked/loopback-only per existing policy.

### Story 8.3 Caching and dedupe
- [ ] Review repeat lookups across aliases/providers and cache where safe (following the HIBP catalogue pattern).
- [ ] Never cache a failure as a negative; respect per-provider limits.

### Story 8.4 Documentation
- [ ] Update README: audience model, exposure matrix, coverage ledger, address analysis, pivot trails, redacted vs full export, new sources, privacy notes.
- [ ] Update "What it checks" and "Result semantics" to match implementation.

### Story 8.5 Manual QA checklist
- [ ] Run an audit with no credentials; with mocked providers; with each unavailable; with a v2 saved report.
- [ ] Confirm no login/reset requests, no passwords stored, CSP/avatar allowlist intact, local-only bind intact.
- [ ] Confirm redacted export leaks nothing sensitive.

---

## Milestones

### M1 — "Explain what we already know" (no new external calls)
Order: 1.1 → 1.2 → 1.3/1.4/1.5 → 2.1 → 4.1–4.3 → 3.1 → 3.2/3.4 → 2.2/2.3 → 4.4 → 3.3
Ships: exposure metadata on every finding, coverage ledger, address analysis, exposure matrix, verdict.
Tests: 8.1, 8.2 (model/ledger/verdict/address).

### M2 — "Show the chain and share safely"
Order: 5.1 → 5.2 → 5.3/5.4 → 6.1 → 6.2 → 6.3/6.4
Ships: pivot trails, redacted export, alias comparison, source help text.

### M3 — "Expand discovery"
Order: 7.0 → 7.1 → 7.2 → 7.3 → 7.5 → 7.4 spike (parallel) → 7.6 only if approved.
Ships: additional connectors and search templates, all carrying exposure metadata.

WS-8 continues throughout; each story lands with its tests and README notes.

---

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Merging duplicate findings obscures who can see what | Document the "most public audience" merge rule; keep per-source duplicate list |
| False identity links overstate exposure | Only exact-evidence links are automatic; heuristics labelled or omitted |
| New connectors break failure semantics | Reuse `sourceResult`; mocked unavailable/partial tests per connector |
| Redacted export leaks something | Pure function + field-by-field tests; no free-form text with identifying values in redacted output |
| Report/UI grows unwieldy with aliases | Group by audience/target, collapse long groups, keep detailed findings separate |
| Rate limits / provider costs increase | Bounded queries, caching, explicit README counts, opt-in for gated sources |
| Legal/ToS issues for brokers or scraping | Spike and written decision first; no scraping; no default opt-in |

## File touch map

| Workstream | Files (indicative) |
| --- | --- |
| WS-1 | `src/core.mjs`, new `src/exposure.mjs`, `src/checks/*.mjs`, `src/report.mjs` |
| WS-2 | `src/report.mjs`, new `src/coverage.mjs`, `audit.mjs`, `public/app.js`, `public/index.html` |
| WS-3 | new `src/verdict.mjs`, `public/app.js`, `public/index.html`, `public/styles.css` |
| WS-4 | new `src/checks/address.mjs`, `src/report.mjs`, `public/app.js` |
| WS-5 | new `src/identity.mjs`, `src/report.mjs`, `public/app.js` |
| WS-6 | new `src/redact.mjs`, `audit.mjs`, `public/app.js`, `public/index.html`, `README.md` |
| WS-7 | `src/checks/*.mjs` (new), `src/config.mjs`, `src/report.mjs`, `src/server/http.mjs`, `README.md` |
| WS-8 | `tests/*.test.mjs`, fixtures, `README.md` |

---

## Suggested first slice (smallest useful release)

1. Story 1.1 + 1.2 + annotate one connector (Gravatar) — proves the model.
2. Story 1.3 remaining connectors + 1.4 + 1.5 with tests.
3. Story 2.1 + 3.1 + a minimal matrix (3.2) and per-finding exposure line (3.4).
4. Story 4.1–4.3 address analysis.

That slice alone delivers "who can find what" for the current sources without adding any new network destination.
