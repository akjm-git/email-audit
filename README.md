# Email Exposure Audit V3

A local, dependency-free Node.js application for auditing an email address
against breach corpora, public profile artefacts, public mentions, and optional
domain threat intelligence. It has a CLI and a local web UI backed by the same
pipeline.

The report is organised around **who can find what, and how**. It separates
exact evidence from leads, public artefacts from breach evidence, and completed
negatives from missing or failed checks.

It never probes login, signup, or password-reset flows. It does not enumerate
social-platform accounts, query people-search/data-broker databases, or claim
that a page containing an address proves that the address is an account login.

## Run

Requires **Node.js 20 or newer**. No `npm install` is needed.

**Web UI:**

```bash
node server.mjs
# open http://localhost:7778
```

The server binds to `127.0.0.1` only. Do not expose it to a network.

**CLI:**

```bash
node audit.mjs you@example.com
node audit.mjs you@example.com old@example.com you+tag@example.com --save
node audit.mjs you@example.com --save --redacted
node audit.mjs you@example.com --redacted --no-mx
```

- Up to three aliases can be audited per run.
- `--save` writes the full timestamped report to `reports/`.
- `--redacted` writes a separate shareable summary to `reports/`, whether or not
  `--save` is also present.
- `--no-mx` disables the custom-domain DNS mail-routing lookup.
- Set `WEB_DEPTH=thorough` to use the wider web-discovery query plan.
- In the web UI, **Save JSON** controls disk storage. Full and redacted downloads
  are separate buttons.

## Optional integrations

Keyless connectors work without configuration. API credentials are read from
environment variables on the server and are never sent to the browser.

| Variable | Enables |
| --- | --- |
| `HIBP_API_KEY` | HIBP per-address breach and independent paste searches |
| `GITHUB_TOKEN` | Authenticated GitHub searches and higher provider limits; searches also work unauthenticated within public limits |
| `GITLAB_TOKEN` | Authenticated GitLab public issue searches; use a token with `read_api` scope |
| `BRAVE_SEARCH_API_KEY` | Automated Brave exact-address web discovery |
| `GOOGLE_SEARCH_API_KEY` + `GOOGLE_SEARCH_CX` | Automated Google Programmable Search discovery |
| `HIBS_API_KEY` | Have I Been Squatted lookalike-domain analysis; use a token with `lookup:squat` scope |

PowerShell example for the current terminal session:

```powershell
$env:HIBP_API_KEY = "your-key"
$env:GITLAB_TOKEN = "your-read-api-token"
$env:BRAVE_SEARCH_API_KEY = "your-key"
$env:HIBS_API_KEY = "your-lookup-squat-token"
node server.mjs
```

For Google, set both `GOOGLE_SEARCH_API_KEY` and `GOOGLE_SEARCH_CX`. Keep
credentials out of source files and reports.

## Read the report

### Who can find what

The exposure matrix is the primary view. Each evidence row shows:

- **What can be learned:** normalised data tags such as name, photo, employer,
  linked accounts, password data, device information, or public mentions.
- **Who can reach it:** the audience for that evidence.
- **How they find it:** exact-address search, address-hash lookup, domain lookup,
  a public username pivot, or an already-held address relationship.
- **Evidence and confidence:** source, evidence state, severity, and confidence.

Select a row to jump to its supporting finding. Audience and address filters also
filter the supporting findings. Completed negative rows are available through an
explicit toggle and are visually distinct from evidence.

The audience model is:

| Audience | Meaning |
| --- | --- |
| `public_web` | An unauthenticated visitor can retrieve the public artefact through the stated route |
| `corpus_subscriber` | A breach-corpus user or user of the stated threat-intelligence service can retrieve it; the visibility field distinguishes a public endpoint from a key-restricted one |
| `address_holder` | A person or service already holding the address may have a route that cannot safely be checked externally; normally used to explain limits |
| `self_only` | A signed-in account holder review is required; used for manual checks and limits |
| `unknown` | The evidence came from an older or unannotated report and was not silently reclassified |

`identityLinked` means an exact artefact is associated with the target. It does
**not** prove who controls the address, and it is not a legal-name inference.

Every finding has an `exposure` block with audience, visibility, discovery route,
data tags, identity-link flag, and evidence-supported pivots. Deduplicated
findings merge exposed-data tags and pivots and retain the most accessible route
plus all reporting sources.

### Plain-language verdict and alias comparison

The report generates a deterministic summary from evidence and coverage. It does
not claim that missing evidence means safety. With multiple aliases, per-target
cards compare finding, severity, profile, and negative-source counts. A lower
count is not proof that an alias is safer or unused.

### Follow the public trail

The identity view connects only exact associations already returned by sources,
for example:

```text
exact-address commit evidence
  → returned public GitHub profile
    → website or social account explicitly declared on that profile
```

No name-similarity, avatar-similarity, or shared-domain heuristic creates an
identity edge. Paths are deduplicated, depth-limited, and bounded per target.
Every relationship carries its basis and confidence. A trail is an ownership
lead, not proof of identity.

### What the address itself reveals

Local address analysis explains:

- known mailbox provider and operator versus a custom/unrecognised domain;
- role-like addresses such as `info@` or `sales@`, without asserting who can use
  the mailbox;
- `+tag` clues and Gmail-specific dot/plus normalization;
- canonical alias suggestions, which are shown for selection and **never
  automatically audited**;
- custom-domain public registration and website links for manual review.

For custom domains, the optional MX lookup uses DNS only. It sends the domain,
not the full address, and identifies common mail operators where the records
permit. A filtering provider may obscure the final platform. DNS failure is
`unavailable`, never negative evidence about whether the mailbox exists.

### What a stranger can see

The original public-artefact view remains. It aggregates public profiles that an
unauthenticated visitor can retrieve, including Gravatar, public GitHub profiles
behind verified commit addresses, and OpenPGP UIDs. Avatars are proxied through
the local server from an allowlist so the browser does not contact Gravatar or
GitHub directly.

Automated Google profile lookup is not implemented because it depends on
undocumented endpoints. A manual Google Account review link is provided.

### Coverage and blind spots

The coverage ledger separates:

- sources that returned evidence;
- completed, bounded negative sources;
- unavailable or incomplete checks;
- unconfigured optional checks, with enablement instructions;
- intentionally unchecked areas and the reason they are excluded.

Every source card and coverage entry explains what it checks, what a hit means,
and what a negative does—and does not—mean. The source registry also drives the
configuration badges shown in the UI.

Intentional limits include authentication-flow probing, social account
enumeration, undocumented Google/Microsoft profile routes, unsupported live-page
formats, people-search/data-broker databases, GitLab global commit automation,
and Keybase exact-email lookup. See `docs/source-evaluation.md` for the source
review and supporting documentation.

## What it checks

### Keyless sources

- **LeakCheck public corpus:** exact-address public API records, enriched with
  per-source data types inferred from the public HIBP breach catalogue where the
  source name matches. Inferred fields are labelled.
- **Hudson Rock infostealer exposure:** public endpoint, with sensitive capture
  metadata kept out of redacted reports.
- **Gravatar:** public profile lookup using the address's MD5 hash.
- **OpenPGP keyserver:** public key UIDs containing the exact address token.
- **GitHub:** bounded public commit-author and issue/PR searches. Exact author
  addresses and exact issue/body address tokens are confirmed locally. Public
  profiles behind verified commit addresses can supply additional artefacts.
- **Stack Overflow:** one bounded Stack Exchange question-body search per target,
  with independent exact-address confirmation. Answers, comments, and other
  Stack Exchange sites are outside its negative result. Provider backoff is
  honoured across aliases.
- **Public HIBP breach catalogue:** cached to annotate LeakCheck data classes,
  not used as a per-address negative.

### Credentialed sources

- **HIBP:** independent breached-account and paste-account searches for each
  target; a negative breach result does not suppress the paste query. Per-key
  requests are paced across aliases.
- **GitLab:** authenticated Search API for non-confidential public issues, with
  exact-address confirmation. Global GitLab commit search is not advertised as
  supported on GitLab.com and is not used to produce a negative result.
- **Brave / Google Programmable Search:** bounded exact-address discovery and
  optional live verification.
- **Have I Been Squatted:** optional `lookup:squat` analysis of the **domain
  only**. This is lookalike-domain threat intelligence, not an email breach,
  stealer-log match, or proof that a lookalike is malicious. NDJSON must contain
  `Done` to count as complete; `Timeout`, missing completion, and `Error` are not
  clean results.

### Web-discovery depth

Standard mode runs **four** queries per target and provider. Thorough mode runs
**nine**, adding paste-site expansions, CV/résumé documents, forums/Q&A, and
package-registry discovery alongside social/identity queries.

Results are classified as profiles, commits, documents, pastes, or general
mentions. Low-confidence results that contain neither a live-page match nor an
exact address token in the result title/snippet are suppressed. Provider results
are deduplicated by canonical URL.

- **High confidence:** structured source or exact address confirmed on a fetched
  page.
- **Medium confidence:** exact address token in a search-result title/snippet.
- **Low confidence:** unverified lead; currently suppressed from evidence output
  rather than presented as a finding.

Live verification fetches only public HTTP/HTTPS results on standard ports,
checks every redirect, and rejects loopback/private-network destinations. It
only confirms exact addresses in supported HTML/text responses. Blocked pages,
PDFs, scripts, non-standard ports, and inaccessible pages remain snippet-only or
unavailable.

## Result semantics

Each source has one status:

- `found`: evidence was returned.
- `not_found`: the source completed and returned no matching evidence within its
  stated, bounded scope.
- `unavailable`: the source failed or could not establish a reliable result.
- `not_configured`: an optional integration needs credentials.

`partial` is recorded independently. A partial `not_found` is not a confirmed
negative. Network failures never count as negative results. A missing signal in
a domain response does not prove that the condition is absent.

Reports use **schema v3**. Existing v2 files can still be loaded: they retain
their evidence and receive explicit `unknown` exposure metadata where the old
file has no classification, plus a visible compatibility notice. Rerun an audit
to produce the full v3 analysis.

## Full and redacted JSON

**Download full JSON** exports the current report. Saved reports are also stored
under `reports/` when disk storage is enabled. Neither the CLI nor the UI writes
credentials or cookies into the document, but full reports do contain addresses, public
URLs, evidence text, profile data, and potentially sensitive infostealer or
domain metadata. Store and share them accordingly.

**Download redacted JSON** uses the local `POST /api/redact` endpoint (5 MiB
request limit) and creates a new allowlisted document rather than trying to blur
a copy of the full report. It retains:

- severity, confidence, category, evidence state, and exposure classification;
- aggregate source/profile/identity counts;
- source availability and coverage limitations;
- per-target comparisons with addresses replaced by tokens such as
  `[address 1]`.

It omits raw addresses and domains, evidence titles/details, record items, URLs,
profile fields and avatars, identity-path labels, search links, MX hosts, device
identifiers, and provider errors. Shareable filenames do not contain the audited
address. Redacted CLI filenames use a separate `shareable-report-…` pattern and
are intentionally not mixed into the full saved-report dropdown.

The redaction policy has tests that search the complete serialized output for
sensitive values. A redacted report is a summary for discussion, not sufficient
evidence for remediation or independent investigation.

## Privacy and provider requests

HTTPS APIs receive the audited address only where required by that source.
Gravatar receives its MD5 hash. GitLab/HIBS credentials are used only in
server-side authorization headers. Have I Been Squatted and optional custom-domain
MX analysis receive the domain without the local part. Automated search
providers receive exact-address queries. Manual searches open public search
pages only when selected. Live verification additionally requests listed public
pages after the safety checks above.

Review provider retention policies before auditing. There are no integrated
people-search/data-broker requests and no hidden browser-side provider calls.

## Code layout

- `audit.mjs` — CLI, full/redacted saving, and stable test re-exports
- `server.mjs` — local-only HTTP/SSE server and redaction endpoint
- `src/core.mjs` — normalization, exact-email tokens, findings, canonical URLs
- `src/exposure.mjs` — audience/data vocabulary and merge rules
- `src/exposure-summary.mjs`, `src/verdict.mjs` — matrix, target comparison, verdict
- `src/source-catalog.mjs` — source explanations and coverage ledger
- `src/checks/` — external sources and local address analysis
- `src/identity.mjs` — exact-artefact identity graph and bounded trails
- `src/compat.mjs` — v2-to-v3 display compatibility
- `src/redact.mjs` — allowlisted shareable-report construction
- `src/report.mjs` — audit pipeline, deduplication, and report assembly
- `src/server/` — local report storage, SSE, avatar proxy, HTTP/redaction handlers
- `public/` — local report UI and styles
- `tests/` — mocked provider, fixture, model, redaction, and loopback-server tests
- `docs/source-evaluation.md` — supported/rejected discovery-source decisions
- `docs/exposure-rehaul-plan.md` — original implementation plan and status

## Test

```bash
npm test
```

Tests use mocked providers, injected DNS resolvers, and loopback HTTP only. They
do not query real accounts or third-party services. Stack Exchange backoff is
tested with an injected sleep function; MX failures and operators use an injected
resolver; external source responses are fixtures.
