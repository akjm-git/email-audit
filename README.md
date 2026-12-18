# Email Audit

A local, dependency-free Node.js application for auditing an email address
against breach corpora and public-source exposure. It ships with a CLI and a
local web UI backed by the same pipeline.

It is an evidence-based tool: it reports what was actually found, and never
treats a failed or unconfigured lookup as a negative result. It does not probe
login, signup, or password-reset flows, and does not claim to enumerate every
account registered to an address.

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
```

With `--save`, the CLI writes a timestamped report to `reports/`. Up to three
aliases can be audited per run. Set `WEB_DEPTH=thorough` to enable the wider
set of web-discovery queries.

## Optional integrations

The keyless connectors work without configuration. API credentials are read
from environment variables and are never sent to the browser.

| Variable | Enables |
| --- | --- |
| `HIBP_API_KEY` | HIBP per-address breach and independent paste searches |
| `GITHUB_TOKEN` | Authenticated GitHub searches and higher provider limits |
| `BRAVE_SEARCH_API_KEY` | Automated Brave exact-address web discovery |
| `GOOGLE_SEARCH_API_KEY` + `GOOGLE_SEARCH_CX` | Automated Google Programmable Search discovery |

PowerShell example for the current terminal session:

```powershell
$env:HIBP_API_KEY = "your-key"
$env:BRAVE_SEARCH_API_KEY = "your-key"
node server.mjs
```

For Google, set both `GOOGLE_SEARCH_API_KEY` and `GOOGLE_SEARCH_CX`. Keep
credentials out of source files and reports.

## What it checks

- LeakCheck's public corpus, with per-source data types inferred from the public
  HIBP breach catalogue where the source name matches
- Hudson Rock's public infostealer exposure endpoint
- HIBP breaches and pastes, when configured
- Gravatar public profiles, using an address hash
- OpenPGP public keyserver identities
- GitHub commit authors (plus the public GitHub profile behind verified commit
  addresses) and verified issue/PR mentions
- Optional exact-address Brave/Google web searches

### What a stranger can see

The report includes a **What a stranger can see** snapshot that aggregates only
public, unauthenticated artefacts: Gravatar photo/name/bio/links, the public
GitHub profile (photo, handle, bio, links) behind verified commit addresses,
and OpenPGP UIDs. Avatars are proxied through the local server from an
allowlist (`Gravatar`, `GitHub`) so the browser never contacts those services
directly. A manual link to review your own Google public name and photo is
included, but automated Google profile lookup is intentionally not implemented
because it depends on undocumented endpoints. Social-platform account
enumeration remains out of scope.

### Breach detail

Every HIBP breach and enriched LeakCheck source is expandable in the UI and
lists the types of data the breach exposed (for example email addresses,
passwords, dates of birth, phone numbers). HIBP data types describe what the
breach exposed, not confirmation that every leaked row contained every field;
LeakCheck data types matched from the HIBP catalogue are labelled as inferred.

Standard web discovery uses four queries per target and provider; thorough mode
adds social/identity and paste-site queries. More aliases and providers mean
more external requests and provider charges or rate-limit consumption.

Web results are classified as public profiles, commits, documents, pastes, or
general mentions. The report deliberately distinguishes:

- **High confidence:** structured source or exact address confirmed on a fetched
  page.
- **Medium confidence:** exact address appears in a search-result snippet.
- **Low confidence:** unverified search lead; the title explicitly asks for
  verification.

Verification only fetches public HTTP/HTTPS results on standard ports, checks
every redirect, and rejects loopback/private-network destinations. It only
confirms exact addresses in supported HTML/text responses. PDFs, blocked pages,
scripts, and inaccessible pages remain snippet-only or unavailable.

## Result semantics

Every source has one state:

- `found`: evidence was returned.
- `not_found`: the source completed and returned no matching evidence.
- `unavailable`: the source failed or could not establish a reliable negative
  result.
- `not_configured`: an optional integration needs credentials.

Partial results are marked separately. A network error never counts as a
negative result. A public page containing an address does **not** prove it is
the login for an account.

## JSON and privacy

Enable **Save JSON** to save a timestamped report under `reports/`, or use
**Download JSON** to download the current finished report. Reports contain
email addresses, public URLs, breach metadata, and potentially sensitive
infostealer metadata. Store and share them accordingly.

Findings include source, target, category, severity, confidence, evidence
state, observation time, and source links where available. Web results across
providers are deduplicated by canonical URL. Exposed passwords and paste bodies
are not collected.

HTTPS APIs receive the audited address as required by that source; Gravatar
receives its MD5 hash. Automated search providers receive exact-address
queries. Live verification additionally requests listed public pages. Review
provider retention policies before using the audit.

## Code layout

- `audit.mjs` — thin CLI entry and compatibility re-exports
- `server.mjs` — local-only HTTP/SSE server
- `src/config.mjs`, `src/core.mjs`, `src/http.mjs`, `src/paths.mjs` — shared
  configuration and plumbing
- `src/checks/` — one module per external source (`gravatar`, `stealer`,
  `leakcheck`, `hibp`, `openpgp`, `github`, `websearch`)
- `src/hibp-catalogue.mjs` — cached keyless HIBP breach catalogue and LeakCheck
  name matching
- `src/report.mjs` — report pipeline, findings deduplication, summary,
  recommendations, public-profile snapshot
- `src/server/` — local report storage, SSE streaming, avatar proxy, HTTP
  helpers
- `public/` — `index.html`, `styles.css`, `app.js`
- `tests/` — mocked provider and loopback server tests

## Test

```bash
npm test
```

Tests use mocked providers and loopback HTTP only; they do not query real
accounts or third-party services.
