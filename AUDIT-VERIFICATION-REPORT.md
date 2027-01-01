# AUDIT-VERIFICATION-REPORT

Generated: `2027-01-01T15:18:08Z`  
Project: `stranger-test` (`leak-audit`) v`0.8.0` — Big Mode only  
MCP Server: `stranger-test-big-mode` (stdio JSON-RPC 2.0, protocol `2025-03-26`, **30 tools**)

---

## 1. Executive Summary

This report documents an independent code review, security review, bug fixes, universal test suite verification (`test/unit/universal-audit.test.ts`), and a fresh **MCP-only** live audit against `https://any-book.vercel.app/`.

| Category | Passed | Failed | Skipped | Blocked |
| --- | ---: | ---: | ---: | ---: |
| Automated regression & universal suite (`npm test`) | **40** | **0** | **0** | **0** |
| Fresh live MCP audit (`https://any-book.vercel.app/`) | **4** phases (`recon`, `web`, `auth`, `dns`) | **0** | **11** (unneeded/unprovided/unauthorized inputs) | **0** |
| Prior live MCP run encountering Vercel checkpoint | **1** (`dns`) | **0** | **1** (`firebase:anybook-a5632`, unauthorized) | **2** (`web`, `auth`) |

**Key outcome:** All **40/40** automated tests pass, **0** failures, **0** unresolved crashes, and the fresh live MCP audit completed cleanly with a verified hash-chained ledger (`ok: true`, `entries: 20`, `requests: 19`, `failures: 0`, `head.seq: 19`, `sha256: 984b9b57eb4e7dbd5da3c30db01875676023558b7b9eaea2ee02acb0b5b3c4fc`).

Results below strictly separate **Real Live-Target Results**, **Controlled Fixture Results**, and **Automated Regression Results**.

---

## 2. Code Review Findings

Reviewed modules: `src/security/waf.ts`, `src/security/auth-context.ts`, `src/auth/conditional.ts`, `src/auth/run.ts`, `src/auth/checks.ts`, `src/recon/fetcher.ts`, `src/recon/recon.ts`, `src/recon/inventory.ts`, `src/web/command.ts`, `src/firebase/audit.ts`, `src/detect/stack.ts`, `src/agent/planner.ts`, `src/agent/executor.ts`, `src/agent/llm.ts`, `src/guard.ts`, `src/mcp/server.ts`, `src/mcp/tools.ts`, `src/audit/command.ts`, `src/report/build.ts`, `src/report/render.ts`, `src/report/command.ts`, `src/report/types.ts`, and `src/scope.ts`.

Findings identified during independent inspection:

1. **Duplicated WAF header lists & missing providers**: `WAF_CHALLENGE_HEADERS` was duplicated across `src/auth/conditional.ts` and `src/web/command.ts`, and lacked coverage for DataDome, Imperva, PerimeterX, Sucuri, and Cloudflare `cf-chl-bypass`.
2. **Firebase Storage prefix over-match**: `isFirebaseTargetInScope` in both `src/guard.ts` and `src/security/auth-context.ts` allowed `bucket.startsWith("${proj}-")`, which could authorize a sibling project bucket (e.g., authorizing `my-app-12345` would allow `my-app-12345-prod`).
3. **Recon did not stop on WAF challenges**: `src/recon/recon.ts` could spend budget probing scripts/paths after receiving a WAF challenge response on the root page.
4. **Redirect loops in fetcher**: `src/recon/fetcher.ts` did not track visited URLs across redirect hops.
5. **Noisy `externalHosts` entries**: `src/recon/recon.ts` could record invalid single-letter pseudo-hosts (`a`, `n`, `x`) parsed from minified script text.
6. **Stale planner output in `audit/command.ts`**: Step 7 (`ai`) read `plan.actions` instead of the refreshed `adaptivePlan.actions`.
7. **HTTP `429` not classified as unavailable/rate-limited**: `classifyAccessResponse` and `detectAuthRequirement` did not classify HTTP `429` as `network_or_server_failure` with `authRequirement: "unknown"`.
8. **MCP `audit_big_mode` returned `ok: true` for blocked/incomplete audits**: Incomplete audits must not report `ok: true` / complete.
9. **MCP `redactDeep` corrupted `sha256` ledger hashes**: `src/mcp/server.ts` redacted the 64-hex `head.sha256` field in `evidence_verify` as `[token]`.
10. **Duplicate `Next.js` stack entry**: `src/detect/stack.ts` emitted both `id: "nextjs"` (from headers) and `id: "next_js"` (from `inventory.stack`).
11. **False-positive HIGH `Cache-Control` finding on public `/`**: `src/auth/run.ts` ran `analyzeCacheHeaders` unconditionally on `--inspect-url`, flagging public unauthenticated homepages without session cookies as high-severity private cache leaks.
12. **Auth assessment missed `inventory.blockedByWaf`**: When `recon` halted early on a WAF challenge and `web` was skipped, `detectAuthRequirement` needed to read `inventory.blockedByWaf` directly so it still returned `auditStatus: "blocked"` and `authRequirement: "unknown"`.

---

## 3. Bugs Discovered and Fixes Applied

| # | File(s) | Fix Applied |
| --- | --- | --- |
| 1 | `src/security/waf.ts`, `src/auth/conditional.ts`, `src/web/command.ts`, `src/recon/recon.ts` | Centralized WAF/anti-bot detection into `detectWafChallenge` / `hasWafChallengeHeaders` covering Vercel, Cloudflare, AWS WAF, DataDome, Imperva, PerimeterX, and Sucuri (requiring block status codes for `x-sucuri-id` / `x-iinfo`). |
| 2 | `src/guard.ts`, `src/security/auth-context.ts` | Removed `bucket.startsWith("${proj}-")`; Firebase Storage scope matches only exact `proj`, `${proj}.appspot.com`, or `${proj}.firebasestorage.app`. |
| 3 | `src/recon/recon.ts`, `src/recon/inventory.ts`, `src/audit/command.ts` | Recorded `blockedByWaf`, `blockedReason`, and `page.headerNames`; stopped recon immediately on WAF challenge and skipped subsequent `web`, `auth`, live `ai`, and `isolate` probes against the blocked origin. |
| 4 | `src/recon/fetcher.ts` | Added `visited` set in `request()` to break redirect loops immediately. |
| 5 | `src/recon/recon.ts` | Filtered `externalHosts` to require valid dotted hostnames (`hostname.includes(".") && hostname.length >= 4`). |
| 6 | `src/audit/command.ts` | Switched Step 7 AI/MCP URLs from `plan.actions` to `adaptivePlan.actions`; passed real filtered response headers from `inventory.page.headerNames` into `detectStackAndEnvironment`. |
| 7 | `src/auth/conditional.ts` | Classified HTTP `429` as `network_or_server_failure` with `auditStatus: "degraded"` and `authRequirement: "unknown"`; checked `inventory.blockedByWaf` directly so blocked recon yields `blocked` / `unknown`. |
| 8 | `src/mcp/tools.ts` | Changed `audit_big_mode` to return `ok: result.auditStatus === "completed"` and `assessmentComplete: result.auditStatus === "completed"`. Enforced 8 MiB file-size cap in `stack_detect`. |
| 9 | `src/mcp/server.ts` | Replaced string-level JSON redaction with recursive `redactDeep` that preserves 64-hex `sha256` fields intact (matching `src/report/build.ts`). |
| 10 | `src/detect/stack.ts` | Added `canonicalProviderId` so `"Next.js"` / `"nextjs"` and `"Node.js"` / `"nodejs"` merge into one entry with combined evidence. |
| 11 | `src/auth/run.ts` | Scoped `analyzeCacheHeaders` to responses that set a session-like cookie or target a private/authenticated path (`/api/me`, `/account`, `/profile`, `/dashboard`, `/admin`, `/settings`, `/billing`, `/orders`, `/invoices`, `/messages`, `/auth`). |

---

## 4. MCP Architecture Verification

- **Server**: `stranger-test-big-mode` v`0.8.0` via `node dist/src/cli.js mcp --require-auth`
- **Protocol**: `2025-03-26` (also supports `2024-11-05`), framing supports both **NDJSON** and **`Content-Length`**.
- **Authentication**: Unauthenticated `tools/call` rejected with `AUTHORIZATION_MISSING` **before** schema validation. Wrong `initialize` bearer token rejected with JSON-RPC `-32001`.
- **Malformed framing**: Invalid JSON returns `-32700`, server remains live for subsequent `ping`, and shuts down cleanly on EOF.
- **Tool count**: **30 tools** verified via `tools/list`:
  `scope_init`, `scope_verify`, `guard_check`, `audit_big_mode`, `recon_scan`, `web_posture`, `auth_audit`, `dns_tls_audit`, `ai_mcp_audit`, `egress_audit`, `anon_access_check`, `isolation_check`, `mass_assignment_check`, `storage_audit`, `internals_audit`, `secrets_scan`, `deps_supply_chain`, `stack_detect`, `attack_plan_build`, `scope_authorize_firebase`, `firebase_audit`, `report_build`, `fix_plan`, `retest_diff`, `sarif_export`, `evidence_verify`, `evidence_purge`, `auth_lifecycle_assess`, `temp_account_run`, `ai_agent_run`.
- **Notifications**: Emitted **39** real `notifications/message` progress events during the live MCP audit, `stderr: null`.
- **No direct fallback**: Live verification communicated strictly over stdio JSON-RPC 2.0 to the MCP server.

---

## 5. WAF and Authentication Verification

Verified all five required access classifications (`src/auth/conditional.ts` + `src/security/waf.ts`):

- `application_auth_wall` — HTTP `401` (without WAF challenge headers)
- `waf_challenge` — Vercel, Cloudflare, AWS WAF, DataDome, Imperva, PerimeterX, Sucuri (including conflicting `401` + `cf-mitigated`)
- `authorization_failure` — backend HTTP `403` without WAF headers
- `application_access_denial` — web HTTP `403` without WAF headers
- `network_or_server_failure` — HTTP `429`, HTTP `5xx`, `0`, unreachable/`null`

On WAF detection:
- `recon` and `web` stop on **1 request** (zero subsequent `OPTIONS` / `auth` / origin probes).
- `auditStatus: "blocked"`, `authRequirement: "unknown"`, `needsAuthentication: "unknown"`, `recommendedStrategy: "blocked_by_waf"`.
- Previously collected evidence is preserved; `nextSteps` requests an authorized audit allowlist or unrestricted staging URL.
- `report.executiveSummary.headline` starts with `BLOCKED — ... (incomplete assessment, do NOT treat as a pass)`.

---

## 6. Infrastructure and Database Detection Results

Multi-provider support verified in `src/detect/stack.ts` and `src/agent/planner.ts`:
- **Hosting**: Vercel, Netlify, Cloudflare, AWS, Azure, Render, Railway, Fly.io, GitHub Pages, Firebase Hosting, self-hosted.
- **Backend**: Next.js (deduplicated), Nuxt, Remix, SvelteKit, Astro, React, Express, Fastify, NestJS, Node.js, Django, Python, Laravel, PHP, Rails.
- **Database**: Neon (PostgreSQL), Supabase (PostgreSQL), PostgreSQL, PlanetScale (MySQL), MySQL, MongoDB Atlas / MongoDB, Turso (libSQL), Firebase Firestore, Upstash Redis, Convex, Prisma ORM, Drizzle ORM.
- **Auth**: Supabase Auth, Clerk, Auth0, NextAuth/Auth.js, Firebase Auth, Better Auth, Lucia, Kinde, WorkOS, custom auth.
- **Storage**: Supabase Storage, AWS S3, Cloudflare R2, Firebase Storage, Vercel Blob, UploadThing, Cloudinary.
- **Firebase authorization**: `scope_authorize_firebase` expands `scope.targets.firebase_projects` strictly for the named project ID. Unauthorized `firebase_audit` returns `OUT_OF_SCOPE`; sibling project IDs remain `OUT_OF_SCOPE`; public project IDs/API keys are never scored as vulnerabilities by themselves; Firestore reads are bounded to `pageSize=1` and Storage listings to `maxResults=1`.

---

## 7. Universal Test Suite Results (Controlled Fixtures)

Command: `npm test` (executes `test/unit/universal-audit.test.ts` + all unit tests)

| Test Name | Result | Notes |
| --- | --- | --- |
| `Scenario A: standard public website (no auth, clean headers, DNS/TLS, stack detection)` | PASS | `auditStatus: clear`, `authRequirement: not_required`, self-hosted nginx detected, ledger verified |
| `Scenario B: authenticated application (HTTP 401 wall & protected routes trigger auth_required)` | PASS | `auditStatus: auth_required`, `application_auth_wall`, zero accounts created |
| `Scenario C: WAF-protected websites (Vercel, Cloudflare, AWS WAF, conflicting 401+WAF) stop immediately on 1 request` | PASS | Stopped at 1 request, `auditStatus: blocked`, `authRequirement: unknown`, MCP `audit_big_mode` returned `ok: false` |
| `Scenario D: restricted app (HTTP 403 without WAF) classifies as authorization_failure / application_access_denial` | PASS | Correctly separated from WAF challenges |
| `Scenario E: unavailable website (5xx, 429 rate limit, timeout, DNS failure, invalid cert, redirect loop)` | PASS | `429` degraded/unknown, `ENOTFOUND` `TransportError`, expired/untrusted cert flagged, redirect loop terminated early (`<= 4` hops) |
| `Scenario F: Cloudflare + Express + Neon PostgreSQL + Clerk + Cloudflare R2 stack & unknown stack` | PASS | Exact multi-provider detection, Next.js deduplication, unknown stack empty, Firebase prefix isolation verified |
| `Performance & reliability: MCP malformed frame handling, clean EOF shutdown, AI duplicate/stop guards, and redaction` | PASS | `-32700` recovery, clean EOF, `max_duplicate_blocks` stop after 2 blocked duplicates |

*(All Scenario A–F tests above are **controlled fixture tests**, separate from the real target results below.)*

---

## 8. Real Live-Target Test Results (`https://any-book.vercel.app/`)

Executed exclusively through the local stdio JSON-RPC 2.0 MCP server (`scratch/verify-universal-live.mjs`, `2027-01-01T15:17:58.091Z` → `2027-01-01T15:18:08.075Z`):

- **Simplified setup (`scope_init` + `scope_verify`)**: Accepted `{ target_url: "https://any-book.vercel.app/", authorized: true, max_requests: 40, max_requests_per_second: 2 }`; `environment: "auto"`, `firebase_projects: []`, `supabase_projects: []`.
- **Audit status**: `partial` (`ok: false`, `assessmentComplete: false` — honest because `firebase:anybook-a5632` and optional source/authenticated checks were not performed).
- **Completed checks**: `recon`, `web`, `auth`, `dns` (**0 failed**, **0 blocked** on this run).
- **Detected live stack**:
  - Hosting: **Vercel** (`confirmed` — hostname `.vercel.app`, header `x-vercel-id`, inventory)
  - Backend: **Next.js** (`confirmed` — deduplicated across `x-nextjs-*` header and `x-nextjs-prerender`), **React** (`confirmed`)
  - Database: **Firebase Firestore** (`confirmed`, project `anybook-a5632`, `out_of_scope` — **not contacted**)
  - Storage: **Firebase Storage** (`confirmed`, bucket `anybook-a5632.firebasestorage.app`, `out_of_scope` — **not contacted**)
  - Auth: **`unknown`** (empty array — not guessed)
  - External hosts: `vercel.live` (single-letter noise entries eliminated)
- **Verified live findings (10 total: 0 critical, 0 high, 0 medium, 5 low, 5 info — all `PROVEN`)**:
  - `F-001` (`low`, `web`, `CWE-693`): Content Security Policy was absent (`/`)
  - `F-002` (`low`, `web`, `CWE-16`): `X-Content-Type-Options` was absent or not `nosniff` (`/`)
  - `F-003` (`low`, `web`, `CWE-1021`): No framing restriction was observed (`/`)
  - `F-004` (`info`, `web`, `CWE-16`): `Permissions-Policy` was absent (`/`)
  - `F-005` (`info`, `web`, `CWE-16`): `Referrer-Policy` was absent (`/`)
  - `F-006` (`info`, `web`, `CWE-16`): Server technology headers are exposed (`/`)
  - `F-007` (`info`, `web`, `CWE-942`): CORS allows every origin (`/`)
  - `F-008` (`low`, `dns`, `CWE-290`): SPF TXT record is missing (`any-book.vercel.app`)
  - `F-009` (`low`, `dns`, `CWE-290`): DMARC record is missing (`_dmarc.any-book.vercel.app`)
  - `F-010` (`info`, `dns`, `CWE-295`): CAA record is absent (`any-book.vercel.app`)
- **Negative checks (live MCP session)**:
  - `firebase_audit` on unauthorized `anybook-a5632`: **`OUT_OF_SCOPE`**
  - `guard_check` on `https://other-unapproved.example/`: **`OUT_OF_SCOPE`**
- **Evidence ledger (`evidence_verify`)**: `ok: true`, `entries: 20`, `requests: 19`, `failures: 0`, `tornTail: false`, `problems: []`, `head: { seq: 19, sha256: "984b9b57eb4e7dbd5da3c30db01875676023558b7b9eaea2ee02acb0b5b3c4fc" }`.
- **Skipped / pending checks**: `firebase:anybook-a5632` requires explicit authorization via `scope_authorize_firebase`; source/lockfile/SQL/browser-capture checks were not supplied; `isolate` was not triggered because no unauthenticated `401`/`403` endpoints were observed.
- **Note on prior live WAF run**: An earlier live run against `https://any-book.vercel.app/` triggered Vercel's HTTP `403` anti-bot checkpoint (`x-vercel-challenge-token`, `x-vercel-mitigated`); the scanner stopped at 1 request (`optionsStatus: null`), set `auditStatus: "blocked"` and `authRequirement: "unknown"`, and did not attempt any bypass.

---

## 9. Security and Scope Verification

- Simplified scope setup (`target_url` + `authorized: true`) rejects legacy owner fields and unconfirmed scopes.
- HTTPS-only, public-IP-only, no non-default ports, no credentials in URLs, strict host/API/project matching.
- Secret keys (`sb_secret_`, `service_role`) refused in guard, env-key loader, and isolation config.
- `temp_account_run` refused without explicit `temp_account_test` permission (`ACTION_NOT_ALLOWED`); log/audit/security paths blocked from deletion; cleanup verified with `fullyClean` reporting.
- `firebase_audit` refused unless exact project ID is authorized in `scope.targets.firebase_projects`; sibling bucket prefix over-match removed.
- Hash-chained evidence ledger intact with uncorrupted SHA-256 verification.

---

## 10. Performance and Reliability Results

- `npm test` (build + all **40** unit, fixture, PostgreSQL PGlite, stdio MCP, and live Groq `qwen/qwen3.8-27b` tests): **47.9s total, 40/40 passed**.
- Live MCP universal audit on `https://any-book.vercel.app/`: **9.98s total**, 19 bounded HTTP requests (well under cap of 40), 39 progress notifications, zero errors on stderr.
- Redirect loops terminate early via `visited` URL tracking; malformed JSON-RPC recovers cleanly; AI loop blocks duplicate calls and enforces `maxSteps`, `maxConsecutiveErrors`, and `maxDuplicateBlocks`.

---

## 11. Failed Tests and Unresolved Issues

- **Automated tests failed**: **0**
- **Unresolved code issues**: **0**
- *(Historical test run caught 2 failures in `universal-audit.test.ts` Scenario C and `waf-and-firebase.test.ts` before `detectAuthRequirement` read `inventory.blockedByWaf`; fixed and re-verified at 40/40 passing.)*

---

## 12. Remaining Limitations

1. **Firebase project `anybook-a5632` not yet audited live**: Requires explicit authorization via `scope_authorize_firebase` before any Firestore/Storage request is sent.
2. **Playwright not installed**: Live SPA browser crawling and outbound vendor egress capture were skipped cleanly.
3. **Source code / lockfile / SQL catalog not supplied**: Server-side dependency CVEs, middleware-only auth, and secret-repo scans were skipped rather than guessed.
4. **External subdomain DNS records**: `missing_spf`, `missing_dmarc`, and `missing_caa` on `any-book.vercel.app` apply to a Vercel-managed subdomain and are informational unless email is sent from that subdomain.
5. **Intermittent Vercel anti-bot challenge**: Automated requests to `.vercel.app` deployments may receive HTTP `403` checkpoints; the scanner respects them and marks the audit `blocked` with `authRequirement: "unknown"`.
6. **Native MCP registration**: This session connects to the local `stranger-test-big-mode` server over spawned stdio JSON-RPC 2.0 rather than a pre-registered Antigravity host plugin.

---

## 13. Final Assessment

**PASS (code, security controls, universal test suite, and live MCP-only audit verification).**

- `npm test`: **40 passed, 0 failed, 0 skipped**.
- Live target `https://any-book.vercel.app/`: completed via MCP-only workflow with honest `partial` status, accurate stack detection (`Vercel`, deduplicated `Next.js`, `React`, `Firebase Firestore`, `Firebase Storage`), **10** confirmed hardening findings (**0** false-positive highs), explicit Firebase authorization gating, and verified hash-chained ledger integrity.
