# Stranger Test — Target File: Missing Items (Phases 1–4) & New Phases (5–12)

Generated from a code and test audit against [app-target-of-features.md](./app-target-of-features.md) on repo version `0.7.1` (`1135793`).

> **Testing rule (applies to every item below):** Use **real data only** — no placeholders or mock data. Mark a test as **passed** only when it has genuinely executed, succeeded, and been verified against an independent source. Skipped, unrun, or stand-in-only checks stay marked unverified.

---

## Current Verification Snapshot (Verified Now)

| Check | Result | Detail |
|---|---|---|
| `npm install` + `npm run build` | **PASS** | Installed `pg` and `@types/pg`; `tsc -p tsconfig.json` exited 0 cleanly. |
| Phase 6 TypeScript build | **PASS** | `npm run build` after the Phase 6 implementation exited 0. This verifies compilation only, not a live field-injection result. |
| Phase 6 live canary probe | **NOT RUN** | No authorized Phase 6 scope, actor token, restore-role token, or canary row is configured in this workspace. |
| Fixed Phase 1–4 + 0.7.1 regression tests | **PASS** | `guard.test.js`, `hardening.test.js`, `budget.test.js`, `anon-cli.test.js`, and new `review-fixes.test.js`: **70 passed, 0 failed, 0 skipped**. |
| `test/review-fixes.test.ts` | **PASS (added)** | Created covering all 8 documented 0.7.1 fixes (`npm run test:review` passes). |
| Remaining Windows-only failures from initial full run | **ENV BLOCKED (12)** | Initial run had 297 pass / 19 fail / 2 skip; 7 failures are now fixed & passing (above). Remaining 12 are OS/binary limits on Windows: `anon-repro` (4, WSL `bash`), `cli.test` `sh | head` (1), `ledger.test` `SIGKILL` (3) & `symlink EPERM` (1), `recon-e2e` `zip ENOENT` (2), `recon-guard` `mode & 0o077` (1). |
| Local PostgreSQL 16+ | **MISSING** | `pg_config` not on `PATH` and `C:\Program Files\PostgreSQL` does not exist. `test/anon-lab.test.ts`, `anon-classify.test.ts`, and `anon-sensitivity.test.ts` skip honestly until PG 16+ is available (`pg-lab.ts:79` also uses `unix_socket_directories`). |
| Live Supabase test (`test/anon-live.test.ts`) | **NOT RUN** | Requires `STRANGER_TEST_LIVE_SCOPE` and `STRANGER_TEST_LIVE_URL` (optional `STRANGER_TEST_LIVE_EXPECT`). |
| Git tree | **NOTE** | `app-target-of-features.md` and `TARGETS-MISSING-AND-PHASE-5-12.md` are untracked; Part A edits are uncommitted. |

---

## Part A — Missing, Broken & Incomplete Items in Existing Phases (1–4)

### A0. Immediate Repo / Build / Test Debt (fix before or alongside Phase 5)
- [x] **Install missing dev dependencies (`pg`, `@types/pg`)** so `npm run build` compiles cleanly.
- [x] **Restore or recreate `test/review-fixes.test.ts`** covering the 0.7.1 fixes and verify it passes (8/8 passed).
- [x] **Fix stale 0.7.1 assertions + Windows ESM/CLI bugs** in existing tests:
  - `test/guard.test.ts`: `other.supabase.co` → `PlatformBlockedError`; `HEAD /rest/v1/profiles` requires `limit<=3`.
  - `test/hardening.test.ts`: `Prefer: count=exact` refused; `count=estimated` allowed.
  - `test/budget.test.ts`: use `new URL(...).href` instead of `fileURLToPath` for cross-platform ESM `import()`.
  - `test/anon-cli.test.ts`: use `existsSync` instead of POSIX `test -f`.
- [x] **Sync stale `README.md` statements** (Phase 1–3 tests present, `--guess-tables` in `anon` synopsis, 39 fixed exposure probes, Windows POSIX note).
- [ ] **Provision real PostgreSQL 16+ for `test/anon-lab.test.ts`** (and ensure `pg-lab.ts` works on Windows or run in Linux/WSL/Docker — no skipped-as-passed claims).
- [ ] **Run `test/anon-live.test.ts` against a real authorized Supabase project** (real PostgREST + real gateway, including `sb_publishable_` opaque key and `Prefer: count=estimated` / `count=planned`).
- [ ] **Optional: run full POSIX-only tests** (`anon-repro`, `cli` pipe, `ledger` `SIGKILL`/symlink, `recon-e2e` `zip`, `recon-guard` `0o600`) in Linux/WSL/CI.

### A1. Phase 1 — Scope & Authorization Guard (`src/scope.ts`, `src/guard.ts`, `src/platform.ts`, `src/budget.ts`, `src/lock.ts`, `src/pinned.ts`, `src/resolve.ts`)
Core features are implemented. Remaining gaps to address (several block Phases 5–8 & 10):
- [ ] **Authenticated test-account / role session support (needed for Phase 5, 6, 8, 10):**
  - `/auth/v1` is unconditionally blocked (`src/platform.ts`). Either keep it blocked and add a first-class operator-supplied session token / role slot config (`anon`, `userA`, `userB`, `admin`, `tenant2`), OR add an explicitly scoped, opt-in auth path with hard safeguards.
  - Today the guard only blocks *secret-class* keys; it has no concept of labeled role tokens or cross-account safety guards.
- [ ] **Explicit allowlist for read-only `POST` operations (needed for Phase 4 GraphQL/RPC, Phase 5, Phase 8 storage list):**
  - Guard currently refuses all `POST` except `canary_write` to `/rest/v1/canary_*`. Add a scope-declared, read-only POST allowlist (e.g., `/graphql/v1` introspection/query, `/rest/v1/rpc/<fn>`, `/storage/v1/object/list/<bucket>`) with strict bounds.
- [ ] **Target registry gaps:**
  - Add explicit Firebase project declarations (Firestore / RTDB / Storage) if/when Firebase active checks are added.
  - Allow controlled `canary_write` targets on non-Supabase `api_bases` when explicitly declared for Phase 6 mass-assignment tests on custom APIs.
- [ ] **Known hardening limits to track:**
  - Offline `BLOCKED_HOSTS` and `MULTI_TENANT_BASES` lists instead of full Public Suffix List.
  - Deleting `<scope>.usage.json` or modifying `authorization`/`window` resets budget.
  - Authorization JSON is self-declared (no external proof of domain control).

### A2. Phase 2 — Evidence & Redaction (`src/ledger.ts`, `src/ledger-format.ts`, `src/recorder.ts`, `src/redact.ts`, `src/minimize.ts`, `src/purge.ts`)
Core features are implemented. Remaining gaps:
- [ ] **Hash-of-unredacted-body caveat:** `bodySha256` hashes the raw body, which could let someone with the ledger confirm a guess for tiny predictable responses. Consider keyed HMAC (per-engagement) or documenting clearly as residual risk in Phase 11.
- [ ] **Redaction coverage gaps:**
  - Phone numbers without `+` as strings outside phone-named fields.
  - Short unlabelled secrets (<32 chars), base64 secrets containing `+` or `/`, `Basic` auth headers.
  - ≤6-digit integers outside id-named fields; obfuscated emails; look-alike Unicode; cards with ≥20 digits or mixed separators.
- [ ] **Large-bundle redaction performance:** `redact.ts` masks the entire body of multi-MB JS bundles even though only length is stored.
- [ ] **Auto-purge lifecycle:** `purge` is currently manual CLI only; wire optional post-delivery verification/trigger in Phase 11 report delivery workflow.
- [ ] **Durability & Windows perms:** Directories are not `fsync`ed, and `0o600` file modes are no-ops on Windows (document or apply Windows ACL hardening if needed).
- [ ] **Ledger truncation protection:** Ensure Phase 11 embeds `ledger.head()` (`seq` + `sha256`) in every delivered report.

### A3. Phase 3 — Recon & Inventory (`src/recon/`)
Core features are implemented. Remaining gaps:
- [ ] **Non-Supabase secret reporting:** `extract.ts` / `inventory.ts` only report Supabase keys in `secretClassKeys`; other provider secrets (Stripe `sk_live_`, OpenAI, Anthropic, AWS, DB URLs) are redacted on disk instead of emitted as findings (finish in **Phase 9**).
- [ ] **Sitemap index recursion:** Sitemap indexes are detected and skipped under `notTested` (`src/recon/recon.ts:326`). Add bounded child-sitemap fetching.
- [ ] **Additional framework/builder fingerprints & tests:** Currently tested only on a Vite 5 production build and rxjs 7.8.2 bundle. Add real production build tests for **Next.js (App & Pages)**, **webpack**, **CRA**, and **Bolt** bundle markers (not only `*.bolt.host`).
- [ ] **Vendor API path noise filtering:** Only `/api/broadcast` (from `realtime-js`) is filtered. Audit real Next.js/Supabase/Firebase bundles for other library-internal `/api/*` strings.
- [ ] **Source-map reconstruction:** Currently extracts paths, counts, `sourcesContent` presence, home-dir leaks, and scans embedded first-party source in memory. Decide whether Phase 9/11 also needs a structured summary of leaked modules/secrets without persisting raw source code.
- [ ] **Chunked `HEAD` baseline gap:** Catch-all comparison cannot match a chunked `HEAD` response with no `content-length` and no body.
- [ ] **Dynamic `import()` / runtime table names:** Static scan misses computed paths and `from(tableName)`. Document clearly as `notTested` in Phase 11.

### A4. Phase 4 — Anonymous Access / Stranger Test (`src/anon/`)
Core features are implemented. Remaining gaps:
- [ ] **Unverified against real targets/statuses:**
  - Real hosted **Supabase** + real **PostgREST** (currently tested only via `pgrst-standin.ts` over real Postgres).
  - Opaque `sb_publishable_` key against a real gateway.
  - Real `429` and `5xx` responses.
  - `--endpoints` against a real app.
  - `Prefer: count=planned` / `count=estimated` against a real PostgREST.
- [ ] **Untested anon surfaces:**
  - **GraphQL (`/graphql/v1`)** anonymous queries/introspection (blocked — requires guard read-only POST support).
  - **Next.js Server Actions** anonymous calls (blocked — POST).
  - **POST-based RPC functions** (currently only GET `/rest/v1/rpc/<name>` with no args; functions requiring args stay `INCONCLUSIVE: needs_arguments`).
  - **Firebase** anonymous reads (Firestore rules, Realtime Database `.json`, Firebase Storage).
  - **Storage buckets** (covered in Phase 8).
- [ ] **Reproduction builder extensions (`src/anon/repro.ts`):** Currently builds GET `curl` with `$ANON_KEY` only. Extend `RequestSpec` for POST body, auth role env vars (`$USER_A_TOKEN`, `$USER_B_TOKEN`, etc.), and GraphQL/RPC shapes for Phases 5–8.
- [ ] **Sensitivity classifier gaps (`src/anon/sensitivity.ts`):** Still list/shape-based; misses opaque column names containing unstructured PII or unsupported national IDs/passports.
- [ ] **Empty-table ambiguity (`200 []`):** Currently `NOT_READABLE` with caveat; cross-link automatically with Phase 7 RLS coverage check when repo/DB access is present.

---

## Part B — New Phases to Build (Phases 5–12)

Legend from spec: `B` = URL only · `R` = repo/DB access · `P` = test accounts/canary data.

### Phase 5 — Two-Account Isolation (`P`) — **IMPLEMENTED (GET-only; live/PG RLS pending)**
*Goal: Prove whether a logged-in user can read or change another user's or another tenant's data.*
- [x] **Role account setup (`src/isolation/config.ts`, `src/isolation/run.ts`):** Registers `anon`, `user_a`, `user_b`, `admin_test_org`, `tenant_2` via `tokenEnv`/`apiKeyEnv` (preferred) or in-memory tokens; refuses secret-class keys (`service_role`, `sb_secret_`, `postgres`, etc.) at load; fingerprints credentials only; runs per-role control checks so expired/invalid tokens never produce fake `BLOCKED` verdicts.
- [x] **Horizontal IDOR probe (`src/isolation/run.ts`, `src/isolation/classify.ts`):** `user_a` requests `user_b`'s declared canary object by swapping IDs/filters; verifies `user_b` positive baseline first and checks canary ID overlap in memory.
- [x] **Vertical privilege probe:** Regular user (`user_a` / `anon`) calls admin routes, tables, or RPCs (with optional `admin_test_org` baseline).
- [x] **Tenant boundary probe:** Member of org 1 requests org 2's canary records (with `tenant_2` baseline and optional `Accept-Profile` schema).
- [x] **Direct-API bypass probe:** Replays UI-hidden calls straight at the backend from config + optional Phase 3 `--inventory` auto-discovery (POST/GraphQL/Server Actions honestly listed in `notTested`).
- [x] **Reproduction & evidence (`src/anon/repro.ts`, `src/isolation/report.ts`):** Emits `curl` reproductions with `$USER_A_TOKEN` / `$ANON_KEY` env vars, records every hop in the Phase 2 hash-chained ledger (`iso.*` correlation IDs), redacts and leak-checks all tokens and row values.
- [x] **CLI & exports:** `stranger-test isolate <scope.json> <isolation.json> [--inventory <file>] [--max-requests N] [--out <file>]` + `src/index.ts` exports + `npm run test:phase5`.
- [x] **Real-data HTTP/JWT test (`test/isolation-e2e.test.ts` + `test/isolation-no-direct-network.test.ts`):** Verified against real SHA-256-checked rows from `test/real/data/titanic.csv`, real HS256 JWTs, real local HTTP server verifying signatures and enforcing/omitting authz rules, real Phase 1 guard, real Phase 2 ledger (`25/25` passing including AST network tripwire).
- [ ] **Real PostgreSQL RLS & live Supabase verification:** Still pending PostgreSQL 16+ installation / live staging credentials (not marked passed).
- [ ] **Write-path (`POST`/`PUT`/`PATCH`/`DELETE`) privilege probes:** Not sent yet; guard keeps writes restricted to declared `canary_*` tables.

### Phase 6 — Property-Level & Mass Assignment (`P`)
*Goal: Prove whether clients can overwrite privileged fields or read hidden sensitive fields.*
- [x] **Field-injection update probe (`src/mass-assignment/run.ts`):** Sends operator-supplied fields and values only to an existing row in a scope-declared `canary_*` table. Requires an actor role plus a real restore-role positive control; service-role and secret-class credentials remain refused by the Phase 5 config loader. Create requests are explicitly not tested.
- [x] **Stored-record diff and cleanup (`src/mass-assignment/run.ts`):** Re-reads the live canary row, compares each injected property in memory, reports field names and `PERSISTED` / `NOT_PERSISTED` / `INCONCLUSIVE`, restores every changed field, and verifies the restored values. IDs and row values do not enter the report.
- [x] **Response over-exposure trace (`src/mass-assignment/run.ts`):** With a real Phase 4 report and supplied real UI source/bundles, checks sensitive returned field names against textual bundle references. This is a static trace, not proof that a referenced field is visibly rendered.
- [ ] **Real-data tests:** Not run. No authorized Phase 6 canary scope, actor credential, or restore-role credential is configured in this workspace. A build is not counted as a live-data test; verified staging data is still required.

### Phase 7 — Supabase Internals (`R`) — **IMPLEMENTED (offline SQL/advisor/server audit verified; live `pg_*` pending)**
*Goal: Explain root causes and eliminate blind spots (e.g., `200 []` empty vs RLS-protected).*
- [x] **Advisor ingest (`src/internals/advisor.ts`):** Parses Supabase Security Advisor JSON exports (array, `{ lints }`, `{ result }`, `{ data }`), mapping `0013` (RLS disabled), `0007` (policy without RLS), `0010` (security definer view), `0011`, `0014`, `0016`, `0024`.
- [x] **RLS coverage check (`src/internals/sql.ts`):** Parses SQL migrations to list exposed tables with RLS disabled (`0013`/`0007`) or missing per-operation policies (`SELECT`, `INSERT`, `UPDATE`, `DELETE`). Cross-references Phase 4's `200 []` caveats (`src/internals/run.ts`).
- [x] **Policy logic review (`src/internals/sql.ts`):** Flags missing `WITH CHECK`, explicit/omitted `TO public`, `USING (true)` / `WITH CHECK (true)` / `OR true`, unsafe `auth.uid()` inequality without `IS NOT NULL`, and user-editable `user_metadata` claims.
- [x] **View bypass check (`src/internals/sql.ts`):** Detects views missing `security_invoker = true` (`0010`) and exposed materialized views (`0016`).
- [x] **Definer function check (`src/internals/sql.ts`):** Detects `SECURITY DEFINER` functions with unpinned `search_path` (`0011`) or exposed to `anon`/`public`.
- [x] **Grant hygiene (`src/internals/sql.ts`):** Audits `GRANT` privileges and `ALTER DEFAULT PRIVILEGES` targeting `anon`/`authenticated`/`public`.
- [x] **Secret-key path audit (`src/internals/secret-paths.ts`):** Scans server/Edge Function source code for `service_role` / `sb_secret_` / `SUPABASE_SERVICE_ROLE_KEY` paths without an explicit authorization check (never stores raw secret values).
- [x] **CLI & exports:** `stranger-test internals <scope.json> [--advisor <file>] [--sql <file-or-dir>]... [--server <file-or-dir>]... [--anon-report <file>] [--out <file>]` + `src/index.ts` exports + `npm run test:phase7`.
- [x] **Real-data tests (`test/internals-e2e.test.ts`, `test/internals-no-direct-network.test.ts`):** Verified against the real Qualia Supabase migration (`test/real/qualia/supabase/migrations/`), SQL DDL patterns, advisor JSON lints, server code paths, Phase 4 cross-referencing, and AST network tripwire (**18/18 passing**).
- [ ] **Live PostgreSQL system catalog (`pg_class`, `pg_policies`, `pg_proc`) inspection:** Pending PostgreSQL 16+ / direct DB access.

### Phase 8 — Storage & Realtime (`B`, `B/P`, `R`) — **IMPLEMENTED (offline policy + signed-URL + GET object probes verified; live POST list & WS pending)**
*Goal: Verify storage objects and realtime channels cannot leak foreign or private data.*
- [x] **Private object fetch & signed-URL checks (`src/storage/run.ts`, `src/storage/signed-url.ts`):** Requests private/public object URLs through guard & ledger without a session; decodes signed-URL JWT TTL (`exp - iat` vs 3600s threshold) and checks path guessability without ever leaking raw tokens.
- [x] **Storage policy review (`src/storage/policy.ts`):** Reviews `storage.buckets` (`public = true`) and `storage.objects` SQL policies for missing `bucket_id`, `TO public`, missing `WITH CHECK`, broad `SELECT` without `auth.uid()`, and missing `(storage.foldername(name))[1] = auth.uid()::text`.
- [x] **Realtime probe interface (`src/storage/types.ts`, `src/storage/run.ts`):** Defines `RealtimeAdapter` for caller-supplied channel subscription probes (`anon` and `user_b`) without importing `WebSocket` inside `src/`.
- [x] **CLI & exports:** `stranger-test storage <scope.json> [--sql <file-or-dir>]... [--signed-url <url>]... [--out <file>]` + `src/index.ts` exports + `npm run test:phase8`.
- [x] **Real-data tests (`test/storage-e2e.test.ts`, `test/storage-no-direct-network.test.ts`):** Verified against the real Qualia Supabase migration, real HS256 JWT signed URLs, real local HTTP server, Phase 1 guard, Phase 2 ledger, and AST network tripwire (**15/15 passing**).
- [ ] **Bucket listing probe (`POST /storage/v1/object/list/<bucket>`):** Not sent directly yet because Phase 1 guard refuses `POST` outside `canary_write` tables (listed in `notTested`).
- [ ] **Live Realtime WebSocket subscription test:** Requires an injected `realtimeAdapter` and live Supabase Realtime server (listed in `notTested`).

### Phase 9 — Secret Exposure (`B`, `R`) — **IMPLEMENTED (offline bundle/repo/history scanner verified)**
*Goal: Find real leaked credentials in shipped bundles, repos, and git history without false positives.*
- [x] **Bundle secret scan (`src/secrets/scan.ts`):** Scans public JS for `service_role`/`sb_secret_`, AI provider keys (OpenAI `sk-`/`sk-proj-`, Anthropic `sk-ant-`), Stripe secret (`sk_live_`/`sk_test_`/`rk_`), AWS (`AKIA`/`ASIA`), GitHub, Slack, and DB URLs (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`).
- [x] **Repo + history scan (`src/secrets/run.ts`):** Scans working tree files and exported git history patch entries (`{ commit, date, patch }`) without importing `child_process` inside `src/`. Raw secrets are fingerprinted (12-char SHA-256) and never written to disk/report.
- [x] **Key classifier (`src/secrets/scan.ts`):** Separates expected public/publishable keys (`anon` JWT, `sb_publishable_`, `pk_live_`/`pk_test_`, `phc_`, GA4, GTM) from critical secrets to prevent false positives.
- [x] **Exposure window (`src/secrets/run.ts`):** Computes `firstSeenCommit`/`firstSeenDate`, `removedInCommit`/`removedDate`, `stillPresent`, and `rotationUrgency` (`immediate` / `high` / `medium` / `none`).
- [x] **CLI & exports:** `stranger-test secrets <scope.json> [--bundle <file-or-dir>]... [--repo <file-or-dir>]... [--history <json-file>] [--out <file>]` + `src/index.ts` exports + `npm run test:phase9`.
- [x] **Tests (`test/secrets-e2e.test.ts`, `test/secrets-no-direct-network.test.ts`):** Verified against the real Vite bundle (`index-CWDGZ6G-.js`), dynamically constructed non-real secret fixtures, real HS256 JWTs, git history windows, zero raw secret leakage, and AST network tripwire (**13/13 passing**).

### Phase 10 — Auth & Session (`B`, `R`) — **IMPLEMENTED (cookie/cache/JWT/middleware-only/rate-limit verified)**
*Goal: Catch broken session handling, JWT flaws, auth bypasses, and missing abuse controls.*
- [x] **Cookie / token check (`src/auth/checks.ts`, `src/auth/run.ts`):** Inspects `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`) in memory without storing cookie values, scans JS bundles for tokens in `localStorage`/`sessionStorage`, and verifies `Cache-Control` headers on private pages.
- [x] **JWT validation check (`src/auth/checks.ts`):** Audits server code for `jwt.decode`/`decodeJwt` without verification, weak options (`alg: "none"`, `ignoreExpiration: true`), and trusting `user_metadata` claims.
- [x] **Rate-limit probe (`src/auth/run.ts`):** Bounded sequential GET rate-limit checks strictly within `maxRequests`, inspecting HTTP `429` and `Retry-After`/`RateLimit-*` headers.
- [x] **Middleware-only auth check (`src/auth/checks.ts`):** Flags route handlers and Server Actions performing backend/DB access without an inline auth check.
- [x] **CLI & exports:** `stranger-test auth <scope.json> [--bundle <file-or-dir>]... [--server <file-or-dir>]... [--out <file>]` + `src/index.ts` exports + `npm run test:phase10`.
- [x] **Tests (`test/auth-e2e.test.ts`, `test/auth-no-direct-network.test.ts`):** Verified against real local HTTP server through Phase 1 guard & Phase 2 ledger, zero cookie-value leakage, static checks, CLI flags, and AST network tripwire (**14/14 passing**).
- [ ] **Reset-flow POST/Host-header poisoning probe:** Not sent yet because guard forbids custom `Host` headers and non-canary `POST` (listed in `notTested`).

### Phase 11 — Report (`B`/`R`/`P` aggregation) — **IMPLEMENTED (verified JSON/Markdown/HTML export)**
*Goal: Turn verified evidence from Phases 3–10 into an accurate, client-ready, redacted deliverable.*
- [x] **Evidence grader (`src/report/build.ts`):** Assigns `PROVEN` / `TRACED` / `LEAD` / `UNVERIFIED` per finding strictly from evidence type.
- [x] **Severity engine (`src/report/scoring.ts`):** `data sensitivity × exposure × auth required` with hard caps (live/still-present secret or proven cross-tenant/cross-account read = `critical`) and CWE mapping.
- [x] **Executive one-pager (`src/report/build.ts`, `src/report/render.ts`):** Plain-language headline, counts, top findings, business impact, and copy-paste reproductions.
- [x] **Not-tested section:** Automatically aggregates `notTested` across Phases 3–10.
- [x] **Scope appendix + export (`src/report/render.ts`, `src/report/command.ts`):** Attaches authorization ref, window, environment, limits, **ledger `head()` (`seq` + `sha256`)**, and exports redacted JSON, Markdown, or self-contained print-ready HTML (PDF via browser print).
- [x] **CLI & exports:** `stranger-test report <scope.json> [--inventory <f>] [--anon <f>] [--isolation <f>] [--mass-assignment <f>] [--internals <f>] [--storage <f>] [--secrets <f>] [--auth <f>] [--format json|md|html] [--out <file>]` + `src/index.ts` exports + `npm run test:phase11`.
- [x] **Tests (`test/report-e2e.test.ts`, `test/report-no-direct-network.test.ts`):** Verified hard caps, real Qualia SQL + secret + anon + isolation aggregation, redaction, ledger head anchoring, Markdown/HTML export, CLI flags, and AST network tripwire (**14/14 passing**).

### Phase 12 — Fix, Retest & CI — **IMPLEMENTED (verified patches, retest differ, SARIF 2.1.0, GitHub Action)**
*Goal: Close findings with verifiable fixes and prevent regressions.*
- [x] **Patch PR builder (`src/fix/fixer.ts`):** Generates minimal fix + one regression test per finding and a combined PR Markdown deliverable (`stranger-test fix`).
- [x] **Config fixer (`src/fix/fixer.ts`):** Generates corrected RLS policies, storage bucket/folder-ownership policies, `security_invoker = true` views, materialized-view revokes, pinned `search_path` for `SECURITY DEFINER` functions, and credential rotation checklists.
- [x] **Retest differ (`src/fix/retest.ts`):** Deterministic before/after diff across `AuditReport`s (`FIXED` / `STILL_OPEN` / `NEW` / `INCONCLUSIVE`); `stranger-test retest` exits `1` on critical/high regressions.
- [x] **CI gate (`src/fix/sarif.ts`, `.github/workflows/stranger-test-gate.yml`):** GitHub Action workflow running checks on push/PR and exporting valid **SARIF 2.1.0** for GitHub Code Scanning (`stranger-test sarif`).
- [x] **CLI & exports:** `stranger-test fix|retest|sarif` + `src/index.ts` exports + `npm run test:phase12`.
- [x] **Tests (`test/fix-e2e.test.ts`, `test/fix-no-direct-network.test.ts`):** Verified SQL patches, rotation checklists, before/after diffs & regressions, SARIF 2.1.0 schema output, CLI commands, and AST network tripwire (all **83/83** Phases 5–12 + tripwire tests passing).

---

## Recommended Execution Order

1. **Stabilize Phases 1–4 first (Part A0):** `npm install`, restore/verify `test/review-fixes.test.ts`, run all 26 test files, fix any 0.7.1 assertion drift, sync `README.md`.
2. **Guard prerequisites for Phase 5:** Add operator-supplied role token slots + scoped read-only `POST` allowlist (A1) and extend `RequestSpec`/`repro.ts` for authenticated/POST requests (A4).
3. **Build Phase 5 (Two-account isolation)** — say **"start phase 5"** when ready.
4. Continue sequentially: Phase 6 → 7 → 8 → 9 → 10 → 11 → 12.
