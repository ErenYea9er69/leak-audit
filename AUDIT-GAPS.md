# AUDIT-GAPS.md

| ID | P | effect | file:line |
|---|---|---|---|
| G-01 | P0 | Broken SQL fixes fail to execute or leave permissive policies active | src/fix/fixer.ts:42-99 |
| G-02 | P0 | `mass-assignment` labels expired-JWT/WAF `401`/`403` writes as `PROTECTED` | src/mass-assignment/run.ts:305-309 |
| G-03 | P0 | `mass-assignment` exits `0` and sets `complete: true` when canary DB cleanup fails | src/mass-assignment/run.ts:356; src/mass-assignment/command.ts:116 |
| G-04 | P0 | `retest` marks every finding `FIXED` when a module is omitted from the second run | src/fix/retest.ts:6-22 |
| G-05 | P0 | `mass-assignment` swallows `RedactionError` after a live `PATCH` write | src/mass-assignment/run.ts:25,150-159 |
| G-06 | P0 | No stop-and-notify on live PII/health/credential exposure during scans | src/anon/run.ts:110-165 |
| G-07 | P0 | HTML report omits `reproductionCurl`, `remediation`, and `impact` for every finding | src/report/render.ts:71-120 |
| G-08 | P0 | `storage` and `auth` live probes are unreachable from the CLI | src/storage/command.ts:69-74; src/auth/command.ts:75-79 |
| G-09 | P0 | CI gate never runs `anon`, never runs `retest`, and always exits `0` on critical findings | .github/workflows/stranger-test-gate.yml:29-36; src/fix/command.ts:68-78 |
| G-10 | P0 | `purge` is manual-only, leaves report/inventory/ledger files on disk, and accepts any 1-byte file | src/purge.ts:65-79; src/cli.ts:163-167 |
| G-11 | P0 | Live `POST`-based attack surfaces are unimplemented (GraphQL, server actions, storage list, POST RPC) | src/guard.ts:269-279; src/storage/run.ts:154; src/anon/run.ts:456-458 |
| G-12 | P0 | Realtime leak probe is an interface stub with zero implementation in `src/` | src/storage/run.ts:167-177 |
| G-13 | P0 | Live PostgreSQL catalog inspection (`pg_class`/`pg_policies`/`pg_proc`) is not implemented | src/internals/run.ts:105-110; src/internals/command.ts:102-112 |
| G-14 | P0 | Password-reset flow probe (expiry, reuse, enumeration, Host poisoning) is not implemented | src/auth/run.ts:127 |
| G-15 | P0 | `git` history secret scan has no git runner and miscomputes `stillPresent` on history-only/re-added secrets | src/secrets/run.ts:87,97,106-140; src/secrets/command.ts:87-96 |
| G-16 | P1 | Multiple `Set-Cookie` headers are collapsed into one string, hiding insecure flags on cookies 2+ | src/guard.ts:441; src/auth/run.ts:81-86 |
| G-17 | P1 | Mid-run expired session on non-PostgREST APIs is classified as `BLOCKED` | src/isolation/classify.ts:158-167; src/isolation/run.ts:200-241 |
| G-18 | P1 | `secret-paths.ts` suppresses `service_role` findings whenever `authorization` appears anywhere in the file | src/internals/secret-paths.ts:13-19,30-34 |
| G-19 | P1 | `sql.ts` marks a view `revokedFromPublicApi` on any `REVOKE`, including `REVOKE INSERT` | src/internals/sql.ts:464-478 |
| G-20 | P1 | `sql.ts` hardcodes `EXPOSED_SCHEMAS` to `public` only | src/internals/sql.ts:7,509-569 |
| G-21 | P1 | `anon` public catalog tables with `sensitivity.level === "none"` are inflated to `HIGH` severity | src/report/build.ts:109-111; src/report/scoring.ts:24-35 |
| G-22 | P1 | `storage/policy.ts` flags any bucket whose VALUES clause contains the substring `true` as public | src/storage/policy.ts:108-117 |
| G-23 | P1 | `auth/checks.ts` accepts unsafe `getSession()` as valid server auth and ignores Express/Hono/Edge routes | src/auth/checks.ts:130,185-188 |
| G-24 | P1 | `auth/run.ts` sends `GET` to login/reset endpoints and reports `404`/`405` as `no_rate_limit_observed` | src/auth/run.ts:95-120 |
| G-25 | P1 | `mass-assignment` hardcodes `public` schema, skips hidden/non-`SELECT *` columns, and only checks top-level injected strings in leak scan | src/mass-assignment/run.ts:49-51,219,340 |
| G-26 | P1 | `isolation/run.ts` treats failed/unknown role control checks as usable roles | src/isolation/run.ts:205-238 |
| G-27 | P1 | `mass-assignment` over-exposure regex matches short field names in minified framework code | src/mass-assignment/run.ts:119-125 |
| G-28 | P1 | `sql.ts` misses `GRANT ... ON ALL TABLES`, `ALTER FUNCTION ... SET search_path`, bare `WITH (security_invoker)`, overloaded functions, and `IS NULL OR` policies | src/internals/sql.ts:156-160,341,379-410 |
| G-29 | P1 | `storage/policy.ts` strips SQL inside single-quoted URLs containing `--` and misses multi-row `VALUES` / `UPDATE storage.buckets` | src/storage/policy.ts:8-30,108-112 |
| G-30 | P1 | `secrets/scan.ts` misses PEM/private keys, SendGrid, Twilio, Resend, `sbp_`, JWT secrets; flags doc placeholder DB URLs; skips `.py`/`.go`/`.rb`/`.tf`/Dockerfile | src/secrets/scan.ts:17-33; src/secrets/command.ts:11 |
| G-31 | P1 | Post-sleep `assertNotKilled()` and `assertWindow()` mutations survive all guard tests (dead coverage) | src/guard.ts:413-414 |
| G-32 | P1 | `guard.ts` does not scan write request bodies for secret-class keys; `PATCH` filter accepts `id=not.is.null` | src/guard.ts:276-278,323-348 |
| G-33 | P1 | `retest` key `${phase}:${object}:${cwe}` collides across multiple policies/secrets on the same object | src/fix/retest.ts:6-13 |
| G-34 | P1 | `sarif.ts` emits non-path URIs (`<ref>.public.<table>`, `<table> policy "..."`) rejected or unmapped by GitHub Code Scanning | src/fix/sarif.ts:63-69 |
| G-35 | P1 | `report/build.ts` omits `rawKeys`/`rowValues` leak check, drops CVSS v4.0 / OWASP Top 10 edition mappings, and maps `0010`/`0016` to `CWE-276` | src/report/build.ts:31-48; src/report/scoring.ts:51-79 |
| G-36 | P1 | Full test suite fails 13 tests and skips 9 on Windows; `budget.test.js:184` is flaky under parallel runs | test/budget.test.ts:184; test/helpers/pg-lab.ts:79; test/anon-repro.test.ts:10; test/ledger.test.ts:253,290,312,481; test/recon-e2e.test.ts:166,242; test/recon-guard.test.ts:116; test/cli.test.ts:108 |
| G-37 | P1 | Lock-in to Supabase PostgREST/SQL; Firebase, Convex, Prisma, and custom REST backends have zero active probes | src/anon/run.ts:141-143; src/isolation/run.ts:195-241; src/mass-assignment/run.ts:66-74; src/internals/sql.ts:7 |
| G-38 | P2 | `isolate` exits `0` on leaks/rejected roles; `isolate` reads `--inventory` without size cap or Zod validation | src/isolation/command.ts:63,94-95 |
| G-39 | P2 | `report/render.ts` leaves Markdown table cells unescaped and has no PDF export | src/report/render.ts:26-34 |
| G-40 | P2 | `retest` exits `ExitCode.INTERNAL` (`1`) on regression, colliding with real crashes | src/fix/command.ts:65 |
| G-41 | P2 | `fix` accepts arbitrary `scopePath` without validating a scope file and wraps non-SQL patches in ```` ```sql ```` fences | src/cli.ts:189-191; src/fix/fixer.ts:132-134 |
| G-42 | P2 | `platform.ts` `MULTI_TENANT_BASES` misses common PaaS/storage domains and `isBlockedPath` only blocks `/auth/v1` | src/platform.ts:71-73,88-98 |
| G-43 | P2 | `package.json` uses floating caret ranges, omits `"private": true`, and has no verified npm publish/install smoke test | package.json:1-42 |
| G-44 | P2 | `anon/report.ts`, `isolation/report.ts`, and `recon/inventory.ts` overwrite a shared `.tmp` path without PID | src/anon/report.ts:104-106; src/isolation/report.ts:75-77; src/recon/inventory.ts:183-185 |
| G-45 | P2 | `ledger.ts` stores `bodySha256` as unkeyed SHA-256 of raw response bodies | src/ledger.ts:154 |
| G-46 | P2 | `internals/secret-paths.ts` misses multi-line `createClient(...)` calls | src/internals/secret-paths.ts:10,36-41 |
| G-47 | P2 | `report/build.ts` sets `appendix.ownerRef` to `owner_email`, which the redactor turns into `[email]` | src/report/build.ts:328 |
| G-48 | P2 | `fix/fixer.ts` outputs concatenated SQL/Markdown text, not a reviewable git diff or PR branch | src/fix/fixer.ts:111-147 |
| G-49 | P2 | `isolation/config.ts` allows `http://` and non-canonical URLs at config load | src/isolation/config.ts:26,33,50,62,79 |
| G-50 | P2 | `auth/checks.ts` `looksSession` misses `access`, `refresh`, `user_id`, `csrf`, and `remember_me` cookies | src/auth/checks.ts:32 |

---

### G-01 · P0 · `src/fix/fixer.ts:42-99`
- **What is missing or wrong:** `buildPatchForFinding` hardcodes `()` for `ALTER FUNCTION ${fn}()` and `REVOKE EXECUTE ON FUNCTION ${fn}()` (lines 67-68), hardcodes `user_id` in generated RLS policies (lines 84-88), strips spaces/quotes via `safeSqlIdent` on `f.object` strings like `public.projects policy "Users can..."` when matching `/RLS|0013|0007/i` (lines 74-75), and emits `CREATE POLICY` on `storage.objects` without `DROP POLICY IF EXISTS` (lines 101-105).
- **Why it is a weakness:** Any `SECURITY DEFINER` function with parameters fails with `function ...() does not exist`; any table using `owner_id`/`org_id`/`tenant_id` fails with `column "user_id" does not exist`; any `policy_missing_with_check` finding emits `ALTER TABLE public.projectspolicyUserscan... ENABLE ROW LEVEL SECURITY`; storage fixes OR together with the existing broad `SELECT` policy so anonymous reads keep working.
- **Effect:** Handing generated SQL to a paying client breaks migrations in staging/prod or leaves the exact storage leak open after "remediation."
- **Minimal fix + effort:** Store structured target metadata (`schema`, `table`, `functionSignature`, `ownerColumn`, `policyName`) on `ReportFinding` and emit `DROP POLICY IF EXISTS` before `CREATE POLICY`. **4 h.**

### G-02 · P0 · `src/mass-assignment/run.ts:305-309`
- **What is missing or wrong:** Verdict logic marks a `PATCH` target `PROTECTED` whenever `write.status` is `401` or `403`, without checking whether PostgREST/gateway rejected the JWT (`PGRST301`/`PGRST302`/`PGRST303`) or a WAF blocked the request.
- **Why it is a weakness:** If `user_a`'s JWT expires between baseline `GET` and `PATCH` (or a gateway rejects `PATCH` with bare `401`/`403`), `readback` as `admin_test_org` shows an unchanged row and `write.status` is not in the `INCONCLUSIVE` list (`null`, `429`, `>=500`, `<200`, `3xx`), so the tool reports `PROTECTED`.
- **Effect:** False negative on a writable mass-assignment bug delivered as "verified protected."
- **Minimal fix + effort:** Require SQLSTATE `42501` (or verified post-write token control) on `401`/`403` before returning `PROTECTED`; otherwise return `INCONCLUSIVE`. **1.5 h.**

### G-03 · P0 · `src/mass-assignment/run.ts:356`; `src/mass-assignment/command.ts:116`
- **What is missing or wrong:** `complete` only checks `r.verdict !== "INCONCLUSIVE"` and ignores `r.cleanup === "failed"`. `massAssignmentCommand` returns `ExitCode.OK` (`0`) unconditionally on both branches of `if (!report.complete)`.
- **Why it is a weakness:** A `VULNERABLE` target whose restore `PATCH` fails leaves `role: "superadmin_probe"` or `credits: 9999` persisted in the client's staging/prod canary table while exiting `0` with `complete: true`.
- **Effect:** Dirty client database state silently left behind on a paid run; CI/scripts treat an incomplete/failed cleanup as success.
- **Minimal fix + effort:** Require `cleanup !== "failed"` and `cleanup !== "unknown"` for `complete`, and return non-zero exit code when cleanup fails or the run is incomplete. **0.5 h.**

### G-04 · P0 · `src/fix/retest.ts:6-22`
- **What is missing or wrong:** `diffReports` treats any finding key present in `before.findings` and absent from `after.findings` as `FIXED` without checking whether that phase actually ran in `after`.
- **Why it is a weakness:** Running `stranger-test report` after fixes while forgetting `--secrets`, `--internals`, or `--anon` produces an `after.json` with zero findings from that phase; `retest` marks every single critical secret or open table `FIXED` and `regressed: false`.
- **Effect:** False sign-off claiming critical vulnerabilities were fixed when they were simply not re-scanned.
- **Minimal fix + effort:** Record `phasesRun: string[]` in `AuditReport` and mark absent findings from non-re-run phases as `INCONCLUSIVE`. **1.5 h.**

### G-05 · P0 · `src/mass-assignment/run.ts:25,150-159`
- **What is missing or wrong:** `FATAL` excludes `RedactionError`. `send()` catches non-fatal errors and returns `{ status: null, body: "", errorCode }`.
- **Why it is a weakness:** If redaction fails on a `PATCH` response after the database row was already mutated, the write succeeded remotely, no evidence was returned, and the run continues without aborting with exit code `40`.
- **Effect:** Violates the evidence invariant ("no unrecorded mutation") and leaves unverified state on the target.
- **Minimal fix + effort:** Add `RedactionError` to `FATAL` so `send()` throws `ReconAbort("REDACTION_FAILED", ...)` immediately. **0.5 h.**

### G-06 · P0 · `src/anon/run.ts:110-165`
- **What is missing or wrong:** No stop-and-notify hook exists when Phase 4 reads `high`-sensitivity categories (`credential`, `payment`, `identity_document`, `health`, `special_category`). `emergency_contact` is only passed to `redactor` as extra terms to mask.
- **Why it is a weakness:** When the first table leaks live patient health records or payment data, `runAnon` continues querying every remaining table and optional `--guess-tables` list.
- **Effect:** Unnecessary exposure of regulated PII during a paid engagement; legal/GDPR/HIPAA notification delay.
- **Minimal fix + effort:** Add a `--stop-on-high` / callback threshold that halts further table probes and emits an immediate emergency-contact alert banner when high-sensitivity rows are confirmed. **2 h.**

### G-07 · P0 · `src/report/render.ts:71-120`
- **What is missing or wrong:** `renderHtml` only renders a 6-column summary table (`ID`, `Severity`, `Grade`, `CWE`, `Object`, `Title`) and omits `reproductionCurl`, `remediation`, `impact`, `rowCountEstimate`, and `hardCapApplied`.
- **Why it is a weakness:** A buyer opening the HTML report sees a list of finding titles with zero proof, zero reproduction commands, zero impact explanation, and zero fix steps.
- **Effect:** Deliverable HTML report is unusable on a paid audit without manual rewriting.
- **Minimal fix + effort:** Render per-finding detail cards in `renderHtml` mirroring `renderMarkdown` (including escaped `impact`, `remediation`, and `reproductionCurl`). **1.5 h.**

### G-08 · P0 · `src/storage/command.ts:69-74`; `src/auth/command.ts:75-79`
- **What is missing or wrong:** `storageCommand` never instantiates a guard/recorder or accepts `--project-ref`, `--bucket`, or `--private-path`; `authCommand` never instantiates a guard/recorder or accepts `--inspect-url` or `--rate-limit-url`.
- **Why it is a weakness:** Live storage object fetches (`authenticated_url`/`public_url`), live cookie flag checks, live cache-header checks, and live rate-limit probes only run if callers import the TS library directly; CLI users get offline static checks only.
- **Effect:** Claimed live Phase 8 and Phase 10 checks are unreachable from the published CLI binary.
- **Minimal fix + effort:** Wire optional `guard`/`recorder`/`ledger` flags (`--bucket`, `--private-path`, `--inspect-url`, `--rate-limit-url`) in both commands. **3 h.**

### G-09 · P0 · `.github/workflows/stranger-test-gate.yml:29-36`; `src/fix/command.ts:68-78`
- **What is missing or wrong:** The GitHub Action only runs offline `internals` + `secrets` + `report` + `sarif`, never runs `anon` or `retest`, and never checks `counts.bySeverity.critical`/`high`. `sarifCommand` always exits `0`.
- **Why it is a weakness:** A PR that removes RLS on `public.users` and commits a live Stripe secret passes the CI gate green unless GitHub Code Scanning branch-protection rules are separately configured.
- **Effect:** CI gate fails to block regressions.
- **Minimal fix + effort:** Add `--fail-on high` flag to `report`/`sarif` and invoke `retest` (and optional authorized `anon` step) in the workflow. **2 h.**

### G-10 · P0 · `src/purge.ts:65-79`; `src/cli.ts:163-167`
- **What is missing or wrong:** Purge is strictly manual (`stranger-test purge`), deletes only `captures/*.json` (leaving `ledger.jsonl`, `<scope>.inventory.json`, `<scope>.anon.json`, `<scope>.isolation.json`, `<scope>.mass-assignment.json`, `<scope>.report.*`, and `<scope>.usage.json`), and accepts any non-empty 1-byte file as `reportPath`.
- **Why it is a weakness:** Running `echo x > r.txt && stranger-test purge scope.json r.txt` permanently deletes captures while leaving all other engagement artifacts on disk indefinitely with no retention timer.
- **Effect:** Weak deletion guarantee for NDA/GDPR data-minimization clauses in client contracts.
- **Minimal fix + effort:** Validate `reportPath` contains the engagement `ledgerHead` hash (or flag `--force`), and add a `--delete-reports` / retention-window option covering sibling report artifacts. **2.5 h.**

### G-11 · P0 · `src/guard.ts:269-279`; `src/storage/run.ts:154`; `src/anon/run.ts:456-458`
- **What is missing or wrong:** The guard refuses all `POST` requests except `canary_write` to `/rest/v1/canary_*`. There is no scope-declared read-only `POST` allowlist.
- **Why it is a weakness:** GraphQL (`/graphql/v1`), Next.js Server Actions, Supabase Storage bucket listing (`POST /storage/v1/object/list/<bucket>`), and RPC functions requiring arguments (`POST /rest/v1/rpc/<fn>`) cannot be probed anonymously or as authenticated roles.
- **Effect:** Paid audits systematically miss leaks in GraphQL, Server Actions, Storage listings, and parameterized RPCs.
- **Minimal fix + effort:** Add an explicit `read_only_post_paths` allowlist in `scope.ts`/`guard.ts` with strict body size and response-row bounds. **6 h.**

### G-12 · P0 · `src/storage/run.ts:167-177`
- **What is missing or wrong:** `RealtimeAdapter` is a TypeScript interface with zero concrete implementation anywhere in `src/`.
- **Why it is a weakness:** Realtime channel leak detection (`postgres_changes`, broadcast, presence) for `anon` and `user_b` never executes in CLI or default library runs.
- **Effect:** Feature is **NOT IMPLEMENTED**; realtime row leaks pass completely undetected.
- **Minimal fix + effort:** Implement a pinned TLS WebSocket transport adapter gated by `guard` scope/window/kill-switch checks and record received event counts/schemas in the ledger. **8 h.**

### G-13 · P0 · `src/internals/run.ts:105-110`; `src/internals/command.ts:102-112`
- **What is missing or wrong:** Phase 7 parses static `.sql` migration text only; there is no live PostgreSQL connector reading `pg_class`, `pg_policies`, `pg_proc`, `pg_matviews`, or `information_schema.role_table_grants`.
- **Why it is a weakness:** Manual changes made in the Supabase Dashboard SQL editor, drift between migrations and production, and inherited default grants are invisible to static `.sql` parsing.
- **Effect:** False negatives when production DB state diverges from git migrations.
- **Minimal fix + effort:** Add a read-only `pg` catalog collector (`--db-url-env`) querying system catalogs in a `READ ONLY` transaction. **6 h.**

### G-14 · P0 · `src/auth/run.ts:127`
- **What is missing or wrong:** Password-reset flow testing (token expiry, single-use enforcement, reuse rejection, user enumeration timing/message diff, `Host`-header poisoning) is not implemented anywhere in `src/auth/`.
- **Why it is a weakness:** Guard blocks custom `Host` headers and non-canary `POST`, leaving the entire reset-flow line item unprobed.
- **Effect:** Feature is **NOT IMPLEMENTED**.
- **Minimal fix + effort:** Implement an explicit opt-in staging canary reset-flow module behind scope-declared `reset_endpoints`. **6 h.**

### G-15 · P0 · `src/secrets/run.ts:87,97,106-140`; `src/secrets/command.ts:87-96`
- **What is missing or wrong:** `secrets` has no git runner (`child_process` is banned across `src/`) and requires a pre-exported JSON array of `{ commit, date, patch }`. Furthermore, `stillPresent` is only set when `source === "bundle" || source === "repo"` (line 97).
- **Why it is a weakness:** If an operator runs `--history` without `--repo`, or if a secret was added in commit A, removed in B, and re-added in C, `stillPresent` reports `false` and downgrades rotation urgency from `immediate` to `high`.
- **Effect:** Manual preprocessing required on every repo audit; wrong rotation urgency when history-only scans run or secrets are re-introduced.
- **Minimal fix + effort:** Track `removedAfterLastAdd` per commit order in `runSecrets` and ship a helper script/CLI wrapper documenting `git log -p` → JSON extraction. **2.5 h.**

### G-16 · P1 · `src/guard.ts:441`; `src/auth/run.ts:81-86`
- **What is missing or wrong:** `Object.fromEntries(res.headers.entries())` collapses headers into a single string value per name, and `src/auth/run.ts:83` wraps `out.got.headers["set-cookie"]` in `[setCookie]`.
- **Why it is a weakness:** When a server sends 2+ `Set-Cookie` headers (e.g., `session` with `HttpOnly; Secure` followed by `refresh_token` without `HttpOnly`), Node/undici joins them or overwrites; `analyzeSetCookieHeaders` parses only the first cookie name and mixes attributes from cookie 2 into cookie 1.
- **Effect:** Misses insecure flags on secondary session/refresh cookies while misreporting attributes on the first cookie.
- **Minimal fix + effort:** Preserve `set-cookie` as `string[]` (via `res.headers.getSetCookie()`) alongside normalized headers, or pass raw `setCookie[]` into `analyzeSetCookieHeaders`. **1.5 h.**

### G-17 · P1 · `src/isolation/classify.ts:158-167`; `src/isolation/run.ts:200-241`
- **What is missing or wrong:** Role tokens are validated once at the start of `runIsolation`. On non-PostgREST API routes, `classifyIsolationProbe` treats every `401` and `403` as `BLOCKED`.
- **Why it is a weakness:** If `user_a`'s short-lived JWT expires mid-run (e.g., 15-minute access token), every remaining custom `/api/*` IDOR/vertical probe returns `401` and is logged as `BLOCKED` (protected).
- **Effect:** False negative on broken custom API authorization during longer runs.
- **Minimal fix + effort:** Re-run the role's control check once whenever a non-PostgREST probe returns `401`, flipping prior unverified `401`s to `INCONCLUSIVE` if the session died. **2 h.**

### G-18 · P1 · `src/internals/secret-paths.ts:13-19,30-34`
- **What is missing or wrong:** `AUTHZ_SIGNALS` matches `/\bauthorization\b/i` anywhere in the entire file content, and sets file-wide `hasAuthzCheck = true`.
- **Why it is a weakness:** Any Edge Function containing a CORS header (`"Access-Control-Allow-Headers": "authorization, apikey"`) — which nearly every Supabase Edge Function has — suppresses all `service_role_without_authz` findings in that file.
- **Effect:** Massive false negative hiding completely unauthenticated `service_role` endpoints.
- **Minimal fix + effort:** Remove the bare `\bauthorization\b` signal and check auth calls within the same handler/function scope (via AST or bounded function blocks). **2.5 h.**

### G-19 · P1 · `src/internals/sql.ts:464-478`
- **What is missing or wrong:** Any `REVOKE ... ON <view> FROM anon` or `public` sets `v.revokedFromPublicApi = true` regardless of which privilege was revoked (e.g., `REVOKE INSERT` or `REVOKE DELETE`).
- **Why it is a weakness:** A view where `REVOKE INSERT ON public.v FROM anon;` ran still grants `SELECT` to `anon`, yet `sql.ts` suppresses `0010` / `0016` completely.
- **Effect:** False negative on RLS-bypassing views and materialized views.
- **Minimal fix + effort:** Parse revoked privilege names and only set `revokedFromPublicApi = true` on `ALL` / `ALL PRIVILEGES` / `SELECT`. **1 h.**

### G-20 · P1 · `src/internals/sql.ts:7,509-569`
- **What is missing or wrong:** `EXPOSED_SCHEMAS` is hardcoded to `new Set(["public"])`.
- **Why it is a weakness:** Apps exposing additional PostgREST schemas (`api`, `app`, `v1`, `pagila`) get zero findings for RLS disabled (`0013`), policy-without-RLS (`0007`), definer views (`0010`), matviews (`0016`), and unpinned `SECURITY DEFINER` (`0011`) in those schemas.
- **Effect:** False negatives on multi-schema Supabase deployments.
- **Minimal fix + effort:** Add `--schema <name>` CLI option / `exposedSchemas` parameter defaulting to `["public"]`. **1 h.**

### G-21 · P1 · `src/report/build.ts:109-111`; `src/report/scoring.ts:24-35`
- **What is missing or wrong:** `mappedSens` maps `sensitivity.level === "none"` to `"low"`, then `scoreSeverity` adds `low(1) + public(2) + auth:none(1) = 4`, which maps to `high`.
- **Why it is a weakness:** An intentionally public product catalog or blog posts table with zero personal data is reported as a **HIGH** severity `CWE-862` vulnerability.
- **Effect:** Severe false-positive severity inflation that destroys buyer trust on the first page of the report.
- **Minimal fix + effort:** Preserve `"none"` in `dataSensitivity` (score `0`) and score public non-sensitive tables as `info`/`low` ("confirm intentional public exposure"). **0.5 h.**

### G-22 · P1 · `src/storage/policy.ts:108-117`
- **What is missing or wrong:** `isPublic` tests `/\btrue\b/i.test(valMatch[1]!)` across the entire `VALUES (...)` tuple rather than the `public` column position.
- **Why it is a weakness:** `INSERT INTO storage.buckets (id, name, public) VALUES ('true_docs', 'true_docs', false)` matches `\btrue\b` or if a description/column value contains `true`, mislabeling a private bucket as public.
- **Effect:** False positive `storage_public_bucket` finding on private buckets.
- **Minimal fix + effort:** Parse column names from `INSERT INTO storage.buckets (...)` and inspect the value at the `public` column index. **1 h.**

### G-23 · P1 · `src/auth/checks.ts:130,185-188`
- **What is missing or wrong:** `isRouteHandler` only matches Next.js file paths (`app/api/*/route`, `pages/api/*`, `actions?`, `"use server"`). `checksAuth` accepts `getSession` as valid server auth.
- **Why it is a weakness:** Express, Fastify, Hono, Koa, NestJS, and Supabase Edge Functions are skipped; Next.js handlers calling `supabase.auth.getSession()` (explicitly unsafe server-side per Supabase docs because it does not revalidate the JWT) pass as protected.
- **Effect:** False negatives on non-Next.js backends and on cookie-spoofable `getSession()` handlers.
- **Minimal fix + effort:** Remove `getSession` from valid server auth checks (flag it as weak), and extend handler detection to Express/Hono/Fastify/Deno `serve`. **2 h.**

### G-24 · P1 · `src/auth/run.ts:95-120`
- **What is missing or wrong:** Rate-limit probe sends `GET` only (sequential, capped at `<= 5` RPS and `10` attempts) and flags `no_rate_limit_observed` whenever `done >= 2` without `429` or rate-limit headers — even when the server returns `404` or `405`.
- **Why it is a weakness:** Real login, OTP, signup, and reset endpoints expect `POST` and respond `405 Method Not Allowed` to `GET`; the tool flags every one as missing rate limiting. Conversely, a real `10 req/min` limiter won't trip on 5 requests.
- **Effect:** False positives on `404`/`405` endpoints and false confidence against moderate rate limits.
- **Minimal fix + effort:** Skip `no_rate_limit_observed` on `404`/`405` (return `INCONCLUSIVE`), and document `notTested` whenever attempts < realistic brute-force thresholds. **0.75 h.**

### G-25 · P1 · `src/mass-assignment/run.ts:49-51,219,340`
- **What is missing or wrong:** `roleHeaders` hardcodes `"accept-profile": "public"` (line 50) and `send` hardcodes `"content-profile": "public"` (line 146); `runTarget` skips injected fields absent from `SELECT *` (line 219); `sanitizeMassAssignmentReport` only adds top-level string values of `injected` to `forbidden` (line 340).
- **Why it is a weakness:** Cannot probe non-public schemas; blind mass assignment on write-only columns omitted from `SELECT` returns `INCONCLUSIVE`; nested injected secret strings inside JSONB objects bypass the report leak check.
- **Effect:** Missed bugs on multi-schema/DTO-projected APIs and potential injected-value leak into JSON reports.
- **Minimal fix + effort:** Flatten nested strings from `target.injected` in `sanitizeMassAssignmentReport`; note write-only/blind columns explicitly as `notTested`. **1 h.**

### G-26 · P1 · `src/isolation/run.ts:205-238`
- **What is missing or wrong:** When a role's control request fails (`!out.ok` at line 216) or returns `status === "unknown"` (line 236), or when no `controlUrl`/`supabaseUrl` exists (line 206), `runIsolation` still adds `roleName` to `usableRoles`.
- **Why it is a weakness:** On custom APIs without `controlUrl` (or after a transient control timeout), an invalid/expired token proceeds to hit endpoints that answer `401`, which `classifyIsolationProbe` marks `BLOCKED`.
- **Effect:** False `BLOCKED` verdicts produced from unverified or broken credentials.
- **Minimal fix + effort:** When `roleControl.status !== "accepted"`, classify subsequent non-PostgREST `401`/`403` verdicts as `INCONCLUSIVE` instead of `BLOCKED`. **1 h.**

### G-27 · P1 · `src/mass-assignment/run.ts:119-125`
- **What is missing or wrong:** `bundleReference` checks `new RegExp("(?:\\b" + field + "\\b|...)")` against raw JS bundle text.
- **Why it is a weakness:** Generic sensitive column names (`role`, `token`, `balance`, `status`, `address`, `name`) match framework internals (`react-dom`, `supabase-js`, error strings) inside minified production bundles, reporting `bundleReference: "found"`.
- **Effect:** Hides real response over-exposure findings behind false "used by UI" classifications.
- **Minimal fix + effort:** Require property-access context (e.g., `.field`, `field:`, `?.field`) or exclude vendor chunk files when scanning UI bundles. **2 h.**

### G-28 · P1 · `src/internals/sql.ts:156-160,341,379-410`
- **What is missing or wrong:** SQL parser misses: `GRANT ... ON ALL TABLES IN SCHEMA ...`, `ALTER FUNCTION ... SET search_path = ''`, bare `WITH (security_invoker)` (valid Postgres syntax without `= true`), overloaded functions (keyed by `schema.name` only at line 383), and policies using `USING (user_id IS NULL OR user_id = auth.uid())` or `USING (user_id = user_id)`.
- **Why it is a weakness:** Valid security fixes in follow-up migrations (`ALTER FUNCTION ... SET search_path = ''`) keep triggering `0011` false positives, while `GRANT ALL ON ALL TABLES IN SCHEMA public TO anon` and NULL-owner policy leaks go undetected.
- **Effect:** Both false positives on remediated repos and false negatives on real policy/grant flaws.
- **Minimal fix + effort:** Handle `ALTER FUNCTION ... SET`, bare `security_invoker`, parameter signatures in function map keys, `ON ALL TABLES IN SCHEMA`, and `IS NULL OR` predicates. **3.5 h.**

### G-29 · P1 · `src/storage/policy.ts:8-30,108-112`
- **What is missing or wrong:** `stripCommentsPreserveLines` does not skip single-quoted string literals; `INSERT INTO storage.buckets` only matches the first tuple in `VALUES (...)` and ignores `UPDATE storage.buckets SET public = true`.
- **Why it is a weakness:** A policy referencing `'--'` inside a literal truncates the rest of the line; a multi-row insert `VALUES ('private', 'private', false), ('leaks', 'leaks', true)` silently misses `'leaks'`.
- **Effect:** False negatives on second/later buckets and corrupted policy parsing.
- **Minimal fix + effort:** Reuse the single-quote-aware stripper and statement parser from `src/internals/sql.ts`, parse all `VALUES` tuples, and handle `UPDATE storage.buckets`. **1.5 h.**

### G-30 · P1 · `src/secrets/scan.ts:17-33`; `src/secrets/command.ts:11`
- **What is missing or wrong:** Missing patterns for PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), SendGrid (`SG.`), Twilio (`SK` + 32 hex), Resend (`re_`), Supabase personal access tokens (`sbp_`), GCP service-account JSON, and `JWT_SECRET=...`. `database_url_with_credentials` matches placeholder strings (`postgres://user:pass@localhost/db`) inside `.md`/`.txt` files. `TEXT_EXT` excludes `.py`, `.go`, `.rb`, `.java`, `.php`, `.cs`, `.rs`, `.tf`, `.tfvars`, and `Dockerfile`.
- **Why it is a weakness:** Real secrets in Python/Go/Terraform/Docker backends are never scanned; README docs trigger `critical` DB URL alerts; leaked private keys and `sbp_` tokens pass clean.
- **Effect:** Missed critical credentials and noisy false positives on docs/examples.
- **Minimal fix + effort:** Add missing provider/PEM patterns, exclude obvious localhost/example placeholders or downgrade `.md`/`.example`, and expand `TEXT_EXT`. **2 h.**

### G-31 · P1 · `src/guard.ts:413-414`
- **What is missing or wrong:** Mutation verification proved that deleting either post-sleep `assertNotKilled()` (line 413) or post-sleep `assertWindow()` (line 414) leaves **54/54** guard/hardening/regression/review tests passing (`status=0`).
- **Why it is a weakness:** The race protection against a kill switch or window expiration occurring *during* the rate-limit sleep delay has zero test coverage.
- **Effect:** Silent regression of kill-switch and window-boundary safety during future edits.
- **Minimal fix + effort:** Add two tests in `test/guard.test.ts` that create `STOP` and advance `now()` past `window.end` inside the injected `sleep()` callback. **0.5 h.**

### G-32 · P1 · `src/guard.ts:276-278,323-348`
- **What is missing or wrong:** `assertNoSecretKey` scans URL query params and headers, but never scans `req.body` on `POST`/`PUT`/`PATCH`/`DELETE`. `NON_FILTER_PARAMS` accepts trivial always-true filters such as `id=not.is.null` on `PATCH`/`DELETE` to canary tables.
- **Why it is a weakness:** A caller can accidentally embed a `service_role` JWT in a canary write payload, or wipe/overwrite every row in a canary table using `?id=not.is.null`.
- **Effect:** Risk of secret exfiltration into target canary rows or unintended bulk canary mutation.
- **Minimal fix + effort:** Run `assertNoSecretKey` on `req.body` and reject broad `not.is.null` / `neq` filters on `PATCH`/`DELETE` unless paired with an `eq.` filter. **1 h.**

### G-33 · P1 · `src/fix/retest.ts:6-13`
- **What is missing or wrong:** `findingKey` uses `${f.phase}\0${f.object}\0${f.cwe}`, which collides whenever two distinct findings share the same phase, object, and CWE (e.g., two different secrets in `src/billing.ts`, or two policies on `public.projects`).
- **Why it is a weakness:** `beforeMap.set(...)` silently overwrites the first finding with the second; fixing one of two secrets reports `FIXED` for the file even if the second secret remains live.
- **Effect:** Undercounted `STILL_OPEN` findings and false `FIXED` verdicts during retest.
- **Minimal fix + effort:** Include a stable content fingerprint (e.g., secret `fp`, rule code, or normalized title) in `findingKey`. **1 h.**

### G-34 · P1 · `src/fix/sarif.ts:63-69`
- **What is missing or wrong:** `artifactLocation.uri` is set verbatim to `f.object`, which holds database/endpoint identifiers like `abcdefghijklmnopqrst.public.customers` or `public.projects policy "Users can..."`.
- **Why it is a weakness:** GitHub Code Scanning expects valid repo-relative file URIs; non-file identifiers break inline PR annotations and cause invalid/unanchored alerts.
- **Effect:** Broken developer UX in GitHub Security tab on paid CI setups.
- **Minimal fix + effort:** Only populate `physicalLocation.artifactLocation.uri` when `f.object` looks like a relative source path; attach `file`/`line` onto `ReportFinding` and fall back to logical locations otherwise. **1.5 h.**

### G-35 · P1 · `src/report/build.ts:31-48`; `src/report/scoring.ts:51-79`
- **What is missing or wrong:** `sanitizeAuditReport` does not check `rawKeys`/`rowValues`; reports emit no CVSS v4.0 vector or OWASP Top 10 / API Top 10 edition tags (despite `app-target-of-features.md` referencing both); `0010`/`0016` views are mapped to `CWE-276` (Default Permissions) rather than `CWE-862`/`CWE-863` (Missing/Incorrect Authorization).
- **Why it is a weakness:** Unclear compliance mapping for buyers expecting OWASP API Top 10 (2023) references, and weaker leak-check defense in depth than Phase 4/5/6 if an imported JSON report had unmasked data.
- **Effect:** Lower audit credibility and risk of unredacted string passthrough when aggregating external JSON.
- **Minimal fix + effort:** Add explicit OWASP API Top 10 (2023) tags, correct `0010`/`0016` CWE mapping, and add optional `rawSecrets` leak check in `buildAuditReport`. **2 h.**

### G-36 · P1 · `test/budget.test.ts:184`; `test/helpers/pg-lab.ts:79`; `test/anon-repro.test.ts:10`; `test/ledger.test.ts:253,290,312,481`; `test/recon-e2e.test.ts:166,242`; `test/recon-guard.test.ts:116`; `test/cli.test.ts:108`
- **What is missing or wrong:** Running `npm test` on Windows fails **13 tests** and skips **9** (PostgreSQL not installed, `pg-lab.ts:79` uses `unix_socket_directories`, `SIGKILL`, `symlink EPERM`, `zip ENOENT`, `sh | head`, WSL `bash`, `0o600` mode check). `test/budget.test.ts:184` failed during full parallel `npm test` and passed when re-run standalone (race/timing flake).
- **Why it is a weakness:** Phase 4's entire real-database verification suite (`anon-lab`, `anon-classify`, `anon-sensitivity`) is skipped, and 13 core Phase 1–4 tests fail on the developer's own OS.
- **Effect:** No green baseline on Windows; real PostgREST/Postgres regressions cannot be caught locally.
- **Minimal fix + effort:** Run full CI in Linux with PostgreSQL 16+ installed, gate POSIX-only tests explicitly with `{ skip: process.platform === "win32" }`, and stabilize `budget.test.ts:184` lock retry timeout. **4 h.**

### G-37 · P1 · `src/anon/run.ts:141-143`; `src/isolation/run.ts:195-241`; `src/mass-assignment/run.ts:66-74`; `src/internals/sql.ts:7`
- **What is missing or wrong:** Phases 4, 6, 7, and 8 are tightly coupled to Supabase URL layouts (`/rest/v1/`, `/storage/v1/`, `<20-letter-ref>.supabase.co`, `public` schema, PostgreSQL RLS syntax).
- **Why it is a weakness:** On Firebase (Firestore/RTDB/Storage), Convex, custom REST/Prisma, or non-Supabase APIs, `anon` reports `notTested`, `mass-assignment` cannot even parse config (`projectRef` requires 20 lowercase letters), and `internals`/`storage` do not apply.
- **Effect:** Cannot deliver full paid audits for non-Supabase stacks without manual workarounds.
- **Minimal fix + effort:** Explicitly label CLI commands and scope docs as Supabase-only for Phases 4/6/7/8, or add stack-adapter interfaces before quoting non-Supabase clients. **1 h (honest labeling) / 20+ h (adapters).**

### G-38 · P2 · `src/isolation/command.ts:63,94-95`
- **What is missing or wrong:** `isolateCommand` parses `--inventory` with raw `JSON.parse` (no size limit, no Zod schema validation) and returns `ExitCode.OK` (`0`) even when roles are rejected, `summary.leaked > 0`, or `summary.inconclusive > 0`.
- **Why it is a weakness:** Huge/malformed inventory files cause uncaught crashes or OOM; scripts checking exit code cannot distinguish clean isolation from broken multi-tenant isolation or expired tokens.
- **Effect:** Operational friction in automated pipelines.
- **Minimal fix + effort:** Add `statSync` size cap + Zod check and exit non-zero when all roles are rejected or `aborted`/`inconclusive` leaves nothing tested. **1 h.**

### G-39 · P2 · `src/report/render.ts:26-34`
- **What is missing or wrong:** `renderMarkdown` interpolates `f.title` and `f.object` into pipe-delimited Markdown table cells without escaping `|` or newlines. There is no built-in PDF renderer.
- **Why it is a weakness:** Any finding containing `|` breaks Markdown table alignment across viewers; PDF delivery requires manual browser print.
- **Effect:** Rework hours formatting client deliverables.
- **Minimal fix + effort:** Escape `|` and `\r?\n` in table cells; document HTML→PDF headless print command. **0.5 h.**

### G-40 · P2 · `src/fix/command.ts:65`
- **What is missing or wrong:** `retestCommand` returns `ExitCode.INTERNAL` (`1`) when `diff.summary.regressed` is `true`, colliding with unexpected internal crashes.
- **Why it is a weakness:** CI scripts cannot distinguish a security regression from a TypeScript crash/exception.
- **Effect:** Ambiguous CI failures and debugging friction.
- **Minimal fix + effort:** Add a dedicated exit code (e.g., `ExitCode.REGRESSION = 50`) in `src/errors.ts`. **0.25 h.**

### G-41 · P2 · `src/cli.ts:189-191`; `src/fix/fixer.ts:132-134`
- **What is missing or wrong:** `fixCommand` uses `scopePath` only to derive default output filenames without calling `loadScope`. `prMarkdown` wraps `rotation_checklist` and `config_guidance` blocks inside ```` ```sql ```` fences.
- **Why it is a weakness:** Broken Markdown syntax highlighting and misleading command signature (`stranger-test fix <scope.json>`).
- **Effect:** Unpolished PR deliverables.
- **Minimal fix + effort:** Use `p.kind === "sql" ? "sql" : "md"` for fences and update CLI signature to `fix --report <audit.json>`. **0.25 h.**

### G-42 · P2 · `src/platform.ts:71-73,88-98`
- **What is missing or wrong:** `MULTI_TENANT_BASES` omits common shared domains (`*.up.railway.app`, `*.koyeb.app`, `*.hf.space`, `*.replit.dev`, `*.azurecontainerapps.io`, `*.s3.amazonaws.com`, `*.firebasestorage.app`, `*.supabase.in`, `*.deno.site`). `isBlockedPath` only blocks `/auth/v1`, not `/auth/v2` or `/api/auth`.
- **Why it is a weakness:** A typo wildcard like `*.s3.amazonaws.com` or `*.koyeb.app` could pass scope validation.
- **Effect:** Slightly broader wildcard risk than documented.
- **Minimal fix + effort:** Expand `MULTI_TENANT_BASES` and evaluate `/auth/v\d+`. **0.5 h.**

### G-43 · P2 · `package.json:1-42`
- **What is missing or wrong:** `dependencies.zod` uses `^4.6.7` (floating caret), `private: true` is unset despite `license: "UNLICENSED"`, and no clean-room `npm pack` / global `stranger-test` bin install test exists.
- **Why it is a weakness:** Accidental `npm publish` risk or silent breaking minor upgrade of `zod`.
- **Effect:** Supply-chain drift and accidental publication risk.
- **Minimal fix + effort:** Set `"private": true`, pin exact dependency versions, and verify `npm pack --dry-run`. **0.25 h.**

### G-44 · P2 · `src/anon/report.ts:104-106`; `src/isolation/report.ts:75-77`; `src/recon/inventory.ts:183-185`
- **What is missing or wrong:** Report writers use a fixed `${path}.tmp` filename without PID or `"wx"` flag.
- **Why it is a weakness:** Two concurrent runs writing the same output path race on the same `.tmp` file.
- **Effect:** Corrupted or lost report JSON during concurrent runs.
- **Minimal fix + effort:** Use `${path}.${process.pid}.tmp` with `{ flag: "wx", mode: 0o600 }`. **0.5 h.**

### G-45 · P2 · `src/ledger.ts:154`
- **What is missing or wrong:** `bodySha256` stores an unkeyed SHA-256 hash of the raw unredacted response body.
- **Why it is a weakness:** For predictable small JSON bodies (e.g., `[{"email":"a@b.com"}]`), anyone holding `ledger.jsonl` can confirm guesses offline by hashing candidate payloads.
- **Effect:** Residual inference leak on small PII responses even after redaction/purge.
- **Minimal fix + effort:** Switch to per-engagement HMAC-SHA256 (or document explicitly in the client report appendix). **1 h.**

### G-46 · P2 · `src/internals/secret-paths.ts:10,36-41`
- **What is missing or wrong:** `SECRET_PATTERNS` runs line-by-line, so multi-line `createClient(\n url,\n adminKey\n)` calls are missed.
- **Why it is a weakness:** Standard formatted TypeScript code breaks `createClient(...)` across lines.
- **Effect:** Missed `admin_client` detections in formatted Edge Functions.
- **Minimal fix + effort:** Run regexes over comment-stripped full file content and compute line numbers from match offsets. **0.75 h.**

### G-47 · P2 · `src/report/build.ts:328`
- **What is missing or wrong:** `appendix.ownerRef` is set to `scope.authorization.owner_email`, which `sanitizeAuditReport` redacts to `[email]`.
- **Why it is a weakness:** Client report appendices display `ownerRef: "[email]"` rather than a readable organization reference.
- **Effect:** Confusing report metadata.
- **Minimal fix + effort:** Use `permission_ref` or an unredacted non-PII engagement label/ID instead of duplicating `owner_email`. **0.25 h.**

### G-48 · P2 · `src/fix/fixer.ts:111-147`
- **What is missing or wrong:** `buildFixPlan` outputs concatenated SQL and Markdown text rather than unified git patches (`diff -u`) or a GitHub PR branch.
- **Why it is a weakness:** Spec calls for a reviewable PR deliverable; operator must manually split files and apply patches.
- **Effect:** Manual remediation effort per engagement.
- **Minimal fix + effort:** Emit per-migration file entries (or document manual branch/PR workflow). **2 h.**

### G-49 · P2 · `src/isolation/config.ts:26,33,50,62,79`
- **What is missing or wrong:** `isolation/config.ts` validates target URLs with `z.string().url()`, accepting `http://` and non-canonical URLs until runtime guard refusal.
- **Why it is a weakness:** Misconfigured `isolation.json` files pass config load and fail only partway through a live run.
- **Effect:** Wasted setup time before discovering URL config errors.
- **Minimal fix + effort:** Refine URL fields in `isolation/config.ts` to require `https:` with no credentials or port. **0.5 h.**

### G-50 · P2 · `src/auth/checks.ts:32`
- **What is missing or wrong:** `looksSession` only matches `session|sid|auth|token|jwt|sb-|__session|next-auth`.
- **Why it is a weakness:** Custom session/auth cookies like `access`, `refresh`, `user_id`, `csrf`, `logged_in`, and `remember_me` are skipped silently.
- **Effect:** Missed cookie flag findings on apps using non-standard session cookie names.
- **Minimal fix + effort:** Expand pattern or flag any cookie set on an authenticated login/account response with an explicit allowlist of non-sensitive cookies (`theme`, `lang`). **0.5 h.**

---

## UNVERIFIED

- **Live Supabase / PostgREST behavior (`test/anon-live.test.ts`):** Not run. `STRANGER_TEST_LIVE_SCOPE` and `STRANGER_TEST_LIVE_URL` are unset; real `sb_publishable_` opaque key, real `Prefer: count=estimated`/`count=planned`, real `429`/`5xx`, and real `--endpoints` behavior remain unverified.
- **Real PostgreSQL 16+ lab suite (`anon-lab`, `anon-classify`, `anon-sensitivity`):** Not run (9 tests skipped). `pg_config` and PostgreSQL server binaries are absent on this Windows machine.
- **POSIX-only test execution (`anon-repro`, `cli` pipe, `ledger` `SIGKILL`/symlink, `recon-e2e` `zip`, `recon-guard` `0o600`):** Failed/skipped on Windows due to missing POSIX tools (`bash`, `sh`, `zip`, `SIGKILL`, unprivileged symlinks, POSIX file mode bits); not verified on Linux/WSL.
- **Production builds for Next.js (App & Pages), Webpack, CRA, and Bolt:** Not verified. Existing `test/real/` contains only one Vite 5 production build and the `rxjs` bundle.
- **Real git repository history scanning:** Not executed against a live multi-commit `.git` history export (only synthetic patch JSON fixtures in `test/secrets-e2e.test.ts`).
- **Live Realtime WebSocket leak probing:** No concrete adapter exists to execute against a live Supabase Realtime endpoint.
- **Guard mutation tests on Phases 5–12 and `src/scope.ts` / `src/redact.ts` / `src/ledger.ts`:** Mutation pass executed on `src/guard.ts` only (17 mutations tested: 15 killed, 2 survived — G-31). Other modules were inspected statically and executed via existing tests.
- **End-to-end `npm pack` / global install of `stranger-test` bin:** Not run.
- **PDF export rendering:** Not tested; no PDF exporter exists in `src/report/`.
