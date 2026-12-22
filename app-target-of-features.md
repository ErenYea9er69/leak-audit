idea: "Stranger Test" — a fixed-scope, fixed-price audit that proves whether someone with no account can read or change your users' data, then fixes it. Not a pentest, not a compliance audit.


Legend: B = URL only · R = repo/DB access · P = test accounts/canary data.
1. Scope & authorization guard
Authorization record — stores owner's written permission, date window, contact; blocks all scans if missing.
Target registry — approved domains, subdomains, API bases, Supabase project refs, environments.
Scope guard — rejects any request to a host/project outside the registry; blocklists platform infra (Supabase auth, Stripe, Lovable).
Request budget & rate cap — enforces max requests, limit≤3, delays; global kill switch.
Action allowlist — read-only enforced in code; writes only against declared canary tables.
2. Evidence & redaction
Evidence ledger — append-only JSONL of every request/response: status, hash, timestamp, correlation ID.
Redactor — masks emails, phones, tokens, IDs, names before anything is written to disk.
Data minimizer — keeps row counts + one masked sample row; never stores full result sets.
Auto-purge — deletes raw captures after report delivery; logs the deletion.
3. Recon & inventory
Stack fingerprint — detects Next.js/React/Vite/Lovable/Bolt, host, backend (Supabase/Firebase/custom) from headers and bundle paths.
Bundle config extractor — fetches JS chunks, pulls Supabase URL + publishable key, Firebase config, API bases, third-party keys.
Source-map check — detects exposed .map files and reconstructs what source they leak.
Route & endpoint crawler — enumerates pages, /api/*, server actions, Edge Functions, RPC names, GraphQL endpoint.
Resource enumerator — lists tables/collections/buckets referenced in the app's own query paths.
Exposed-file probe — checks .env, .git/, backups, /debug, Swagger, directory listings; records exposure without downloading.
→ supabase.com/docs/guides/api/api-keys · search: Supabase publishable key vs secret service_role key
4. Anonymous access — the Stranger Test
Anon table read — requests every table with the public key and no session; classifies rows / empty / 401 / permission error.
Anon endpoint read — same for REST/GraphQL/server actions/Edge Functions.
Sensitivity classifier — flags whether returned rows contain emails, payments, IDs, health data.
Row-count estimate — counts exposed records via headers/pagination, capped; never bulk-fetches.
Reproduction builder — outputs the exact curl + binary verdict per resource.
→ supabase.com/docs/guides/database/postgres/row-level-security · search: Crissy Field Handelsblatt Lovable Supabase 24664 November 2026
5. Two-account isolation (P)
Role account setup — registers anon, user A, user B, admin-in-test-org, second tenant.
Horizontal IDOR probe — user A requests user B's canary object by swapping IDs.
Vertical probe — regular user calls admin routes/functions.
Tenant boundary probe — member of org 1 requests org 2's canary records.
Direct-API bypass probe — replays UI-hidden calls straight at the backend.
→ owasp.org/API-Security/editions/2023/en/0x11-t10/ · portswigger.net/web-security/access-control
6. Property-level & mass assignment (P)
Field-injection probe — adds role, is_admin, owner_id, tenant_id, price, credits, subscription_status to create/update payloads.
Stored-record diff — re-reads the record and reports which injected fields persisted.
Response over-exposure check — flags sensitive fields returned that the UI never displays.
→ search: mass assignment privilege escalation API property level authorization
7. Supabase internals (R)
Advisor ingest — pulls Security Advisor output: 0013 RLS off, 0007 policy-without-RLS, 0010 definer view.
RLS coverage check — lists tables with RLS disabled or missing per-operation policies (SELECT/INSERT/UPDATE/DELETE).
Policy logic review — missing WITH CHECK, TO public, OR true, null auth.uid() handling.
View bypass check — views lacking security_invoker=true; exposed materialized views.
Definer function check — SECURITY DEFINER functions, unpinned search_path, RPC-exposed.
Grant hygiene — anon/authenticated privileges on tables, sequences, functions.
Secret-key path audit — every server path using secret/service_role without an explicit authz check.
→ supabase.com/docs/guides/database/database-advisors · search: Postgres security_invoker view RLS bypass
8. Storage & realtime
Bucket listing probe — lists storage objects as anon. (B)
Private object fetch — requests a private file without a session; checks signed-URL TTL and path guessability. (B/P)
Storage policy review — bucket policies vs table policies, folder-ownership rules. (R)
Realtime leak probe — subscribes to channels as anon and as user B; checks whether foreign row payloads stream. (B/P)
→ supabase.com/docs/guides/storage/security/access-control · supabase.com/docs/guides/realtime/authorization
9. Secret exposure
Bundle secret scan — scans public JS for secret/service_role, AI provider keys, Stripe secret, DB URLs. (B)
Repo + history scan — gitleaks/trufflehog patterns across working tree and git history. (R)
Key classifier — separates publishable/anon (expected public) from secret (critical) to kill false positives. (B/R)
Exposure window — first commit, removal commit, still-live check → rotation urgency. (R)
→ github.com/gitleaks/gitleaks · github.com/trufflesecurity/trufflehog
10. Auth & session
Cookie/token check — HttpOnly/Secure/SameSite, tokens in localStorage, cache headers on private pages. (B)
JWT validation check — server-side signature verification, alg/aud/iss/exp, client-trusted claims. (R)
Reset-flow probe — token expiry, single-use, reuse, user enumeration, host-header poisoning. (B)
Rate-limit probe — login, reset, OTP, signup within agreed request caps. (B)
Middleware-only auth check — verifies each handler/action re-checks auth instead of relying on middleware. (R)
→ github.com/vercel/next.js/security/advisories · owasp.org/www-project-application-security-verification-standard/
11. Report
Evidence grader — PROVEN / TRACED / LEAD / UNVERIFIED per finding.
Severity engine — data type × exposure × auth required; hard caps (live secret or proven cross-tenant read = critical); CWE mapping.
Executive one-pager — the reproduction, what a stranger can read, business impact, in plain language.
Not-tested section — explicit list of what was out of scope or unverifiable.
Scope appendix + export — authorization record attached; Markdown → HTML/PDF, redacted.
→ cwe.mitre.org · first.org/cvss/v4.0/specification-document · owasp.org/Top10/
12. Fix, retest, CI
Patch PR builder — fix + one regression test per finding, delivered as a reviewable PR.
Config fixer — corrected RLS policies, storage policies, grants, key rotation steps.
Retest differ — re-runs modules 4–9 and prints before/after per finding.
CI gate — GitHub Action re-running anon-read + advisor + secret checks on push; fails on regression; SARIF output.
→ docs.github.com/en/actions/security-for-github-actions