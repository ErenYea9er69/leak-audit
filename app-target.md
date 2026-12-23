# App target and product scope

## Product target

Stranger Test is an evidence-led Supabase security audit tool. Its buyer-facing value is a defensible answer to three different questions:

1. What can an anonymous visitor read with the publishable key shipped to the browser?
2. Can one ordinary account read another account's canary records, or change restricted fields on its own canary record?
3. Which risks can the repository, policy catalog, and source code trace without claiming a live exploit?

The product currently ships as a Node.js CLI and TypeScript library. It does not ship a web dashboard or a hosted paste-a-URL scanner. The smallest self-serve path is the `quick` CLI command. The full engagement remains an operator-led audit that uses a signed scope, role tokens, catalog input, and dedicated canary rows.

The target user includes Supabase developers using Lovable, Bolt, and similar app builders. A developer should be able to run the quick anonymous check without first preparing two accounts or write canaries. Consultants can use the same CLI for a deeper, auditable engagement. Do not market consultant-level coverage as a one-click developer experience.

## Review of the five reported weaknesses

### 1. Anonymous POST coverage

**Verdict: real gap in the previous runner. Fixed within a deliberately narrow read-only boundary.**

The shared request layer and guard now support POST only for three exact endpoint classes:

- Storage object listing, with a validated JSON body, `limit` from 1 to 3, `offset` fixed at zero, bounded prefix/search, and safe sort fields. Storage calls now use the phase fetcher cap as well as the shared guard, budget, and evidence ledger.
- Supabase pg_graphql, with one collection, a literal first/last limit no greater than 3, and `__typename` as the only selected field. The report states that this confirms metadata-level row reachability only. It does not prove access to PII columns.
- PostgREST RPC, only when the function appears in `scope.read_only_post_rpcs` and supplied SQL or catalog evidence identifies it in `public`, `STABLE` or `IMMUTABLE`, and set-returning. The runner sends an empty JSON object, a limit no greater than 3, and both `Accept-Profile: public` and `Content-Profile: public`. It refuses to use the RPC POST path for non-public resource hints or when either schema header is missing or different.

Every accepted POST passes the same guard, shared request budget, phase cap, recorder, and ledger as other requests. Unsupported bodies, mutations, argument-bearing RPC calls, GraphQL fields other than `__typename`, and arbitrary POST routes remain blocked.

**Still out of scope:** Next.js Server Actions, arbitrary Next.js route handlers, custom POST APIs, and server-side service-role clients. Their side effects and safe request shapes cannot be established by replaying a path guessed from frontend code. Static server-source analysis can trace suspicious usage, but it is not a live proof of what a deployed server action returns or changes.

### 2. Canary writes versus real-table writes

**Verdict: the report already contained the right core caveat. The concern was a report-consistency and product-copy risk, not a complete absence of a caveat. Regression tests now lock it in.**

A successful mass-assignment test proves that the tested request mechanism changed a field on a declared `canary_*` row. It does not prove that a business table such as `orders` accepts the same write. The report finding, Markdown report, and HTML executive summary now all preserve that distinction.

Isolation tests use GET requests. The tool does not send cross-account writes to real application tables. Static policy and grant analysis can grade likely real-table write exposure as `TRACED`; the tool will not upgrade that result to `PROVEN` through a canary test.

### 3. Deployed policy ground truth and policy composition

**Verdict: the live catalog collector already existed, so calling it wholly absent was incorrect. The operational limitation was real: operators had to obtain and pass the snapshot themselves.**

`src/internals/catalog.ts` contains `LIVE_CATALOG_SQL`. The `internals` and `anon` commands accept `--catalog`. The query reads deployed table RLS flags, policy metadata, views, and function properties. It also returns capture time, database name, PostgreSQL version, and whether the current transaction is read-only. The operator must run it in a read-only transaction and supply the resulting JSON. The report records this metadata and warns when it is absent. The tool cannot independently verify that the database connection belongs to the intended Supabase project. There is no automatic database connection or continuous drift check.

Both the SQL migration analyzer and live-catalog analyzer now model permissive policies as OR alternatives and restrictive policies as AND constraints. Mitigation checks must match the command and cover the role audience. For UPDATE, PostgreSQL can use `USING` as the effective `WITH CHECK` when the explicit check is omitted, so the analyzer checks both sides. The SQL analyzer applies `ALTER POLICY` updates before evaluating final findings. It emits a medium-severity warning when policy DDL appears inside a `DO` block or dynamic function SQL it cannot evaluate. Regression tests cover wrong-command policies, wrong-role policies, implicit UPDATE checks, ALTER POLICY, and dynamic DDL.

Evidence from repository SQL remains `TRACED`. A manual deployed snapshot also remains `TRACED`, because it is an operator-supplied point-in-time input, not an independently authenticated runtime observation. The generated snapshot records capture time, database name, server version, and read-only transaction state. The operator still has to record how the database host maps to the intended project. Repository SQL alone never proves production state.

**Still missing:** an automated, least-privilege live catalog connector with its own connection controls, audit record, timeout, and snapshot provenance. That work should precede more static-analysis phases.

### 4. Sample bias and table coverage

**Verdict: real reporting and sampling gaps. Fixed with bounded sampling and explicit coverage fields.**

For each readable PostgREST table, the runner first requests one row to learn the available columns. It then requests up to two more rows for the sensitivity window. It prefers descending order on recognized timestamp columns such as `created_at` or `updated_at`. If it cannot identify one, it uses a random offset. The combined sensitivity sample does not exceed the configured one-to-three-row limit. The offset is capped at one million when a row count is available, or 100 when it is not. In the report, `returned` counts the first response and `sensitivity.rowsLooked` counts the combined sample.

The report separates names found in public code and explicit `--table` flags from server hints and guessed names. `discoveryCoverage` counts the known names that the runner actually reached. It does not pretend that guessed names or code references equal the deployed schema inventory.

**Still missing:** authoritative table enumeration from the deployed catalog in the anonymous report. The live catalog phase can provide schema inventory separately, but it does not currently feed a complete deployed-table denominator into the anonymous result. The report says so explicitly.

### 5. Phase maturity and the buyer workflow

**Verdict: the original critique understated how much phase code existed, but correctly identified product friction.**

The project already had working CLI entry points for recon, anonymous access, isolation, mass assignment, internals, Storage, secrets, auth, reporting, and fixes. Storage includes bounded live bucket/object HTTP probes. Auth supports optional bounded live HTTP checks. Secrets and much of internals are offline analysis. Realtime subscription checks require an injected adapter; the project does not ship a default live Realtime provider. There is no GUI.

The operator workflow is now easier in two places:

- `init` is a real guided scope wizard. It asks for actual owner, authorization, environment, and contact details. It does not create fake owner identity or permission references. Phone is optional for read-only scopes and required for canary writes.
- `quick` is an anonymous-only self-serve CLI path. It accepts an exact Supabase project origin and a publishable key from an environment variable, requires an explicit `--authorized` acknowledgement, and tries a fixed set of 12 common table names with a strict request budget. It never writes and does not require a scope file, two role tokens, canary seeds, or advisor JSON.

This is a CLI wedge, not a web paste box. A hosted web checker would need secure key handling, rate limiting, abuse controls, user consent evidence, retention controls, and isolation between customers. Do not quietly imply those controls exist until that product is built.

## Shipped phase map

The codebase has twelve numbered phases. Their level of live coverage differs, so the number of a phase must not be read as a claim that every check runs against production.

| Phase | Current capability | Evidence boundary |
|---|---|---|
| 1. Scope and guard | Authorization scope, target validation, request/method rules, rate and request limits, STOP switch | Enforced before requests; not a security finding by itself |
| 2. Redaction and evidence | Response minimization, secret/PII redaction, request ledger and integrity verification | PROVEN that the local evidence pipeline recorded the observed requests; redaction coverage has documented pattern limits |
| 3. Recon | Live GET/HEAD collection of public routes, resources, keys, and source maps | PROVEN for the response observed; no backend writes |
| 4. Anonymous access | PostgREST reads, narrow GraphQL/RPC/Storage read-only POSTs | PROVEN for bounded access observed; unsupported POSTs stay untested |
| 5. Isolation | User/tenant role comparison using GET | PROVEN for returned canary/declared records; no real-table cross-account writes |
| 6. Mass assignment | PATCH/readback/restore on declared `canary_*` rows only | PROVEN on the canary row; real-table write exposure remains TRACED |
| 7. Internals | Advisor JSON, migration/source analysis, manual live catalog snapshot | TRACED |
| 8. Storage and Realtime | SQL policy review, signed URL review, bounded bucket/object HTTP probes; injectable Realtime adapter | TRACED for supplied SQL; PROVEN only for live object responses; Realtime is not turnkey without an adapter |
| 9. Secrets | Offline bundle, repo, and history scanning | TRACED to supplied files |
| 10. Auth and session | Offline source checks and optional bounded cookie/cache/rate-limit HTTP checks | TRACED for source; PROVEN for the response observed |
| 11. Unified report | HTML/Markdown/JSON/SARIF output with evidence grades and severity rules | Derived from the evidence supplied by each phase |
| 12. Fix, retest, and CI | Fix plan, before/after comparison, SARIF export, CI gate | Recommendations and diffs are derived from supplied reports; they do not independently prove a fix until retested |

## Next priorities

1. Build an automated live catalog snapshot workflow with read-only credentials, capture provenance, and explicit production confirmation. Feed its table inventory into anonymous coverage reporting.
2. Ship an official Realtime adapter and integration tests, while keeping credentials in environment variables and socket activity inside the scope guard.
3. Improve quick-mode onboarding and documentation before adding new audit phases. A future hosted quick check needs a separate security design; it must not receive service-role credentials.
4. Add server-action tracing that connects static source findings to route inventory and deployment metadata. Keep those results `TRACED` unless a safe, authorized live test can prove the deployed behavior.

## Claims the product must not make

- Do not say that every deployed table was enumerated unless a live catalog inventory proves the denominator.
- Do not claim real business-table writes were demonstrated from a canary test.
- Do not claim Server Actions, arbitrary POST handlers, or Realtime channels were live-tested unless their adapters/probes actually ran.
- Do not call a repository migration snapshot production truth.
- Do not label a manual catalog snapshot `PROVEN`.
