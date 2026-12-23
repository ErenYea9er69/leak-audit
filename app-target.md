# App target and product scope

## Product target

Stranger Test is an evidence-led web application exposure auditor. Supabase is one supported backend, not the product boundary. Its target is the full application surface: browser-delivered code, first-party web routes, APIs, identity and sessions, data stores, files, integrations, cloud configuration, and deployment artifacts. Its buyer-facing value is a defensible answer to three broader questions:

1. What can an anonymous visitor discover or read through the public website, browser assets, APIs, and exposed files?
2. What can each tested user role or tenant access, including records and fields outside its boundary?
3. Which deployment, code, identity, integration, and configuration risks can the tool prove live or trace from supplied source and config without claiming an exploit it did not run?

The product ships as a Node.js CLI and TypeScript library. It has no web dashboard or hosted paste-a-URL scanner. The general website workflow is `recon` plus the new `web` command. The `quick` command remains Supabase-specific. Deeper engagement uses a signed scope, test roles, source/config input, provider adapters, and disposable canary data where writes are needed.

The target user includes independent developers, product teams, and security consultants. Developers should be able to run safe unauthenticated checks without first preparing test accounts. Deeper tests use scoped test accounts, source repositories, provider-specific read-only credentials, or isolated canary data. Do not market consultant-level coverage as a one-click scan.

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

The codebase now has thirteen numbered phases. Their level of live coverage differs, so the number of a phase must not be read as a claim that every check runs against production.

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
| 13. General web posture | Bounded HEAD and OPTIONS checks for security headers, CORS behavior, visible session-cookie flags, and server banners | PROVEN only for the exact response and path observed; output is a separate `.web.json` report and is not yet merged into the unified report |

## Full application security coverage model

The product must assess the whole deployed application as several connected surfaces. A result in one surface must not imply that another surface passed.

| Area | Existing code | Change or addition required | Evidence boundary |
|---|---|---|---|
| Website perimeter and HTTP posture | Recon records public page behavior. New `web` phase checks response security headers, CORS using a controlled untrusted Origin, visible session-cookie flags, and technology banners. | Merge `.web.json` into the unified report. Add certificate expiry/hostname checks, DNS security records, HTTP-to-HTTPS redirect checks, and route-specific cache checks. | Exact HEAD/OPTIONS responses are PROVEN. TLS/DNS checks need their own verified network collectors. |
| Public asset and file exposure | Recon discovers routes, scripts, source maps, public resources, debug pages, git metadata, environment files, backups, package files, API docs, and directory listings. | Expand cloud build artifacts, framework-specific manifests, downloadable exports, stale deployment previews, and common backup formats. Add a coverage denominator where the source platform can enumerate it. | Only discovered and fetched paths are assessed. Unknown paths remain unknown. |
| Frontend code and browser data | Recon scans bundles and maps. Secrets scans supplied repo/history. Auth scans token storage patterns in supplied bundles. | Add DOM sink/source tracing, unsafe postMessage handlers, permissive service-worker caches, IndexedDB/localStorage secret classification, source-to-sink XSS leads, and dependency attribution. | Static matches are TRACED/LEAD, not proof that a payload runs or data leaves the browser. |
| Secrets and configuration | Provider-aware key patterns, JWT classification, file/history scan, public bundle discovery. | Add cloud and SaaS credential formats, generic entropy checks with context scoring, `.env.*` variants, CI logs/artifacts, container layers, Terraform state, and secret revocation/rotation workflow. | A detected string is a LEAD until provider validation or controlled usage proves it is active. Never validate by making a privileged call by default. |
| Authentication and session | Cookie attributes, token-storage source checks, JWT validation patterns, middleware-only route handler warnings, basic bounded rate-limit probes. | Add OAuth/OIDC callback checks, MFA and recovery flows, session rotation/fixation, logout invalidation, refresh-token reuse, magic-link one-time use, login enumeration, and rate-limit scenarios using dedicated accounts. | Live flow tests require operator-supplied test accounts and explicit test workflows. Password-reset and token replay remain disabled until scoped. |
| Authorization and tenant boundaries | Supabase GET isolation, canary-only mass assignment, SQL policy and catalog analysis. | Add a provider-neutral API adapter for BOLA/IDOR, BFLA, BOPLA, tenant isolation, role escalation, object export/download access, and field-level response filtering. | PROVEN only for declared test users, requests, objects, and fields. No arbitrary production writes. |
| APIs and server-side routes | Recon identifies API paths, GraphQL paths, Next.js routes, and Server Action IDs. Supabase has narrow read-only POST allowlists. | Import OpenAPI/Swagger and GraphQL schemas; inventory Next.js route handlers, Server Actions, tRPC, webhooks, edge functions, and RPCs. Add per-route auth/method/content-type matrices and safe POST adapters. | A route name or source match is only TRACED. Live testing requires a route-specific safe request contract. |
| Injection and input handling | Some static code analysis exists in auth and SQL modules. No general injection engine is shipped. | Add source review and staging-only canary tests for SQL/NoSQL injection, XSS, template injection, command injection, path traversal, CRLF/header injection, deserialization, XML/XXE, and GraphQL abuse. | Never spray destructive payloads at production. Prefer inert markers, timeouts, explicit route allowlists, and no external callbacks unless authorized. |
| Uploads and downloads | Supabase Storage policy checks, object listing probes, and signed URL inspection. | Add provider adapters for S3, GCS, Azure Blob, Cloudflare R2, Firebase Storage, and application upload endpoints. Test MIME/type mismatch, size caps, auth on downloads, path handling, and signed URL expiry. | Use synthetic files and isolated test buckets. Do not upload malware or overwrite user files. |
| Cloud and deployment | Some backend and platform fingerprints; SQL and source analysis. | Add read-only inventory for cloud IAM, public buckets, serverless function settings, container/Kubernetes configuration, Terraform/CloudFormation, preview deployments, and secret injection. | Read-only provider credentials must be least-privilege and explicitly scoped. Config files are TRACED, deployed state is separate evidence. |
| Dependencies and software supply chain | Package manifest exposure detection and repository/history secret scanning. | Add lockfile inventory, OSV/advisory matching, abandoned or risky dependency signals, install-script review, GitHub Actions permission checks, artifact provenance, SBOM output, and CI policy gates. | A vulnerable dependency version is not proof of an exploitable path. Tie findings to reachable packages and runtime use where possible. |
| Errors, privacy, and logging | Recon recognizes selected debug pages and stack traces. Evidence capture is redacted. | Add structured error response checks, PII/token leakage patterns, cache behavior for declared private pages, log source review, retention and access review, and audit-event completeness. | The scanner cannot inspect private logs without a separate approved integration. Redaction remains defense-in-depth, not a guarantee of zero sensitive content. |
| Business logic and abuse | Basic rate-limit probes and canary mass-assignment checks. | Add operator-defined workflows for coupons, checkout, refunds, invites, role changes, exports, quotas, and duplicate submissions. Add controlled concurrency tests only in staging. | Business impact needs an explicit scenario and test account. Generic fuzzing cannot infer correct business rules. |
| Realtime, webhooks, and integrations | Supabase Realtime adapter interface; some provider secret detection. | Ship provider-neutral adapters for WebSockets/SSE, webhook signature verification and replay protection, OAuth scopes, payment/email/storage integrations, and event authorization. | Adapter-dependent checks stay NOT TESTED until the adapter actually runs. |
| AI-enabled features (optional) | No dedicated LLM audit module. | Add separate tests for prompt injection, RAG tenant isolation, secret leakage, unsafe tool permissions, output validation, and indirect prompt injection through documents. | Keep this separate from ordinary web findings. Use synthetic records and read-only tools. |
| Reporting and remediation | Unified JSON/HTML/Markdown/SARIF report, evidence grades, fix and retest workflow. | Merge web posture and future modules into one coverage matrix. Add passed/failed/not-tested counts by control, route, role, and environment. | No module may claim global coverage from a sample of endpoints or tables. |

## Implementation roadmap

### P0 — done in this revision

- Reposition the product as a web application exposure auditor. Supabase remains one backend adapter.
- Add the `web` command with bounded HEAD and OPTIONS requests. It checks response headers, CORS reflection, visible session-cookie flags, and server banners.
- Add regression tests for severity and CORS evidence. Wildcard CORS is informational; reflected untrusted origins with credentials are high severity; reflected origins without credentials are not reported as proven private-data leaks.
- Document every module's live/static boundary and list what the current web phase does not test.

### P1 — next release, highest value

- Merge `recon`, `web`, `auth`, `secrets`, `storage`, `anon`, `isolate`, `mass-assignment`, and `internals` reports into one report schema. Make coverage and not-tested counts first-class.
- Build a provider-neutral API inventory and request adapter model. Support OpenAPI imports and route/method matrices. Do not replay arbitrary POST handlers.
- Add TLS certificate hostname/expiry checks and DNS posture checks as separate network modules.
- Extend private-response cache checks to operator-declared authenticated paths with a dedicated test session.

### P2 — access control and identity

- Replace Supabase-only assumptions in isolation with a provider-neutral role and resource adapter.
- Test BOLA/IDOR, BFLA, BOPLA, tenant boundary, and object export/download behavior with two or more dedicated users.
- Add OAuth/OIDC, MFA, recovery, reset, logout, refresh-token, and session-rotation test flows.
- Connect Next.js Server Action and route-handler source findings with deployed route inventory. Keep source-only results TRACED.

### P3 — source, dependencies, and cloud posture

- Add generic source-to-sink analysis for injection, SSRF, path traversal, unsafe deserialization, file handling, and browser DOM sinks.
- Add lockfile/advisory scanning, GitHub Actions workflow review, container/IaC checks, SBOM, and dependency provenance.
- Add least-privilege read-only adapters for object storage and cloud configuration providers.
- Add webhook, Realtime, and third-party integration adapters.

### P4 — controlled active testing

- Add inert canary probes for injection, upload validation, SSRF indicators, and abuse limits. Require staging or a declared isolated test environment.
- Add operator-authored business workflow scenarios and bounded concurrency tests.
- Keep writes restricted to declared disposable test records. Never mutate arbitrary customer data.
- Add an optional AI application module for prompt injection, RAG isolation, tool authorization, and output handling.

## Standards used to shape the roadmap

The coverage plan maps to the current OWASP Top 10:2025, OWASP Web Security Testing Guide, OWASP ASVS 5.0.0, and OWASP API Security Top 10:2023. These are reference frameworks, not proof that this product conforms to them. The project should track specific test IDs and requirements only after implementing and testing those controls.

- OWASP Top 10:2025: https://owasp.org/Top10/2025/
- OWASP Web Security Testing Guide: https://wstg.owasp.org/latest/
- OWASP ASVS 5.0.0: https://asvs.owasp.org/
- OWASP API Security Top 10:2023: https://api-security.owasp.org/editions/2023/en/0x11-t10/

## Claims the product must not make

- Do not say that every deployed table, API route, or cloud resource was enumerated unless an authoritative inventory proves the denominator.
- Do not claim real business-table writes were demonstrated from a canary test.
- Do not claim Server Actions, arbitrary POST handlers, WebSockets, webhooks, injection vectors, or Realtime channels were live-tested unless their adapters/probes actually ran.
- Do not call a repository migration snapshot production truth.
- Do not label a manual catalog snapshot `PROVEN`.
- Do not describe the tool as a complete penetration-testing product. It does not currently perform general-purpose injection fuzzing, full authenticated workflow testing, TLS cryptographic assessment, cloud IAM enumeration, or business-logic testing.
