# Stranger Test: whole-application security coverage plan

## Product boundary

Stranger Test should answer: what can an unauthenticated visitor, a normal account, a different tenant, a browser, or an exposed integration reach or learn from this application? It is an evidence-led exposure auditor with controlled active tests. It is not a claim of complete penetration testing or formal compliance.

Supabase is one backend adapter. The product must cover the web origin, frontend assets, API routes, identity/session layer, data and file stores, third-party integrations, cloud hosting, CI/CD, and operational artifacts.

## Coverage legend

- Shipped, live: a bounded request was sent and the exact response was evaluated.
- Shipped, static: source, SQL, manifests, or supplied configuration was analyzed. This is `TRACED` or `LEAD`, not live proof.
- Adapter required: a provider or protocol adapter must run before the area can be marked tested.
- Planned: no general implementation currently ships.

A section is never considered passed just because its neighboring section ran. Reports must expose the target, routes/resources discovered, sample size, roles used, request count, skipped items, and `not tested` items.

## Section-by-section plan

| Section | Current state | Keep, change, or add | Deliverable and acceptance test | Priority |
|---|---|---|---|---|
| 1. Scope, authorization, and safety | Shipped. HTTPS-only target guard, declared hosts/API bases, request budgets, pace limits, emergency window, STOP file, safe method allowlists. | Change. Add distinct scope entries for web origin, API origins, cloud resources, and allowed test roles. Keep methods and request bodies route-specific. | A test that every request, redirect, DNS result, and adapter action stays within scope and the shared ledger. | P0 / ongoing |
| 2. Recon and attack-surface inventory | Shipped, live GET/HEAD. Collects stack, scripts, source maps, client routes, API paths, Next.js route/action hints, exposed files, resource names, and external origins. | Expand. Import OpenAPI/Swagger, GraphQL schema metadata, framework manifests, webhook declarations, service-worker routes, and storage links. | Inventory all discovered routes with origin, path, source, method hints, and a coverage denominator where provider enumeration exists. | P1 |
| 3. Web perimeter and HTTP security | New in this revision. `web` sends bounded HEAD and OPTIONS checks and analyzes HSTS, CSP, framing, nosniff, Referrer-Policy, CORS reflection, visible session-cookie flags, and server banners. | Expand. Add TLS certificate hostname/expiry/chain, redirect-to-HTTPS, DNS CAA/DNSSEC/MX/SPF/DMARC, cache headers on declared private routes, and route-specific headers. | Local HTTPS fixture tests for each header/CORS case; network tests against explicit in-scope origin. Keep missing CSP/header findings low unless exploit evidence exists. | P0/P1 |
| 4. Public file and asset exposure | Shipped, live probes for selected env files, git metadata, backups, manifests, npmrc, compose, SQL dumps, debug pages, directory listing, API docs, source maps, and dev servers. | Expand probes by framework/provider. Add deployment bundles, export archives, log files, crash dumps, stale preview builds, public object URLs, and static site build metadata. | Fixture suite proving each file type is verified by content, not only status 200. Report paths tested and skipped. | P1 |
| 5. Frontend and browser data | Shipped, static scan of bundles/source maps and selected browser token storage patterns. | Add DOM XSS source-to-sink tracing, unsafe postMessage, service-worker cache scope, IndexedDB token use, browser storage data classification, SRI, and exposed internal routes. | Static test corpus with safe source/sink pairs, false-positive controls, and no payload execution. Browser test harness in staging for runtime behavior. | P2 |
| 6. Secrets and configuration | Shipped, static repo/history/bundle scans for several provider credentials, JWTs, and private keys. | Expand provider patterns, entropy+context detection, GitHub Actions logs/artifacts, Terraform state, Docker layers, dotenv variants, and secret lifecycle guidance. Add provider-specific validation as opt-in. | Synthetic secret fixtures, no raw secret in output, finding shows fingerprint/location only. Active checks require explicit per-provider permissions and use least privilege. | P1 |
| 7. Authentication and sessions | Shipped partly: cookie attributes, cache checks, token storage and JWT source patterns, middleware-only auth hints, bounded GET rate-limit checks. | Add dedicated auth adapter for login, logout, refresh, OAuth/OIDC, MFA, reset, magic links, session rotation, enumeration, and recovery. | Test matrix with user A/B and admin fixture. Assert token values never reach report or ledger. No password guessing. | P2 |
| 8. Authorization and multi-tenancy | Shipped for Supabase GET isolation and canary-only mass assignment. | Add generic API adapter and support object, function, and property authorization tests across roles/tenants. | BOLA/IDOR, BFLA, BOPLA, tenant cross-read, export/download and role matrix using synthetic records. Writes only on canaries. | P2 |
| 9. API and server-side routes | Shipped discovery and narrow Supabase read-only POSTs. Source inventory identifies Next.js Server Action IDs and route paths. | Add API spec import, tRPC/REST/GraphQL adapters, webhook route detection, route-specific safe request contracts, serverless/edge handlers, and runtime binding to source findings. | Every test case binds to a discovered operation, auth role, body schema, and safe expected behavior. No arbitrary POST replay. | P1/P2 |
| 10. Input validation and injection | Not shipped as a general test module. | Add static source review and staging-only canary tests for SQL/NoSQL injection, XSS, SSTI, command injection, path traversal, SSRF, CRLF, XML/XXE, deserialization, and GraphQL cost/batching. | Harmless marker tests first. Block out-of-scope DNS and external callbacks. Require explicit environment and route allowlist. | P3/P4 |
| 11. Upload, download, and object storage | Shipped for Supabase Storage HTTP/policy/signed URLs, plus canary-based tests elsewhere. | Add adapters for S3, GCS, Azure Blob, R2, Firebase Storage, and app upload/download routes. | Synthetic file tests for size, content type, auth, path traversal, overwrite, signed URL lifetime and object listing. Use isolated buckets. | P2/P3 |
| 12. Cloud and deployment configuration | Limited fingerprinting and source/config review. | Add read-only IAM and resource inventory, Terraform/CloudFormation/Kubernetes/Docker checks, serverless env configuration, preview deployments, and public ingress. | IaC fixture corpus plus read-only cloud API snapshots with account/region/time provenance. | P3 |
| 13. Dependency and software supply chain | Package manifest exposure only; no dependency risk engine. | Add lockfile parsing, OSV/NVD advisory matching, package age/maintenance signals, lifecycle script review, GitHub Actions permissions, artifact attestations, SBOM and CI gate. | Reproducible offline dependency fixture and advisory DB timestamp. Distinguish vulnerable version from reachable/exploitable code path. | P3 |
| 14. Errors, privacy, and operational data | Selected debug/stack-trace detection; evidence redaction. | Add response PII/token leakage rules, private route cache tests, log source review, debug metadata, audit trail completeness, retention and log access adapters. | Synthetic response/log corpus. Prove no secret appears in inventory, report, command output, or evidence metadata. | P2/P3 |
| 15. Business logic and abuse controls | Bounded rate-limit observations and canary mass assignment. | Add operator-authored scenarios for checkout, coupons, billing, refunds, invites, exports, quotas, and duplicate submissions. Add concurrency only in isolated staging. | Scenario DSL with preconditions, expected state transitions, rollback, and a strict action budget. | P4 |
| 16. Realtime, webhooks, and integrations | Supabase Realtime interface only; no turnkey provider implementation. | Ship WebSocket/SSE adapters, webhook signature/replay verification, OAuth scope checks, and payment/email/storage provider checks. | Adapter contract tests and test webhook endpoints; every subscription/event must be tied to declared scope and test identities. | P3 |
| 17. AI features (optional) | Not shipped. | Separate module for prompt injection, indirect document injection, RAG tenant isolation, data exfiltration, unsafe tool permissions, and output validation. | Synthetic tenant documents and read-only mock tools; never connect to real high-impact actions by default. | P4 / optional |
| 18. Unified reporting and remediation | Shipped for existing phases. New web posture is currently a separate `.web.json` file. | Change. Merge every module into one report schema and a route/role/control coverage matrix. Add `not_tested`, adapter-missing, and incomplete inventory as prominent states. | Integration tests showing findings, grades and evidence references survive report aggregation and SARIF conversion. | P1 |

## Release order

### Release A: broader self-serve read-only checks

1. Stabilize and merge the new web posture result into the unified report.
2. Add certificate and DNS checks.
3. Import OpenAPI definitions and connect route inventory to safe method checks.
4. Add more public artifact probes and generic secret formats.

### Release B: authenticated application testing

1. Introduce provider-neutral API adapters.
2. Add role and tenant matrices with dedicated test accounts.
3. Add login/session lifecycle and private cache tests.
4. Connect static Server Action/route findings to deployed routes.

### Release C: code, supply chain, and cloud configuration

1. Add source-to-sink checks and lockfile/advisory analysis.
2. Review CI/CD workflows, container images, infrastructure as code, and cloud IAM.
3. Add object-storage and integration adapters.

### Release D: controlled active testing

1. Add harmless injection canaries and upload validation tests in staging.
2. Add business workflow scenarios and controlled concurrency tests.
3. Add optional AI application testing.

## Product claim

Use: “An evidence-led web application exposure auditor that checks public assets, web configuration, secrets, identity, API access, storage and selected backend controls.”

Do not use: “Finds every website leak,” “complete penetration test,” or “proves your website is secure.” A web scan samples observable behavior. Authentication, business logic, cloud IAM, dynamic injection, race conditions, and provider-specific controls need their own test accounts, source inputs, safe adapters, or manual review.

## Reference standards

- OWASP Top 10:2025: https://owasp.org/Top10/2025/
- OWASP Web Security Testing Guide: https://wstg.owasp.org/latest/
- OWASP ASVS 5.0.0: https://asvs.owasp.org/
- OWASP API Security Top 10:2023: https://api-security.owasp.org/editions/2023/en/0x11-t10/
