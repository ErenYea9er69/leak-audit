# CANT: work not completed or not tested

Release date: 2026-12-23

This file is deliberately strict. `BLOCKED` means the scanner did not run the target check. It does not mean the target passed or failed.

## Target rig missing

The uploaded archive contains only the scanner. It does not contain an application target, staging URL, confirmed domain scope, target repository, Supabase project credentials, read-only database catalog snapshot, two real test accounts, AI/MCP endpoint, payment test provider, or DNS ownership details. No target traffic was sent during this task.

## Per-module status

| Module | Status | What is missing or unverified |
|---|---|---|
| Surface map / browser | BLOCKED | Existing `src/recon/` performs guarded static HTTPS fetching and parsing. It is not Playwright and does not observe rendered SPA actions, XHR/fetch, WebSockets, or authenticated browser state. No consented target URL was supplied. |
| Secrets / exposed files | Scanner expanded (AI/gateway keys + agent configs); BLOCKED for target scan | `src/secrets/scan.ts` now detects OpenRouter, Groq, Hugging Face, Pinecone, Google API keys (with Gemini capability warning), LiteLLM/gateway, and DeepSeek keys. `src/secrets/agent-configs.ts` flags `.claude/settings.json` / `.cursor/mcp.json` / `mcp.json` execution hooks, HTTP MCP endpoints, and secret env var names. No live target bundle or authorized GitHub history was analyzed. Key pattern matches do not validate a provider credential. |
| Supabase live Data API | BLOCKED | Quick mode and one-row guards were changed, but no target project URL or publishable key was provided. No live request was made. |
| Supabase grants / RLS | BLOCKED for live evidence | Direct ACL and effective privilege collection (`has_schema_privilege`, `has_table_privilege`, `has_function_privilege`) and ACL-aware analysis were added to `LIVE_CATALOG_SQL`, but no PostgreSQL/Supabase database executed the query. No catalog snapshot was supplied. SQL query correctness and the target role configuration remain unverified. |
| Two-account isolation | BLOCKED | The existing engine is read-only and uses GET replays. No real A/B accounts, tokens, tenant IDs, or observed routes were supplied. |
| Login / session | BLOCKED | No staging login, session, reset or OAuth flow was supplied. |
| AI / MCP | Offline analyzer shipped; BLOCKED for live target | `src/ai/` (`stranger-test ai`) analyzes MCP server manifests (unauthenticated/write tools, open OAuth DCR, tool-description poisoning) and AI source files (raw-HTML output sinks, missing auth/quota hints) mapped to OWASP LLM/Agentic Top 10 2026. No owner-controlled AI endpoint, MCP server, seeded harmless marker, A/B identities, test provider key, or spend cap was supplied; no live prompts or tool calls were sent. |
| Dependencies / n-days | Offline scanner shipped; BLOCKED for target app | `src/deps/` (`stranger-test deps`) parses `package-lock.json`, matches a supplied OSV/KEV advisory snapshot, checks lifecycle scripts (Shai-Hulud patterns), unpinned GitHub Actions / `write-all` permissions, and Next.js middleware-only auth. No target lockfile or live advisory feed was supplied. |
| GitHub / supply chain | Workflow & script analyzer shipped; BLOCKED for target repo | `src/deps/scan.ts` checks workflow SHA pinning and permissions, and `src/secrets/agent-configs.ts` checks agent config hooks. No target repository or read-only GitHub authorization was supplied. |
| Third-party data egress | Offline analyzer shipped; BLOCKED for live capture | `src/egress/` (`stranger-test egress`) flags credential/PII fields in outbound vendor payload metadata and over-broad/stale OAuth grants. No browser run or seeded target identity was available to observe live outbound payload fields. |
| Payment / business logic | BLOCKED | No provider test-mode account, keys, webhook secret, or isolated checkout rig was supplied. No write, charge, refund, coupon, race, or OTP test was attempted. |
| DNS / TLS / mail auth | Snapshot analyzer shipped; BLOCKED for target domain | `src/dns/` (`stranger-test dns`) analyzes SPF, DMARC, CAA, dangling CNAMEs, and TLS expiry/protocol/trust from a supplied snapshot. No target domain and ownership/consent scope was supplied. |
| Monitoring / retest | Unified report expanded; BLOCKED for target retest | `src/report/` now merges `web`, `deps`, `dns`, `ai`, and `egress` alongside existing phases. No completed target finding or applied fix exists to retest. No monitor was scheduled. |

## Build and test status

- `npm ci` completed successfully in this environment and reported zero known vulnerabilities in the installed dependency tree.
- `npm test` completed successfully: TypeScript build passed and all eleven tests passed. The tests cover one-row limits, effective catalog privilege SQL, quick-mode URL validation, execution of `LIVE_CATALOG_SQL` against a disposable embedded PostgreSQL database, expanded AI/gateway secret detection, agent-config hook scanning, dependency/lockfile/workflow/middleware-auth checks, DNS/TLS/mail-auth snapshot checks, AI/MCP static checks, third-party egress/OAuth scope checks, and unified report merging across `web`, `deps`, `dns`, `ai`, and `egress`.
- `npm pack --dry-run` completed successfully and included the generated `dist/src/` runtime and declaration files. No source ZIP was present in the workspace to replace; the generated `dist/` is ignored by Git and is recreated by `npm test`.
- The embedded PostgreSQL run validates query execution and sample catalog output. It does not validate a live Supabase project's exact PostgreSQL version, extensions, roles, grants, or policies.
- Local tests do not send target HTTP requests and do not create target findings. Do not treat them as a target scan or a security pass.

## Safety decisions

- No unauthorised target was scanned.
- No mock HTTP response or simulated target finding was used as proof.
- No destructive write, mass-assignment request, delete, DoS, exploit attempt, or paid inference call was made.
- Existing `mass-assignment` code can perform writes against a declared canary. It remains unused and should stay disabled until an isolated disposable canary and explicit write permission exist.
- `src/recon/` hardcoded fingerprints and `COMMON_TABLES` remain discovery heuristics. The report must keep them distinct from resources discovered through real target responses.
