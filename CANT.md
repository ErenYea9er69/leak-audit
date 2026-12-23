# CANT: work not completed or not tested

Release date: 2026-12-23

This file is deliberately strict. `BLOCKED` means the scanner did not run the target check. It does not mean the target passed or failed.

## Target rig missing

The uploaded archive contains only the scanner. It does not contain an application target, staging URL, confirmed domain scope, target repository, Supabase project credentials, read-only database catalog snapshot, two real test accounts, AI/MCP endpoint, payment test provider, or DNS ownership details. No target traffic was sent during this task.

## Per-module status

| Module | Status | What is missing or unverified |
|---|---|---|
| Surface map / browser | BLOCKED | Existing `src/recon/` performs guarded static HTTPS fetching and parsing. It is not Playwright and does not observe rendered SPA actions, XHR/fetch, WebSockets, or authenticated browser state. No consented target URL was supplied. |
| Secrets / exposed files | BLOCKED for target scan | Local scanner code exists. The uploaded project is the scanner itself, not the target app or its repository/history. No live bundle or authorized GitHub history was analyzed. Key pattern matches do not validate a provider credential. |
| Supabase live Data API | BLOCKED | Quick mode and one-row guards were changed, but no target project URL or publishable key was provided. No live request was made. |
| Supabase grants / RLS | BLOCKED for live evidence | Direct ACL and effective privilege collection (`has_schema_privilege`, `has_table_privilege`, `has_function_privilege`) and ACL-aware analysis were added to `LIVE_CATALOG_SQL`, but no PostgreSQL/Supabase database executed the query. No catalog snapshot was supplied. SQL query correctness and the target role configuration remain unverified. |
| Two-account isolation | BLOCKED | The existing engine is read-only and uses GET replays. No real A/B accounts, tokens, tenant IDs, or observed routes were supplied. |
| Login / session | BLOCKED | No staging login, session, reset or OAuth flow was supplied. |
| AI / MCP | BLOCKED | No owner-controlled AI endpoint, MCP server, seeded harmless marker, A/B identities, test provider key, or spend cap was supplied. No prompts or tool calls were sent. |
| Dependencies / n-days | BLOCKED for target app | No target lockfile or deployed framework inventory was supplied. No OSV/CISA KEV finding was generated. |
| GitHub / supply chain | BLOCKED | No target repository or read-only GitHub authorization was supplied. |
| Third-party data egress | BLOCKED | No browser run or seeded target identity was available to observe outbound payload fields. |
| Payment / business logic | BLOCKED | No provider test-mode account, keys, webhook secret, or isolated checkout rig was supplied. No write, charge, refund, coupon, race, or OTP test was attempted. |
| DNS / TLS / mail auth | BLOCKED for target domain | No target domain and ownership/consent scope was supplied. |
| Monitoring / retest | BLOCKED | No completed target finding or applied fix exists to retest. No monitor was scheduled. |

## Build and test status

- Three pure local contract tests passed. They check the one-row constant, direct plus effective catalog privilege-query construction for schemas/relations/functions, and quick-mode URL validation.
- Those tests ran using the globally installed TypeScript 5.8.3 and Node 22.16.0. They did not send HTTP requests and did not create scanner findings.
- `npm ci` is BLOCKED in this environment. The registry lookup for `registry.npmjs.org` failed with `EAI_AGAIN`. The attempted install left no installed package files.
- `npm run build`, the package's `npm test`, and `npm pack --dry-run` are BLOCKED because the dependency install did not complete. Do not treat the isolated contract-test run as a full package build.
- The release ZIP omits `dist/`. Run `npm ci` and `npm test` in a network-enabled environment to generate a fresh `dist/` and verify the complete package.

## Safety decisions

- No unauthorised target was scanned.
- No mock HTTP response or simulated target finding was used as proof.
- No destructive write, mass-assignment request, delete, DoS, exploit attempt, or paid inference call was made.
- Existing `mass-assignment` code can perform writes against a declared canary. It remains unused and should stay disabled until an isolated disposable canary and explicit write permission exist.
- `src/recon/` hardcoded fingerprints and `COMMON_TABLES` remain discovery heuristics. The report must keep them distinct from resources discovered through real target responses.
