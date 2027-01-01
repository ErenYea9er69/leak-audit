# stranger-test (Big Mode)

An evidence-led, **Big Mode-only** security auditor and MCP server for explicitly authorized application targets. Every live check requires a real owner-approved `scope.json`, passes through one network guard with strict rate/request limits and a `STOP` kill switch, records evidence in a hash-chained ledger, and masks credentials and returned values.

Quick mode and unverified self-check bypasses have been removed. All capabilities run exclusively through **Big Mode**, exposed via CLI, programmatic API, JSON-RPC 2.0 MCP server, and an AI-driven multi-step execution layer.

## Requirements

- Node.js 20 or newer.
- An owner-approved `scope.json` created with real contact and authorization details (`stranger-test init`).
- An LLM API key (`GROQ_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, or `LLM_API_KEY`) when running the AI-driven execution loop (`agent` CLI or `ai_agent_run` MCP tool).

## Build and checks

```sh
npm ci
npm test
```

## Big Mode CLI

Only two user inputs are required to start an audit: **target URL** and **explicit authorization confirmation**. Deployment environment, hosting, backend, database (Neon, Supabase, PostgreSQL, MySQL, PlanetScale, MongoDB Atlas, Turso, Firebase, etc.), authentication, storage, and external services are detected automatically from evidence.

```powershell
# 1. Create a minimal authorized scope (only URL + explicit confirmation)
node .\dist\src\cli.js init https://staging.example.com --confirm-authorized

# 2. Verify authorization, window, budget, and STOP kill switch
node .\dist\src\cli.js validate .\scope.json

# 3. Run the unified Big Mode audit (auto-detects environment & stack)
node .\dist\src\cli.js audit .\scope.json --format json --out .\audit.json

# 4. Optional: provide a validated publishable Supabase key only if Supabase is detected
$env:SUPABASE_PUBLISHABLE_KEY = "your real publishable key"
node .\dist\src\cli.js audit .\scope.json --anon-key-env SUPABASE_PUBLISHABLE_KEY --guess-tables
```

## MCP Server (stdio JSON-RPC 2.0)

Start the Big Mode MCP server over stdio (supports both newline-delimited JSON and `Content-Length` framing):

```powershell
$env:STRANGER_TEST_MCP_TOKEN = "your-strong-session-token"
node .\dist\src\cli.js mcp --require-auth --scope .\scope.json
```

All capabilities are exposed as typed MCP tools (`scope_init`, `scope_verify`, `guard_check`, `audit_big_mode`, `stack_detect`, `recon_scan`, `web_posture`, `auth_audit`, `auth_lifecycle_assess`, `temp_account_run`, `dns_tls_audit`, `ai_mcp_audit`, `egress_audit`, `anon_access_check`, `isolation_check`, `mass_assignment_check`, `storage_audit`, `internals_audit`, `secrets_scan`, `deps_supply_chain`, `attack_plan_build`, `report_build`, `fix_plan`, `retest_diff`, `sarif_export`, `evidence_verify`, `evidence_purge`, and `ai_agent_run`).

## ID-Free Audit with Conditional Authentication

Every Big Mode audit starts **without authentication or a user ID** and inspects everything reachable unauthenticated first. When real responses show authentication is required (`401`/`403` or protected/login routes), Big Mode automatically switches in priority order:

1. **Client-provided test credentials** (`--isolation <file>` or `USER_A_TOKEN` / `USER_B_TOKEN` / `ADMIN_TOKEN` / `TENANT_2_TOKEN` env vars) — zero account creation.
2. **Explicitly authorized temporary test accounts** (`"temp_account_test"` in `scope.allowed_actions` plus `temp_accounts` in `scope.json` or `--temp-auth-config <file>`): creates at most 2 minimal synthetic accounts with ephemeral in-memory passwords, runs authenticated isolation probes, deletes only audit-created test data/sessions/accounts in a guaranteed `finally` block (refusing log/audit/security paths), verifies deletion via post-cleanup checks, and reports anything unremoved.
3. **Auth-required, not authorized**: preserves all unauthenticated findings and clearly reports the protected routes and authorization needed for deeper testing.

Pass the bearer token in `initialize` (`params._meta.authorization`) or per `tools/call` (`params._meta.authorization`). Every target-touching tool also enforces scope validation, engagement window checks, and the `STOP` kill switch.

## AI-Driven Execution Layer

```powershell
node .\dist\src\cli.js agent .\scope.json --goal "Verify scope, scan provided repo files for secrets and dependencies, build a unified report, and summarize findings"
```

After every tool call, the AI analyzes the actual tool output inside `<tool_output>` untrusted-data boundaries, decides whether results are sufficient, whether more information or parameter adjustments are needed, blocks duplicate calls, enforces non-retryable auth/kill-switch stops, and returns progress events, tool results, errors, and a grounded final summary.

## Live PostgreSQL catalog

`src/internals/catalog.ts` exports `LIVE_CATALOG_SQL`. Run it manually against the approved staging database inside a read-only transaction and pass the output to `internals --catalog` (or the `internals_audit` MCP tool).
