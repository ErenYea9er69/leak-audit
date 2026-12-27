# stranger-test

An evidence-led scanner for explicitly authorized application targets. It uses a scope file as the source of consent, applies request and rate limits through one network guard, records evidence locally, and masks credentials and returned values.

## Requirements

- Node.js 20 or newer.
- An owner-approved `scope.json` created with real contact and authorization details.
- A staging target whenever possible.

## Build and checks

```sh
npm ci
npm test
```

The test suite runs local contract checks and executes the live catalog query against a disposable embedded PostgreSQL database. It does not scan a target, simulate an HTTP response, or generate a target finding. A successful local test run proves build and local logic only. It does not prove a target is secure.

## Quick Supabase read check

Create a real scope file for the exact Supabase project. The scope must list the project ref and set `allowed_actions` to `read` only. Set the project's publishable key in the environment, then run:

In PowerShell:

```powershell
$env:SUPABASE_PUBLISHABLE_KEY = "your real publishable key"
node .\dist\src\cli.js quick .\scope.json https://your-project-ref.supabase.co
```

For a legacy `anon` JWT, set `$env:SUPABASE_ANON_KEY` and pass `--anon-key-env SUPABASE_ANON_KEY`. The command refuses secret keys and authenticated-user tokens. It sends bounded read requests, with a maximum of one returned row per request. Common table names stay labelled as guesses. Quick mode does not claim a complete frontend or schema inventory.

The `STOP` file next to the scope file stops further requests. Keep scope, key material, reports, and evidence directories out of source control.

## Live PostgreSQL catalog

`src/internals/catalog.ts` exports `LIVE_CATALOG_SQL`. Run it manually against the approved staging database inside a read-only transaction. The output includes table/view/function ACLs and should be passed to `internals --catalog`. The tool cannot independently prove which database produced an operator-supplied snapshot.

## Evidence status

See `app-target.md`, `security-coverage-plan.md`, and `CANT.md`. A check that needs a target, a second account, GitHub access, an AI/MCP rig, or a payment test account stays blocked until its real inputs and authorization exist. No blocked check is counted as a pass.
