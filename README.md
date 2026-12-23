# Stranger Test

Stranger Test audits Supabase exposure with explicit scope, request budgets, an append-only evidence ledger, and evidence grades. It does not send service-role or secret keys. It never writes to ordinary application tables.

## Requirements

- Node.js 22 or newer.
- An authorized Supabase project.
- A publishable Supabase key for anonymous checks.
- For two-account isolation, real test-user tokens stored in environment variables.
- For write testing, a dedicated `canary_*` table and explicit `canary_write` authorization.

## Install and test

```sh
npm install
npm run build
npm test
```

The CLI entry point after building is `node dist/src/cli.js`. The package also exposes the `stranger-test` executable when installed.

## Fast, read-only check

This is the smallest self-serve path. It accepts only a standard Supabase project origin, requires an explicit authorization acknowledgement, and reads a bounded list of 12 common table names. It does not crawl the application or inspect server-side code.

```sh
export SUPABASE_ANON_KEY='your-project-publishable-key'
node dist/src/cli.js quick https://abcdefghijklmnopqrst.supabase.co \
  --environment staging --authorized
```

Use the environment variable for the key. Do not put keys in command-line arguments, shell history, tickets, or reports. Quick mode is a self-attested check, not a substitute for a signed authorization record or a full audit. It writes a private local scope and report under `.stranger-test/quick/`.

## Full audit setup

Create a scope file with the guided wizard:

```sh
node dist/src/cli.js init https://abcdefghijklmnopqrst.supabase.co
```

The wizard asks for the actual owner, contact, authorization reference, and environment. In non-interactive environments, pass `--owner`, `--email`, `--permission`, and `--environment` explicitly. Read-only scopes do not need a phone number. A scope that enables `canary_write` must name at least one `canary_*` table and provide a real E.164 emergency contact number.

Validate the generated scope before sending traffic:

```sh
node dist/src/cli.js validate scope.json
```

Run anonymous access checks:

```sh
node dist/src/cli.js anon scope.json https://abcdefghijklmnopqrst.supabase.co \
  --guess-tables --sql supabase/migrations
```

`--catalog` may be used instead of, or alongside, `--sql` for live function evidence. Only scope-allowlisted public-schema RPCs that the supplied evidence identifies as `STABLE` or `IMMUTABLE` and set-returning can receive the bounded zero-argument POST probe. The request pins both `Accept-Profile` and `Content-Profile` to `public` so a project default schema cannot redirect the function lookup.

## Deployed PostgreSQL catalog snapshot

The repository SQL analyzer cannot prove the deployed database matches the migrations. To inspect deployed state, run `LIVE_CATALOG_SQL` from `src/internals/catalog.ts` in a read-only transaction using a database role that can read the catalog:

```sql
BEGIN READ ONLY;
-- Run the SQL in src/internals/catalog.ts and save the returned JSON value.
ROLLBACK;
```

Save the JSON result to `live-catalog.json`, then run:

```sh
node dist/src/cli.js internals scope.json --catalog live-catalog.json
```

The snapshot includes capture time, database name, PostgreSQL version, the read-only transaction flag, tables, RLS enabled/forced flags, permissive and restrictive policies, policy commands and roles, `USING`, `WITH CHECK`, views, and function properties. It is a manually supplied snapshot, so findings remain `TRACED`. The report records that metadata and warns when it is absent, when the transaction flag is not read-only, or when the intended project cannot be independently verified. Capture it close to the audit and record how you matched the database host to the project. A repo-only result describes the SQL supplied, not production state.

## Two-account isolation

Start from `examples/isolation.template.json`. Set `ANON_KEY`, `USER_A_TOKEN`, and `USER_B_TOKEN` in the environment. Replace every `REPLACE_ME` identifier with IDs from your two dedicated test users and their canary rows.

```sh
export ANON_KEY='your-publishable-key'
export USER_A_TOKEN='user-a-access-token'
export USER_B_TOKEN='user-b-access-token'
node dist/src/cli.js isolate scope.json examples/isolation.template.json
```

Isolation tests use GET requests. They do not attempt cross-account writes against real tables.

## Canary write test

Only use a dedicated canary table. Review `examples/seed-canaries.sql`, run it in a non-production project, and replace the sample user IDs before inserting test rows. Then create a scope that explicitly names `canary_profiles`, includes `canary_write`, and includes an emergency phone number. Configure an admin test token if the test needs a separate restoration role.

```sh
node dist/src/cli.js mass-assignment scope.json examples/isolation.template.json
```

Every mutation, readback, and restoration goes through the scope guard and ledger. The tool rejects write requests to tables whose names do not start with `canary_`. Do not rename a production table to work around that rule.

## Evidence grades and limits

- `PROVEN` means the tool observed the result through a live, bounded request or a controlled canary test.
- `TRACED` means static SQL/source analysis or a manually supplied catalog snapshot supports the finding. It does not establish deployed runtime state.
- Canary write findings prove the tested mechanism on the declared canary table only. Real-table write risk remains `TRACED`; the tool does not mutate real application rows.
- GraphQL checks send a metadata-only `__typename` selection. They do not grade PII column visibility.
- Server Actions and arbitrary application POST handlers remain untested. Source review can trace server-side key usage, but a route name does not prove a POST body is safe to replay.
- Table coverage reports names found in public code and explicit `--table` flags. Guessed names and server hints appear separately. This is not a count of every deployed table.
- Each readable table's first response is limited to one row. Sensitivity grading combines that row with up to two more rows from a separate bounded request, so the sample never exceeds three rows. It prefers newest rows when a recognized timestamp column exists; otherwise it selects a bounded random offset. If the count estimate is unavailable, the random offset falls within the first 100 rows. `returned` describes the first response; `sensitivity.rowsLooked` describes the complete sample.

## Stop and verify

Create a `STOP` file next to the scope file to stop further requests. After a run:

```sh
node dist/src/cli.js verify scope.json
```

After delivering the report, purge captured response bodies while preserving the ledger:

```sh
node dist/src/cli.js purge scope.json scope.json.anon.json
```

The ledger contains request metadata and integrity hashes. Review output files before sharing them.
