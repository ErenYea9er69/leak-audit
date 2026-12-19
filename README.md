# stranger-test 0.4.0

Phase 1 (scope and authorization guard) and Phase 2 (evidence and redaction) of the Stranger Test audit: a fixed-scope check that proves whether someone with no account can read or change a client's user data. This repository contains the safety layer only. It contains no check, no report and no code that sends traffic on its own. Every later check is meant to send through one object, the recorder, which sends through the guard and writes the ledger.

## How the pieces fit
```
scope.json ──loadScope──▶ Scope (validated, frozen)
                              │
        check ──▶ recorder.request(req) ──▶ guard.request(req) ──▶ pinned transport ──▶ the network
                       │                          │ policy, budget, pacing,      (address checked inside
                       │                          │ kill switch                   the connection itself)
                       │                          ▼
                       └──────────────◀── GuardResponse
                       │
                       ▼ redact + minimize in memory, then append
                    ledger  (ledger.jsonl + captures/*.json)  ──▶ purge after delivery
```
- The **guard** decides whether a request may be sent, and sends it.
- The **recorder** pairs the guard with the ledger: every request ends as a `request` line or a `failure` line, and a response that cannot be recorded is not handed back.
- The **ledger** keeps masked evidence. Nothing unredacted is written to disk, ever.

## Stack
TypeScript 5.9 on Node 20 or newer, `zod` 4 as the only runtime dependency, tests with `node:test`, published to npm. Chosen over Python and Go because the next sections work on JavaScript bundles and a Lovable or Bolt user already has Node. The tradeoff is that the client needs Node 20+ instead of a single binary.

```
src/    errors.ts platform.ts scope.ts guard.ts budget.ts resolve.ts pinned.ts version.ts index.ts cli.ts   Phase 1
        redact.ts minimize.ts lock.ts ledger-format.ts ledger.ts purge.ts recorder.ts                 Phase 2
test/   one file per source file, plus no-direct-network.test.ts and evidence-boundary.test.ts (tripwires on the source),
        helpers.ts evidence-helpers.ts and tls-fixture.ts (a self-signed localhost certificate used only by pinned.test.ts)
root    package.json package-lock.json tsconfig.json scope.example.json .gitignore
```

## Run
```
npm install && npm test
node dist/src/cli.js validate scope.example.json
```
After publishing, the same commands work as `npx stranger-test ...`. 227 tests.

| Command | What it does |
|---|---|
| `validate <scope.json>` | Loads and validates the scope, checks the window is open and that no `STOP` file exists. |
| `check <scope.json> <METHOD> <url>` | Asks the guard whether a request would be allowed. Sends nothing. Prints `ALLOW ...` or exits with the denial's code. |
| `verify <scope.json>` | Read-only check of the evidence in `<scope.json>.evidence/`: hash chain, capture hashes, purge records, engagement match, and that the ledger accounts for every request the budget counted. Prints the head hash for the report. |
| `purge <scope.json> <report-file>` | Deletes the capture files once the report is delivered, keeps the ledger, records the deletion. |

`verify` and `purge` do not check the engagement window: they are used after delivery, usually after the window has closed. Create a file named `STOP` next to the scope file to engage the kill switch.

## The scope file
`scope.example.json` shows every field. Parsing is strict: unknown keys are errors, and a key that appears twice in the same object is an error instead of the last one silently winning. A BOM is accepted. Only objects returned by `parseScope` or `loadScope` are accepted by `createGuard` and `createLedger`; they are deep-frozen.

- **authorization**: owner name and email, `permission_ref` (where the signed permission lives), `granted_on`. Missing or incomplete means exit 12 and no scan. `granted_on` must be on or before the window start, compared in UTC.
- **window**: start and end, at most 30 days.
- **targets**: exact hosts, `*.` wildcards, `api_bases` (https, no port, no query, canonical path), Supabase project refs (20 lowercase letters). At least one is required.
- **allowed_actions**: `read`, and optionally `canary_write`, which also needs at least one canary table and one Supabase project.
- **canary_tables**: each must be named `canary_<something>`. This is a safety rule: a typo such as `profiles` in this list would otherwise make DELETE and PATCH possible on a real table.
- **limits**: `max_requests` up to 2000, `max_requests_per_second` up to 5. The ceilings are in code; a scope file cannot raise them.
- **emergency_contact**: name, email, E.164 phone. The email goes into the User-Agent of every request.

Rejected at parse time: a wildcard over a shared hosting domain (`*.vercel.app`, `*.lovable.app`, `*.github.io`, ...) or over a country-code second-level suffix (`*.co.za`, `*.com.tn`, ...); the shared domain itself as a host (`vercel.app`); any platform host (below); an `api_base` that is not canonical (`/v1/../` would widen to the whole host); control or invisible formatting characters in text fields.

## What the guard enforces
`guard.request()` runs these steps in order and sends nothing if one fails:

1. Kill switch: `guard.kill()` or a `STOP` file next to the scope file. Once seen, it stays engaged.
2. Engagement window, re-checked on every request, again after waiting for a rate slot.
3. URL shape: https only, no credentials, no port, no encoded slashes or NUL.
4. Platform blocklist, whatever the scope says: Supabase (platform domains, and any `/auth/v1` path wherever it sits), Stripe, PayPal, Paddle, Lemon Squeezy, Braintree, Adyen, Square, Razorpay, Lovable, Bolt, StackBlitz, Vercel, Netlify, GitHub, OpenAI, Anthropic, Auth0, Okta, Clerk, Google sign-in endpoints. Client apps on `vercel.app` or `lovable.app` are not blocked; they are the targets.
5. Target allowlist: declared hosts, wildcards, `api_bases` path prefixes, `<ref>.supabase.co` for declared projects.
6. Path shape: empty segments, semicolons and double-encoded characters are refused, because servers read them differently.
7. Action policy. GET, HEAD, OPTIONS are reads (a read with a body is refused). POST, PUT, PATCH, DELETE are allowed only on `https://<ref>.supabase.co/rest/v1/<canary table>` and only with `canary_write`. PATCH and DELETE also need a row filter (`id=eq.1`); `select`, `order`, `limit`, `offset`, `columns`, `on_conflict` and `apikey` do not count as one. Bodies are strings of at most 64 KiB.
8. Row limit. A GET on a PostgREST table path needs `limit` of 3 or less, also nested `x.limit`, and every embedded resource in `select` needs its own `<name>.limit`. The path is decoded and case-folded first, and the `/rest/v1/` segment is recognised **anywhere** in the path, so `/supabase/rest/v1/users` behind a proxy prefix is held to the same rule. A `select` that cannot be parsed is refused.
9. Headers: `Range`, `Host`, method and path override headers, `X-Forwarded-*`, client-IP headers and framing headers are refused. `Accept-Profile` and `Content-Profile` must be `public` on a write. At most 30 headers; names and values are validated.
10. Target address, checked twice. First an early check: the host is resolved and the request is refused if any address is loopback, private, link-local (cloud metadata), CGNAT, multicast, documentation, IPv4-compatible, IPv4-translated, site-local, reserved, non-canonical (`010.0.0.1`) or unparseable. Then, the check that holds: the real transport (`src/pinned.ts`) runs the same test **inside the connection's own DNS lookup**, and the socket connects to exactly the addresses that passed. There is no second resolution, so a DNS server that answers differently the second time (DNS rebinding) gets nothing. A refusal made there comes back as `OUT_OF_SCOPE` (exit 20). Both are skipped only when a test injects its own transport.
11. Budget and pacing, shared and durable, serialized so concurrent callers cannot overshoot.

Redirects are not followed; a 3xx comes back and the next hop goes through the guard again. Responses are capped at 5 MiB. Transport, timeout and mid-body failures surface as `TRANSPORT` (exit 30). Error messages carry origin and path only, never the query string. The real transport refuses to start when `NODE_TLS_REJECT_UNAUTHORIZED=0`.

### The pinned transport (`src/pinned.ts`)
The guard's default transport is built on Node's own `https` module, not on the global `fetch`, for one reason: with `fetch` the address check and the connection resolve DNS separately. It opens a new connection for every request (no pooled socket outlives its check), never follows a redirect, sends string bodies only, decodes gzip, deflate and brotli (the guard's 5 MiB cap applies to the decoded bytes), and applies the guard's 15 second timeout to the body as well as the headers. It is the only file allowed to import `https` and `dns`; `no-direct-network.test.ts` enforces that. The `resolver`, `isAllowed` and `ca` options exist only so tests can reach a local TLS server; production code passes none of them, and without them only public addresses are ever connected to.

### Budget
The count and the next free send slot live in `<scope file>.usage.json`, updated under a lock file, so a second guard, a second process or a restart continues the same allowance. A scope built with `parseScope` shares one in-memory budget per scope object. The count belongs to the engagement (authorization plus window): editing hosts or limits keeps it, a new authorization or window starts a new one. A corrupt or unwritable usage file stops the run. One request is spent when it is reserved, so a request cancelled while waiting for its slot still counts.

The budget and the ledger share one lock (`src/lock.ts`). The holder writes its process id, so a lock left by a killed process is cleared at once, not after a timeout; a live holder is never robbed before 10 minutes. Breaking a stale lock goes through a second lock (`<lock>.break`) and the lock is judged again after taking it, so two waiters cannot both break it, and a late one cannot remove a lock a third process has just taken. Six racing processes against a stale lock and a dead breaker are in the tests.

## Phase 2: evidence
```ts
const scope    = loadScope("scope.json");
const guard    = createGuard(scope);
const ledger   = createLedger(scope);                 // scope.json.evidence/, or pass { dir }
const recorder = createRecorder(guard, ledger);

const { response, line } = await recorder.request({ url }, { correlationId: "anon-read.profiles" });
ledger.verify();                                      // chain, captures, purge lines
ledger.head();                                        // { seq, sha256 }: put it in the report
ledger.purge({ reportPath: "report.pdf" });           // after delivery
```

### Recorder (`src/recorder.ts`)
Guard and ledger stay separate objects, but a check that calls `guard.request()` and forgets `ledger.record()` leaves traffic the report cannot account for. The recorder makes the pair a single call:
- A request the guard refuses, or that fails in transit, leaves a `failure` line with the error code, then the error is thrown again.
- A response that cannot be recorded (redaction failed, disk full, ledger corrupt) is **not returned**. The request was sent and its budget is spent, but evidence that is not in the ledger must not drive a finding. A `REDACTION_FAILED` failure line says the response was dropped.
- If the failure itself cannot be recorded, the call throws a `LedgerWriteError` that names both problems.

`verify` closes the loop: requests plus failures in the ledger must be at least the number the budget counted.

### Layout of one evidence directory
```
ledger.jsonl   append-only; one line per event; each line holds the sha256 of the previous line's bytes
captures/      000007-3fa91c2e.json ...  one per response: masked URL, allowlisted masked headers, minimized body. Purge deletes these.
ledger.lock    held for the milliseconds of one write
```
Line types: `init` (engagement id), `request`, `failure`, `recovered` (a crash fragment), `purge_begin`, `purge_end`. A ledger belongs to one engagement; opening it with another scope is refused. The ledger keeps only the skeleton: status, body hash and size, timestamps, correlation id, masked URL, row count, redaction counts by kind, capture file name and hash. A failure line holds the method, the masked URL and the error code. A URL that cannot be stored (not https, unparseable, over 8192 characters) is written as `[unparseable url]`, so the refusal is still in the ledger without its text.

### Redactor (`src/redact.ts`)
Everything is masked in memory before the ledger lock is taken or a file is opened. Masks are fixed tags, so nothing partial survives: `[email] [phone] [jwt] [token] [secret] [id] [name] [card] [iban] [ip] [pii]`.

By shape (in text, URLs, headers and JSON strings):
- emails (also `%40`), JWTs, `Bearer` tokens, vendor keys (`sb_secret_`, `sb_publishable_`, `sk_live_`, `ghp_`, `AKIA`, `AIza`, `xoxb-`, `npm_`, ...), any 32+ character mixed letter-digit run
- UUIDs, Stripe-style ids, phone numbers (`+` form and North American form)
- payment card numbers: 13 to 19 digits, first digit 2 to 6, Luhn-valid, as one run or grouped 4-4-4-4 / 4-6-5 with one consistent separator
- IBANs, with the mod-97 check
- US social security numbers
- IPv4 and IPv6 addresses (structure-checked, so `12:30:45`, `std::string`, MAC addresses and version strings are left alone)

By name (the value is masked whole, nested values included):
- secrets: `password`, `*_token`, `*_secret`, `apikey`, `signature`, `cookie`, ...
- `email`, `phone`, `id` / `*_id`, `name` / `full_name` / `username` / `handle` ...
- card and bank fields (`card_number`, `cvv`, `iban`, `account_number`), IP fields (`ip`, `last_login_ip`)
- `pii`: identity documents and tax numbers (`ssn`, `passport`, `national_id`, `cin`), birth date and address (`dob`, `address`, `street`, `zip`, coordinates), health and special categories (`diagnosis`, `medication`, `religion`, ...), and free text people write about themselves or others (`bio`, `notes`, `comments`), plus `salary`, `income`

Query strings count: `apikey=`, `token=`, `sig=`, `code=` are masked by name, `id=eq.42` becomes `id=eq.[id]`, `address=eq.x` becomes `address=eq.[pii]`, percent-encoding is decoded before judging, userinfo and fragments are dropped, 6+ digit path segments are masked. JSON stored inside a string is parsed and masked by key. The people named in the scope file are masked wherever they appear. `message`, `hint`, `details` and `code` are deliberately not masked: they carry the PostgREST error that tells a permission error from an empty table.

Properties that are tested: every pattern has a positive case and a near-miss; masking twice changes nothing (seeded fuzz plus the new rules); 5 MiB of hostile input aimed at each pattern finishes in seconds (every regex is linear; measured 0.1 to 2 s); depth and size bombs throw instead of exhausting memory; a realistic row with every class of personal data leaves none of it in the sample or anywhere on disk.

### Fail closed
If anything throws, `record` throws `RedactionError` (exit 40) and the evidence directory is byte-for-byte unchanged. Error messages never contain input. Before writing, every string headed for disk is checked again: masking it a second time must change nothing, under the built-in redactor, which stays in force even if you pass your own (yours can add masking, never remove it). Fields of a `GuardResponse` that the schema does not list are dropped.

### Data minimizer (`src/minimize.ts`)
A JSON array becomes `rows: N` plus its first element, masked. A root object with arrays inside is counted by its largest array and every array is listed by path. An object with no array (an error such as `{"code":"42501",...}`) has `rows: null` and is kept as its own sample. Sample strings are cut at 200 characters, nested arrays to one element, objects to 30 keys, after masking, never before. The hash and byte count are of the complete body.

**Free text is not stored.** It cannot be recognised by shape, so by default (`freeText: "mask"`) every string in the sample that is not a mask tag, a date or timestamp becomes `[text:N]`, N being its length. What stays readable: row count, column names, numbers, booleans, null, dates, the mask tags (`[email]`, `[card]`, ...), and the error fields (`code`, `message`, `hint`, `error`, `error_description`, `msg`, `status`) of an object that is an error body. Those are read only at the top of an error body, never in a row: a `message` column in a chat table is free text like any other, and `details` is never kept because Postgres puts the failing row in it. A non-JSON body keeps its first 256 masked characters only for a 3xx, 4xx or 5xx response (a server message or an error page); a 200 body is data and keeps only its length. An operator who accepts the risk can pass `createLedger(scope, { freeText: "keep" })`, which stores strings after the redactor has masked what it recognises.

### Append-only, in code
`ledger.ts` opens the ledger only with flag `a` and captures only with `wx`. It imports no function that can truncate, rename, delete or rewrite, and exports none; `evidence-boundary.test.ts` parses the source and fails if that changes. The hash chain makes edits visible: changing, deleting, reordering, duplicating or forging a line breaks `verify()`, and `record` and `purge` re-verify the whole ledger on every call and refuse to write to a broken one (exit 42). A symlink planted at `ledger.jsonl` or `captures/` is refused.

### Crashes
A write is: capture file (fsync), then ledger line (fsync). A process killed mid-line leaves a fragment; the next write terminates it and appends a `recovered` line stating its length and sha256. Nothing is deleted or rewritten, and `verify()` accepts an unreadable line only when a matching `recovered` line follows. A crash during a capture file leaves an orphan that purge sweeps. A lock left by a killed process is cleared at once (its pid is gone); one held by a live process is not taken over before 10 minutes. The tests use a real `SIGKILL`.

### Purge
Requires the report file to exist, be non-empty and not be the ledger. Deletes plain files in `captures/` whose names match the capture pattern; folders, symlinks and anything else are skipped and counted. Writes `purge_begin` (naming the files) before deleting, then `purge_end` (deleted, failed with error codes, orphans, modified, skipped, remaining). A begin with no end is a `verify()` warning and the next purge completes it. If a delete fails, the end line says which and `purge` throws exit 43. At most 5000 files per call; `remaining` says if more are left.

## Exit codes
0 ok, 1 internal, 2 usage, 10 scope file missing, 11 scope invalid, 12 authorization missing or incomplete, 13 window not open, 14 window expired, 20 out of scope, 21 platform blocked, 22 action not allowed, 23 limit violation, 24 budget exceeded, 25 kill switch, 26 invalid request, 30 transport failure, 40 redaction failed (nothing written), 41 ledger or capture write failed, 42 ledger corrupt or incomplete, 43 purge incomplete.

## Known limits
Phase 1:
- GET is treated as a read because HTTP says it should be safe. A GET to an Edge Function or a custom API route can still have side effects, and no guard can know. A later section should list the exact function and endpoint reads it needs in the scope.
- POST-based reads (GraphQL, POST RPC, storage list) are refused. A later section needs an explicit, scope-declared allowlist for them.
- `/auth/v1` is blocked everywhere, so test-account tokens must come from the operator, not from signing up through the tool.
- `Prefer: count=exact` is passed through. On a very large table it makes the database count every row.
- The guard constrains code that uses it. `no-direct-network.test.ts` fails on network modules, `fetch`, dynamic `import()` and `require()` outside the files that own them, but cannot stop code elsewhere.
- DNS rebinding is closed by the pinned transport. A hostile scope file can still declare a public host whose server is slow or large; the 5 MiB, 15 second and request-count limits bound that.
- Authorization is what the scope file says. Nothing checks that the signer controls the declared hosts; verify that outside the tool (a DNS TXT record, a file on the host).
- Wildcard rejection uses a built-in list plus a country-code pattern, not the full Public Suffix List.
- The lock files assume a local disk. One case remains: a breaker process that died while breaking, whose marker is cleared at the same instant by two more waiters. It needs three processes and two crashes at once, and removing it would need OS-level file locking, which Node does not expose. The effect is a request count one too low or a write that waits and fails; the ledger re-verifies its whole chain on every write, so it cannot be corrupted by it.

Phase 2:
- Free text cannot be recognised by shape, so the stored sample does not keep it (see Data minimizer). It still passes through memory: later phases that read the unredacted `GuardResponse` in memory must not copy strings into the report. In `freeText: "keep"` mode, names and addresses are masked only by column name and by shape, and a column called `description` holding someone's name stays as written unless you pass `createRedactor({ extraTerms: [...] })`.
- Not caught by shape: phone numbers without a `+` outside a phone-named field, short unlabelled secrets (under 32 characters), base64 secrets with `+` or `/`, `Basic` credentials, numeric ids shorter than 6 digits outside an id-named field, obfuscated emails, look-alike Unicode, cards with 20+ digits or mixed separators.
- `rows` and the sample describe the first response only; `redactions` counts what was masked in the stored material, not in every row.
- `bodySha256` is the hash of the unredacted body. For a very small body that is one guessable row, someone holding the ledger could confirm a guess by hashing it.
- Tamper-evident, not tamper-proof. The chain cannot show that lines were cut off the end, or that the whole file was replaced by a shorter self-consistent one; put `ledger.head()` in the delivered report. Anyone with write access can delete the directory.
- Delivery is not verified. `purge` checks that a report file exists and records its hash.
- Files are fsynced, directories are not. File modes (0600 and 0700) have no effect on Windows.

## Changes in 0.4.0
- DNS rebinding closed: the address check now runs inside the connection's own lookup (`pinned.ts`, built on `node:https`, no new dependency). Tested against a real local TLS server.
- Free text is no longer stored in the sample (`[text:N]`), with `freeText: "keep"` as an explicit opt-out. Error bodies keep their error fields.
- Stale-lock breaking goes through a second lock, for the budget and the ledger alike (the budget lock had no owner check at all). A multi-process test covers a stale lock plus a dead breaker.

## Changes in 0.3.0
Found by reading the code and probing it, each with a test:
- The `limit<=3` rule did not apply to PostgREST paths behind a prefix (`/supabase/rest/v1/users`): an unbounded read was allowed. It now matches anywhere in the path.
- Any table name in `canary_tables` made DELETE and PATCH legal on it, unfiltered. Names must now start with `canary_`, and PATCH and DELETE need a row filter.
- `recordFailure` threw on refusals whose URL could not be stored (`ftp:`, garbage, over 8192 characters), so exactly the hostile requests could not be ledgered. They are now recorded as `[unparseable url]`.
- Ledger completeness depended on callers. Added the recorder and the budget cross-check in `verify`.
- The redactor stored card numbers, IBANs, SSNs, IP addresses, birth dates, street addresses, passport and national ids in the sample row. Added shape rules and name rules and four mask kinds.
- Address filter: IPv4-compatible (`::7f00:1`), IPv4-translated, site-local (`fec0::`), `3fff::/20` and leading-zero IPv4 were treated as public.
- Exact shared hosting domains (`vercel.app`) were accepted as hosts; more platform hosts are blocked.
- `verify` and `purge` were library-only; they are now CLI commands.
- README said 5 MiB hostile inputs finish "well under a second"; measured 0.1 to 2 s.
