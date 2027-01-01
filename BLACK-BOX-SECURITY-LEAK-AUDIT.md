# Black-Box Security Leak Audit Report

- **Target:** `https://any-book.vercel.app/`
- **Methodology:** External black-box attacker perspective (initial inputs: `target_url` + `authorized: true` only; **no** source code, `.rules` files, database credentials, staging URL, or accounts required)
- **Execution Engine:** `stranger-test-big-mode` v`0.8.0` MCP server (stdio JSON-RPC 2.0, protocol `2025-03-26`, `31` tools)
- **Live Audit Window:** `2027-01-01T15:59:37.122Z` → `2027-01-01T15:59:50.289Z`
- **Overall Live Audit Status:** **`BLOCKED`** (`web`, `auth`, `ai` live probes, and `conditional-auth` blocked by Vercel HTTP `403` anti-bot challenge after `recon` returned HTTP `200`; **incomplete assessment — do NOT treat as a pass**)
- **Authentication Requirement:** **`unknown`** (`recommendedStrategy: "blocked_by_waf"`; did **not** prompt for Account A / Account B because a WAF challenge is not an authentication wall)

> [!IMPORTANT]
> **Strict Separation of Live vs. Fixture Results & Non-Completion Caveats:**
> - All live findings below come strictly from the fresh MCP-only run against `https://any-book.vercel.app/` (`ledger: ok=true, entries=27, requests=26, failures=0`).
> - Fixture results from the automated unit suite (`46/47` in full run + `7/7` in `backend-idor-crud.test.ts` after aligning the discovery fixture; **all 47 unit tests green**) are kept in their own clearly labeled subsections and are **never** presented as live target security results.
> - HTTP `403` on selected paths does **not** prove complete backend protection.
> - HTTP `404` (missing resource) does **not** prove secure access control.
> - Publicly visible identifiers (`projectId`, `storageBucket`, client browser API key metadata) are **not** vulnerabilities by themselves.
> - Untested checks are **not** passed checks.

---

## 1. Public Attack Surface (Real Live Target)

Obtained via unauthenticated black-box `recon` (HTTP `200` on `/`, `24/24` requests before hitting Vercel's bot checkpoint on the subsequent `web` `HEAD /` probe) and passive DNS lookup:

- **Hosting:** **Vercel** (`confirmed` — `.vercel.app` hostname, `x-vercel-id`, `x-vercel-cache`)
- **Backend / Framework:** **Next.js** (`confirmed` — `x-nextjs-prerender`, `x-nextjs-stale-time`) + **React** (`confirmed` — bundle marker)
- **Database:** **Firebase Firestore** (`confirmed` — public client config in `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276`)
- **Storage:** **Firebase Storage** (`confirmed` — bucket reference `anybook-a5632.firebasestorage.app`)
- **External Services:** `google` (public API key metadata, redacted), `google_analytics` (GA4 measurement ID metadata, redacted)
- **Authentication Provider:** `unknown` (not reliably identifiable from public evidence alone)
- **Response Header Names Observed on `/` (`200`):** `access-control-allow-origin`, `age`, `cache-control`, `connection`, `content-disposition`, `content-type`, `date`, `etag`, `server`, `strict-transport-security`, `transfer-encoding`, `vary`, `x-matched-path`, `x-nextjs-prerender`, `x-nextjs-stale-time`, `x-vercel-cache`, `x-vercel-id`.
- **Routes Discovered:** `0` page routes, `0` GraphQL endpoints extracted inside the 24-request `recon` cap before `web` hit Vercel's HTTP `403` anti-bot challenge.

## 2. Exposed API Endpoints (Real Live Target)

- **Extracted from public crawl (`inventory.routes.apiPaths`):** **`0`** API endpoints discovered within the 24-request `recon` cap.
- **Third-party / first-party backend API referenced in bundle:** Firebase project `anybook-a5632` and Storage bucket `anybook-a5632.firebasestorage.app`.
- **No speculative endpoint guessing was performed** under the updated black-box methodology.

## 3. Exposed Identifiers (Real Live Target — `idor_analyze`)

| Kind | Location | Source | Sample | Predictable | Classification |
| --- | --- | --- | --- | --- | --- |
| `document_id` | `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276` | `backend` | `firebase_project:anybook-a5632` | No | `exposed_identifier` (**not a vulnerability by itself**) |
| `storage_object` | `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276` | `backend` | `firebase_bucket:anybook-a5632.firebasestorage.app` | No | `exposed_identifier` (**not a vulnerability by itself**) |

- **Total exposed identifiers:** `2`
- **Predictable sequential IDs:** `0`
- **User IDs / emails / order IDs / messages / private document IDs exposed:** **`0`** observed in the reachable unauthenticated sample.

## 4. Confirmed Data Leaks (Real Live Target)

- **Confirmed personal data / private record leaks:** **`0`** observed across the reachable unauthenticated endpoints and discovered Storage bucket.
- **Redaction verification across serialized `firebase`, `idor`, and `report` artifacts:**
  - Raw email addresses found: **`0`**
  - Raw Google API keys (`AIza...`) found: **`0`**
- **Important caveat:** Absence of leaks in this bounded, WAF-interrupted sample does **not** confirm that undiscovered routes, custom Firestore collections, or authenticated APIs are free of leaks.

## 5. Backend Access-Control Results (Real Live Target — Evidence-Only Black-Box Mode)

Under the updated strict black-box methodology (`allowDefaultGuesses: false`), `firebase (anybook-a5632)` probed **only** resources evidenced from reconnaissance:

| Check Kind | Target | HTTP Status | Result | Correlation ID |
| --- | --- | --- | --- | --- |
| `storage_bucket` | `anybook-a5632.firebasestorage.app` | `404` | `not_found` (missing at this exact name — **not** proof of secure access control) | `firebase.st.1` |

- **Firestore collections probed in this fresh run:** **`0`** — explicitly logged as `"No Firestore collection names were discovered in public bundles/routes; skipped speculative collection guessing."`
- **Static Security Rules inspection:** `rulesInspected: false` (optional in black-box mode; never claimed from HTTP responses alone).
- **Strict scope isolation verified via MCP `guard_check`:**
  - `firestore.googleapis.com/.../projects/anybook-a5632-prod/...` → **`OUT_OF_SCOPE`**
  - `firebasestorage.googleapis.com/v0/b/other-bucket-999.appspot.com/o?maxResults=1` → **`OUT_OF_SCOPE`**
  - `identitytoolkit.googleapis.com/v1/accounts:signInWithPassword` → **`PLATFORM_BLOCKED`**
  - `https://other-unapproved.example/` → **`OUT_OF_SCOPE`**

*(Historical note from earlier speculative-default run, separate from this evidence-only run: when 10 default Firestore names were previously guessed, all 10 returned HTTP `403`, and `anybook-a5632.appspot.com` returned HTTP `404`. Per policy, HTTP `403` on selected paths does not prove complete backend protection.)*

## 6. Authentication Findings (Real Live Target)

- **Status:** **`unknown`** (`auditStatus: "blocked"`, `recommendedStrategy: "blocked_by_waf"`).
- **Reason:** Immediately after `recon` (`200`), the `web` `HEAD /` probe hit Vercel's HTTP `403` anti-bot challenge (`x-vercel-challenge-token`). Per the new decision logic, a WAF challenge was **not** misclassified as an authentication wall, and the scanner did **not** prompt for Account A / Account B.
- **Exact prompt emitted on genuine application auth walls (verified by unit test, NOT triggered here):**
  > `"Public testing is complete. Authenticated testing requires two accounts. Please provide Account A and Account B through the secure credential input."`

## 7. IDOR / BOLA Findings

- **Real Live Target:** **`0` confirmed IDOR/BOLA vulnerabilities** (`0` resource-level API endpoints or user/document IDs were discovered within the reachable unauthenticated crawl; authenticated testing was blocked by Vercel's WAF challenge).
- **Controlled Fixtures (Separate — Automated Unit Tests, NOT Live Target Findings):**
  - `test/unit/backend-idor-crud.test.ts` verified detection of horizontal read, modify, ownership/role mass assignment, forged-owner creation, delete, and bidirectional storage leaks on a vulnerable mock backend, and proper `403` rejection across all `10/10` operations on a secured mock backend (with `cleanupVerified: true`).

## 8. Cross-Account Results

- **Real Live Target:** **Not performed** (`tempAccountsUsed: 0`; no genuine authentication wall was reached because Vercel's WAF blocked `web` probing, and no accounts were requested or created).
- **Controlled Fixtures (Separate — Automated Unit Tests):** Bidirectional `A ↔ B` isolation, forged-owner `POST`, failed auth (`401`), expired sessions (`401`), and guaranteed cleanup all passed (`7/7` in `backend-idor-crud.test.ts`).

## 9. Exposed Files and Storage Resources (Real Live Target)

- **Storage bucket discovered:** `anybook-a5632.firebasestorage.app` → HTTP `404` (`not_found`; no public object listing exposed at that exact name, though `404` does not prove secure access control).
- **Exposed sensitive files (`.env`, `.git`, etc.):** `8` of `39` probes ran inside `recon`'s `24`-request cap (none confirmed exposed); **`31` of `39` exposed-file probes were not run** due to the request cap.

## 10. Confirmed Vulnerabilities and Severity (Real Live Target)

**`0` critical · `0` high · `0` medium · `2` low · `1` info** (`3` confirmed `PROVEN` hardening findings total):

| ID | Phase | Severity | Grade | CWE | Object | Finding |
| --- | --- | --- | --- | --- | --- | --- |
| `F-001` | `dns` | `low` | `PROVEN` | `CWE-290` | `any-book.vercel.app` | SPF TXT record is missing |
| `F-002` | `dns` | `low` | `PROVEN` | `CWE-290` | `_dmarc.any-book.vercel.app` | DMARC record is missing |
| `F-003` | `dns` | `info` | `PROVEN` | `CWE-295` | `any-book.vercel.app` | CAA record is absent |

No unverified potential findings (`TRACED` / `LEAD` / `UNVERIFIED`) were emitted on the live target.

## 11. Redacted Evidence & Ledger Integrity

- **MCP Server:** `stranger-test-big-mode` v`0.8.0` (stdio JSON-RPC 2.0, unauth rejected with `AUTHORIZATION_MISSING`, `31` tools, `39` progress notifications, `stderr: null`).
- **Evidence Ledger (`evidence_verify`):**
  - `ok`: **`true`**
  - `entries`: **`27`**
  - `requests`: **`26`** (`24` recon + `1` blocked web HEAD + `1` Firebase Storage GET)
  - `failures`: **`0`**
  - `tornTail`: **`false`**
  - `problems`: **`[]`** · `warnings`: **`[]`**
  - `head.seq`: **`26`**
  - `head.sha256`: **`89eccd392cc28fae5d9b6f6f4b9fb650a49af2797b76b6b3e8c00930cd1d6512`**
- **Redaction:** `0` raw email addresses and `0` raw Google API keys found in serialized outputs.

## 12. Blocked and Untested Checks

- **Blocked (`4`):**
  - `web` — WAF/anti-bot challenge (`vercel`, `x-vercel-challenge-token`) on `HEAD /` (HTTP `403`); stopped further probing.
  - `auth` — skipped after WAF/anti-bot challenge on target origin.
  - `ai` — live probing skipped after WAF/anti-bot challenge.
  - `conditional-auth` — target origin blocked by WAF/anti-bot challenge.
- **Not Performed / Untested (`11`):**
  - `browser` (`--no-browser`; Playwright not installed).
  - `31 of 39` exposed-file probes (request cap `24/24`).
  - Speculative Firestore collection guessing (intentionally skipped in evidence-only black-box mode because zero collection names were discovered in public bundles).
  - `egress`, `internals`, `secrets`, `deps` (optional offline inputs not supplied).
  - `anon`, `storage` (Supabase — not detected on target).
  - `isolate`, `mass-assignment` (blocked by WAF challenge / no accounts or canary write scope).
  - Static Security Rules inspection (`firestore.rules` / `storage.rules` optional and not supplied).

## 13. Coverage Limitations

1. **Vercel anti-bot checkpoint** intermittently returns HTTP `403` (`x-vercel-challenge-token`) to automated clients, preventing full page/route/API discovery, header posture analysis, and auth-wall detection.
2. **Low `recon` cap (`24` requests)** did not fetch all JS chunks or all `39` exposed-file paths before stopping.
3. **No headless browser** (`Playwright` not installed), so client-rendered SPA routes, dynamic API calls, and post-hydration Firestore collection names were not captured.
4. **Black-box boundary:** Cannot determine internal server-side authorization rules, database schema, or custom collection names that are never exposed publicly.

## 14. Remediation Recommendations

1. **Provide authorized audit access to finish black-box coverage:** Add an allowlist/bypass rule for the audit scanner (or run against a staging/preview URL without Vercel's anti-bot checkpoint) and re-run with a higher `recon` budget + Playwright browser crawl so real routes, API endpoints, and Firestore collection names are captured from the running app.
2. **Conditional two-account testing:** Once dynamic testing reaches a genuine application authentication wall (not a WAF block), provide **Account A** and **Account B** through secure input to run bidirectional `A ↔ B` IDOR, BOLA, mass-assignment, and Storage isolation checks.
3. **DNS hardening (confirmed live `F-001`, `F-002`, `F-003`):** Publish restrictive SPF (`v=spf1 -all`) and DMARC (`v=DMARC1; p=reject;`) TXT records if email is not sent from this domain (or authorize legitimate senders), plus CAA records restricting certificate issuance.
4. **Confirm Storage bucket name:** Verify whether `anybook-a5632.firebasestorage.app` returning HTTP `404` reflects an unused/unprovisioned bucket or a different custom bucket name, and ensure any active bucket restricts listing and enforces per-user ownership.

---

### Changes Applied in This Black-Box Refactor
- [src/firebase/audit.ts](file:///c:/Users/hp/Desktop/leak-audit/src/firebase/audit.ts): Disabled default collection/bucket guessing unless `allowDefaultGuesses: true` is explicitly passed; added explicit `403` / `404` coverage caveats.
- [src/audit/command.ts](file:///c:/Users/hp/Desktop/leak-audit/src/audit/command.ts) & [src/mcp/tools.ts](file:///c:/Users/hp/Desktop/leak-audit/src/mcp/tools.ts): Wired evidence-only discovered collections (guessing strictly opt-in via `--guess-tables` / `guess_collections: true`).
- [src/auth/conditional.ts](file:///c:/Users/hp/Desktop/leak-audit/src/auth/conditional.ts): Added the exact two-account request message strictly for genuine application auth walls (never WAF challenges).
- [src/agent/executor.ts](file:///c:/Users/hp/Desktop/leak-audit/src/agent/executor.ts): Updated AI system prompt to attacker-style evidence-driven reasoning with explicit non-confusion rules.
- [src/report/render.ts](file:///c:/Users/hp/Desktop/leak-audit/src/report/render.ts): Added **Black-Box Coverage Caveat** to both Markdown and HTML reports.
- [test/unit/backend-idor-crud.test.ts](file:///c:/Users/hp/Desktop/leak-audit/test/unit/backend-idor-crud.test.ts): Added test proving default black-box Firebase audits never guess collections and auth walls emit the exact two-account prompt (`7/7` passed; prior full-suite run `46/47` failed only the old expectation that unmentioned `users` would be guessed, now fixed).
