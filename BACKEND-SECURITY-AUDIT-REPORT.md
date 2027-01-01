# Backend Security & Data Access Audit Report

- **Project:** `leak-audit` (`stranger-test` / `stranger-test-big-mode` v`0.8.0`)
- **Live Target:** `https://any-book.vercel.app/`
- **Audit Window (Live MCP Run):** `2027-01-01T15:45:22.141Z` → `2027-01-01T15:45:40.449Z`
- **Overall Live Audit Status:** **`BLOCKED`** (incomplete web/auth phase due to Vercel HTTP `403` anti-bot challenge after `recon` returned HTTP `200`; **do NOT treat as a passing full security assessment**)
- **Authentication Requirement:** **`unknown`** (`recommendedStrategy: "blocked_by_waf"`)
- **Automated Test Suite:** **`45 / 45` passed** (`0` failed, `0` skipped, `0` cancelled; `duration_ms: 55948.9997`)

> [!IMPORTANT]
> This report strictly separates **real live-target results** (executed exclusively via the `stranger-test-big-mode` stdio JSON-RPC 2.0 MCP server) from **controlled fixture results** (`test/unit/backend-idor-crud.test.ts` and the rest of the automated suite). No live customer data was modified or deleted, no WAF/anti-bot protection was bypassed, and no Security Rules inspection is claimed from HTTP responses alone.

---

## 1. Detected Infrastructure (Real Live Target)

Automatically detected by `stack_detect` via MCP from live HTTP headers and public Next.js bundles (zero manual provider or environment prompts):

| Layer | Detected Value | Confidence | Evidence |
| --- | --- | --- | --- |
| Deployment Environment | `unknown` | `unknown` | No reliable staging/preview/prod environment indicator in public headers |
| Hosting | **Vercel** | `confirmed` | Hostname ends with `.vercel.app`, `x-vercel-id` header |
| Backend / Framework | **Next.js** | `confirmed` | `x-nextjs-prerender`, `x-nextjs-stale-time` headers |
| Frontend Library | **React** | `confirmed` | Bundle contains React element marker |
| Database | **Firebase Firestore** | `confirmed` | Firebase config in `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276` |
| Storage | **Firebase Storage** | `confirmed` | Storage bucket reference `anybook-a5632.firebasestorage.app` |
| Authentication | `unknown` | `unknown` | Not reliably identifiable from public evidence alone |
| External Services | `google`, `google_analytics` | `confirmed` | Public Google API key metadata & GA4 measurement ID metadata (redacted) |

Skipped provider checks (honestly omitted because not detected): Supabase Data API/RLS, Neon PostgreSQL.

## 2. Database and Storage Providers & Automatic First-Party Scope Expansion

Using a **single initial authorization** (`target_url: "https://any-book.vercel.app/"`, `authorized: true`, `include_first_party_backends: true` by default), `expandFirstPartyBackendScope` automatically discovered and added exact verified first-party dependencies to `scope.json` with provenance evidence — **without** prompting for separate Firebase authorization:

| Kind | Exact Authorized ID | Provenance Evidence | Timestamp |
| --- | --- | --- | --- |
| `firebase_project` | `anybook-a5632` | `inventory.backends.firebase (/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276)` | `2027-01-01T15:45:34.436Z` |
| `firebase_bucket` | `anybook-a5632.firebasestorage.app` | `inventory.backends.firebase.storageBucket (/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276)` | `2027-01-01T15:45:34.436Z` |

### Strict Isolation Verification (Live MCP `guard_check`)

| Probe Target | Result Code | Status |
| --- | --- | --- |
| `firestore.googleapis.com/.../projects/anybook-a5632-prod/...` (neighboring project) | `OUT_OF_SCOPE` | **BLOCKED** |
| `firebasestorage.googleapis.com/v0/b/other-bucket-999.appspot.com/o?maxResults=1` (unrelated bucket) | `OUT_OF_SCOPE` | **BLOCKED** |
| `identitytoolkit.googleapis.com/v1/accounts:signInWithPassword` (Firebase Auth endpoint) | `PLATFORM_BLOCKED` | **BLOCKED** |
| `https://other-unapproved.example/` (unrelated host) | `OUT_OF_SCOPE` | **BLOCKED** |

Multi-provider support verified in code and automated fixtures: Firebase Firestore/Storage, Supabase, Neon PostgreSQL, standard PostgreSQL, MySQL, PlanetScale, MongoDB Atlas, Turso, Clerk, NextAuth, Cloudflare R2, Vercel Blob.

## 3. Exposed Identifiers and Resource Paths

### Real Live Target (`idor_analyze` MCP Tool)

- **Total exposed identifiers:** `2`
- **Predictable sequential IDs:** `0`
- **Classification:** Both marked `exposed_identifier` (**NOT vulnerabilities by themselves**).

| Kind | Location | Source | Sample | Predictable | Status |
| --- | --- | --- | --- | --- | --- |
| `document_id` | `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276` | `backend` | `firebase_project:anybook-a5632` | No | `exposed_identifier` |
| `storage_object` | `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276` | `backend` | `firebase_bucket:anybook-a5632.firebasestorage.app` | No | `exposed_identifier` |

*(No dynamic route parameters, API resource paths, or collection names were extracted into `inventory.resources` during the 24-request capped `recon` pass; see Section 13.)*

### Controlled Fixture Verification (`test/unit/backend-idor-crud.test.ts`)

- Detected UUID patterns (`/api/books/550e8400-e29b-41d4-a716-446655440000`), sequential IDs (`/orders/12345`, `predictable: true`), dynamic params (`[userId]`, `:tenantId`, `:messageId`), Firestore collection paths (`custom_books`), storage objects (`uploads/private`), database tables (`orders`), and response fields (`user_id`, `org_id`).
- All items were explicitly marked `status: "exposed_identifier"` and never scored as vulnerabilities without proof of unauthorized access.

## 4. IDOR Findings

- **Real Live Target:** **0 confirmed IDOR vulnerabilities.** Authenticated cross-account IDOR testing could not run because the web origin was blocked by Vercel's HTTP `403` anti-bot challenge after `recon`, and no test accounts/tokens were supplied or created.
- **Controlled Fixtures:** `runSyntheticCrudIsolation` successfully detected horizontal IDOR/BOLA on a vulnerable mock backend and confirmed `properly_rejected` on a secured mock backend (see Section 8).

## 5. Unauthorized Read Findings

### Real Live Target (`firebase (anybook-a5632)` — 11 Bounded Read-Only GET Probes)

All Firestore probes used `pageSize=1` and Storage used `maxResults=1`. No document contents, PII, or secrets were retrieved or logged.

| Check Kind | Target | HTTP Status | Audit Result | Correlation ID |
| --- | --- | --- | --- | --- |
| `firestore_collection` | `anybook-a5632/users` | `403` | `denied` | `firebase.fs.1` |
| `firestore_collection` | `anybook-a5632/profiles` | `403` | `denied` | `firebase.fs.2` |
| `firestore_collection` | `anybook-a5632/books` | `403` | `denied` | `firebase.fs.3` |
| `firestore_collection` | `anybook-a5632/items` | `403` | `denied` | `firebase.fs.4` |
| `firestore_collection` | `anybook-a5632/orders` | `403` | `denied` | `firebase.fs.5` |
| `firestore_collection` | `anybook-a5632/notes` | `403` | `denied` | `firebase.fs.6` |
| `firestore_collection` | `anybook-a5632/posts` | `403` | `denied` | `firebase.fs.7` |
| `firestore_collection` | `anybook-a5632/settings` | `403` | `denied` | `firebase.fs.8` |
| `firestore_collection` | `anybook-a5632/messages` | `403` | `denied` | `firebase.fs.9` |
| `firestore_collection` | `anybook-a5632/config` | `403` | `denied` | `firebase.fs.10` |
| `storage_bucket` | `anybook-a5632.firebasestorage.app` | `404` | `not_found` | `firebase.st.11` |

- **Live unauthorized read findings:** **`0`**. All 10 probed Firestore collections rejected unauthenticated reads with HTTP `403`, and the referenced Storage bucket returned HTTP `404` (bucket not found at that exact name).

## 6. Unauthorized Modification Findings

- **Real Live Target:** **Not tested** (write/PATCH/PUT probes are never sent against real customer records or live production databases).
- **Controlled Fixtures:** `runSyntheticCrudIsolation` verified detection of both `cross_account_modify` and `ownership_mass_assignment` (`ownerId`, `role`) on a vulnerable mock backend (`unauthorizedModifications: 2`), and proper rejection (`403`) on a secured mock backend (`unauthorizedModifications: 0`).

## 7. Unauthorized Deletion Findings

- **Real Live Target:** **Not tested** (DELETE probes are never sent against real customer records or live production databases).
- **Controlled Fixtures:** `runSyntheticCrudIsolation` verified detection of `cross_account_delete` on a vulnerable mock backend (`unauthorizedDeletions: 1`), and proper rejection (`403`) on a secured mock backend (`unauthorizedDeletions: 0`).

## 8. Cross-Account Isolation Results

### Real Live Target

- **Not performed** (`isolate` blocked by Vercel HTTP `403` anti-bot challenge; no credentials or disposable temp-account registration endpoint were available).

### Controlled Fixtures (`runSyntheticCrudIsolation` in `test/unit/backend-idor-crud.test.ts`)

| Mock Scenario | Unauthorized Reads | Unauthorized Modifications | Unauthorized Deletions | Properly Rejected | Cleanup Verified |
| --- | --- | --- | --- | --- | --- |
| Vulnerable backend (no ownership check) | `2` (record + storage) | `2` (modify + mass assign) | `1` (delete) | `0` | `true` (`0` leftover records) |
| Secured backend (strict owner `403`) | `0` | `0` | `0` | `5` | `true` (`0` leftover records) |

## 9. Firebase Security Rules Assessment

- **Real Live Target (`anybook-a5632`):** **`rulesInspected: false`**. Actual `firestore.rules` and `storage.rules` source files were **not** supplied. Per policy, this report explicitly does **not** claim Security Rules were inspected from HTTP responses alone.
  - Behavioral observation only: all 10 tested default Firestore collections returned HTTP `403` to unauthenticated GETs (`pageSize=1`). Custom collection names not discovered in the capped bundle crawl remain untested.
  - `anybook-a5632.firebasestorage.app` returned HTTP `404` (`not_found`), meaning Storage listing rules could not be evaluated at that exact bucket name.
- **Controlled Fixtures (`analyzeFirebaseRulesSource`):** Verified detection of `firebase_rules_public_write` (`critical`, `if true`) and `firebase_rules_wildcard_auth_only` (`high`, `request.auth != null` on wildcard `{document=**}` / `{allPaths=**}`), and verified `runFirebaseAudit` flips `rulesInspected` between `false` (no files) and `true` (files supplied).

## 10. Confirmed Vulnerabilities with Evidence (Real Live Target)

Only **`3` confirmed (`PROVEN`) low/info hardening findings** from live DNS checks; **`0` critical, `0` high, `0` medium**.

| ID | Phase | Severity | Grade | CWE | Object | Finding |
| --- | --- | --- | --- | --- | --- | --- |
| `F-001` | `dns` | `low` | `PROVEN` | `CWE-290` | `any-book.vercel.app` | SPF TXT record is missing |
| `F-002` | `dns` | `low` | `PROVEN` | `CWE-290` | `_dmarc.any-book.vercel.app` | DMARC record is missing |
| `F-003` | `dns` | `info` | `PROVEN` | `CWE-295` | `any-book.vercel.app` | CAA record is absent |

### Suspected / Unverified Issues (NOT Confirmed Vulnerabilities)

- **Exposed public Firebase identifiers** (`anybook-a5632`, `anybook-a5632.firebasestorage.app`): normal client configuration, not vulnerabilities by themselves.
- **Storage bucket HTTP `404`** (`anybook-a5632.firebasestorage.app`): bucket may be unprovisioned, renamed, or use a different legacy `.appspot.com` bucket name (not probed outside exact discovered identifier).
- **Authenticated web/API behavior**: unknown due to Vercel HTTP `403` anti-bot challenge (`x-vercel-challenge-token`).

## 11. Severity and Impact

- **Live Confirmed Impact:** Low/informational email-spoofing and certificate-issuance hardening gaps (`SPF`, `DMARC`, `CAA`).
- **Live Backend Unauthenticated Read Impact:** None observed across the 10 default Firestore collections (all HTTP `403`).
- **Overall Risk Assessment:** **Incomplete / Blocked.** Authenticated cross-account IDOR, data modification, deletion, and custom Firestore collections cannot be ruled out until allowlisted/staging access, test accounts, and actual `.rules` source files are provided.

## 12. Remediation Recommendations

1. **Email & TLS DNS hardening (Live `F-001`, `F-002`, `F-003`):** If email is ever sent for the domain (or to explicitly forbid spoofing), publish restrictive SPF (`v=spf1 -all`) and DMARC (`v=DMARC1; p=reject;`) TXT records, plus CAA records restricting certificate issuance to authorized CAs.
2. **Audit access for full dynamic testing:** Provide an authorized audit allowlist/bypass rule for the audit scanner or a staging/preview URL without Vercel's anti-bot challenge so `web`, `auth`, `ai`, and authenticated `isolate` phases can complete.
3. **Supply actual Firebase rules & custom collections:** Provide `firestore.rules` and `storage.rules` to verify least-privilege ownership predicates (`request.auth != null && request.auth.uid == resource.data.userId`), avoiding `if true` and wildcard `request.auth != null` rules. Verify whether the app actually uses `anybook-a5632.firebasestorage.app` or another bucket.
4. **Two-account staging CRUD verification:** When test registration or two disposable staging accounts are available, run `runSyntheticCrudIsolation` against synthetic test records to confirm BOLA/IDOR, mass-assignment, and deletion protections end to end.

## 13. Tests Not Performed and Reasons

- `browser`: skipped (`--no-browser`; Playwright not installed in this environment).
- `web`, `auth`, `ai` live probes, `conditional-auth`, `isolate`: **blocked** after Vercel returned HTTP `403` (`x-vercel-challenge-token`) on `HEAD /` immediately following `recon`.
- `31 of 39` exposed-file probes: skipped due to `recon` request cap (`24/24`).
- Custom Firestore collection names: not extracted into `inventory.resources` from the capped bundle crawl; only the 10 default collections were probed.
- Firebase `firestore.rules` / `storage.rules` static inspection: source files not supplied (`rulesInspected: false`).
- `anon` / `storage` (Supabase): not applicable (no Supabase backend detected).
- `internals`, `secrets`, `deps`, `egress`: optional offline/file inputs (`--catalog`, `--sql`, `--secrets-bundle`, `--package-json`, `--events`, `--oauth`) not supplied.
- Live write/modify/delete/mass-assignment probes: intentionally never executed against real customer data or production records.
- Firebase Auth endpoints (`identitytoolkit`, `securetoken`): strictly blocked by guard policy.

## 14. Temporary Account Cleanup Results

- **Real Live Target:** `tempAccountsUsed: 0`. No temporary accounts, sessions, or synthetic records were created on `https://any-book.vercel.app/` or `anybook-a5632`.
- **Controlled Fixtures:**
  - `conditional-auth.test.ts` verified full temp-account creation, cross-user IDOR detection, deletion, cleanup verification, incomplete-cleanup reporting, and blocking of log/security-record deletion.
  - `backend-idor-crud.test.ts` verified `cleanupVerified: true` (`0` remaining synthetic records) across both vulnerable and secured mock backends.

## 15. Evidence Ledger & Redaction Verification

### MCP Server Verification

- **Server:** `stranger-test-big-mode` v`0.8.0` (stdio JSON-RPC 2.0, protocol `2025-03-26`)
- **Authentication:** unauthenticated call rejected with `AUTHORIZATION_MISSING`; authenticated `initialize` + `ping` succeeded
- **Tools discovered:** `31` (including new `idor_analyze`)
- **Progress notifications:** `39`, `stderr: null`
- **All live audit operations executed exclusively through MCP tools.**

### Evidence Ledger (`evidence_verify`)

- **`ok`:** `true`
- **`entries`:** `37`
- **`requests`:** `36` (`24` recon + `1` blocked web HEAD + `11` Firebase GETs)
- **`failures`:** `0`
- **`tornTail`:** `false`
- **`problems`:** `[]`
- **`warnings`:** `[]`
- **`head.seq`:** `36`
- **`head.sha256`:** `1320d68653baa65f76a092566514e7ee8615132306f8e30e087385b479297ba3`

### Redaction Check (Serialized `firebase`, `idor`, and `report` Artifacts)

- Raw email addresses found: **`0`**
- Raw Google API keys (`AIza...`) found: **`0`**

## Appendix: Automated Regression Test Results

Command: `npm test` (`npm run clean && tsc -p tsconfig.json && node --test dist/test/unit/*.test.js`)

- **Total tests:** `45`
- **Passed:** `45`
- **Failed:** `0`
- **Cancelled:** `0`
- **Skipped:** `0`
- **Duration:** `55948.9997 ms`

New tests added in [`test/unit/backend-idor-crud.test.ts`](file:///c:/Users/hp/Desktop/leak-audit/test/unit/backend-idor-crud.test.ts):
1. `first-party scope expansion adds exact verified backends with provenance and isolates neighbors` (`27.9406ms`)
2. `analyzeIdentifierExposure catalogs identifiers without scoring exposure alone as a vulnerability` (`2.6315ms`)
3. `runSyntheticCrudIsolation detects cross-account read/modify/mass-assign/delete/storage and verifies cleanup` (`50.0015ms`)
4. `Firebase Security Rules analyzer flags weak rules and never claims inspection without .rules files` (`1530.2948ms`)
5. `Big Mode auto-expands first-party Firebase scope and exposes idor_analyze via MCP` (`5695.3955ms`)
