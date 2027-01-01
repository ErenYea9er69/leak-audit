# Two-Account IDOR & Firebase Security Audit Report

- **Tooling Workspace:** `c:\Users\hp\Desktop\leak-audit` (`stranger-test` / `stranger-test-big-mode` v`0.8.0`)
- **Target Application:** `https://any-book.vercel.app/`
- **Detected Firebase Project:** `anybook-a5632`
- **Audit Date:** `2027-01-01`
- **Overall Live Two-Account Audit Status:** **`BLOCKED / UNTESTED`** (application source code, `.rules` files, staging URL, Java runtime, and Firebase CLI are absent; live production origin currently returns Vercel HTTP `403` anti-bot challenge on request 1)
- **Automated Regression Suite:** **`46 / 46` passed** (`0` failed, `0` skipped, `duration_ms: 57708.5321`)

> [!IMPORTANT]
> **Result Label Legend** (applied strictly to every finding/section below):
> - `Live staging result` — executed against an authorized staging/preview deployment.
> - `Live production read-only result` — bounded GET/HEAD executed via MCP against production (`pageSize=1` / `maxResults=1`, zero writes/deletes).
> - `Firebase emulator result` — executed against local Firebase Emulator Suite with real app rules.
> - `Static source-code finding` — verified by reading local source files or running automated fixture unit tests in `leak-audit`.
> - `Untested` — could not be executed; exact prerequisite/blocker is documented.
>
> **Zero fabrication guarantee:** The `any-book` application repository, `firestore.rules`, `storage.rules`, `firebase.json`, `.firebaserc`, and `vercel.json` are **not present** in this environment, and neither `firebase` CLI nor `java` is installed. No emulator runs, staging runs, live account creation, or Security Rules source inspection are claimed where they did not occur.

---

## Environment Inspection Summary

Checked paths & tooling (environment variable **names only**, zero secret values read or printed):

| Check | Result | Label |
| --- | --- | --- |
| `c:\Users\hp\Desktop\leak-audit` | Contains only `stranger-test` audit tool (`src/`, `test/`, `examples/`, `scripts/`, docs). No `firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`, or `vercel.json`. | `Static source-code finding` |
| Desktop & common user folders (`Documents`, `Downloads`, `source`, `projects`) | No `any-book` / `anybook` application repository found. | `Static source-code finding` |
| `firebase` CLI | `NOT_FOUND` | `Static source-code finding` |
| `java` runtime (required by Firestore/Storage Emulators) | `NOT_FOUND` | `Static source-code finding` |
| `vercel` CLI | `NOT_FOUND` | `Static source-code finding` |
| `node` runtime | `C:\Program Files\nodejs\node.exe` | `Static source-code finding` |
| Relevant env vars (`FIREBASE|VERCEL|STAGING|PREVIEW|ANYBOOK|AUDIT|EMULATOR|GOOGLE`) | **None set** | `Static source-code finding` |
| Local `package.json` dependencies | `zod` (runtime); `@electric-sql/pglite`, `pg`, `typescript`, `@types/*` (dev). No Firebase SDK or `@firebase/rules-unit-testing`. | `Static source-code finding` |

---

## 1. Actual Application Authentication Architecture

- **Label:** `Untested` (live web origin blocked by Vercel HTTP `403` anti-bot challenge; application source code unavailable).
- **What IS confirmed (`Live production read-only result`, prior non-challenged `recon`):**
  - Hosting: **Vercel** (`x-vercel-id`).
  - Framework: **Next.js** + **React** (`x-nextjs-prerender`, `x-nextjs-stale-time`).
  - Backend config in public bundle `/_next/static/immutable/chunks/0-6_o3v8e1a71.js@109276`: **Firebase** project `anybook-a5632`, `storageBucket: anybook-a5632.firebasestorage.app`, public browser API key present (redacted).
  - Auth provider (`Firebase Auth` vs `Clerk` vs `NextAuth` vs custom), registration endpoints, login endpoints, email verification requirements, and account-deletion endpoints could **not** be confirmed from public evidence or missing source code.
  - Firebase Auth platform endpoints (`identitytoolkit.googleapis.com`, `securetoken.googleapis.com`) are strictly blocked by `leak-audit` guard policy (`PLATFORM_BLOCKED`).

## 2. Firestore Collection Inventory

- **Label:** `Live production read-only result` + `Untested`.
- **Custom collection names from app source / bundles:** `Untested` — app source is absent, and the follow-up MCP `recon_scan` (`max_requests: 60`) stopped immediately on request `1` due to Vercel HTTP `403` (`x-vercel-challenge-token`, `x-vercel-mitigated`, `retry-after`).
- **Default collection names probed directly on `anybook-a5632` (previous live MCP run, `pageSize=1` GET):**
  - `users`, `profiles`, `books`, `items`, `orders`, `notes`, `posts`, `settings`, `messages`, `config` — **all 10 returned HTTP `403` (`denied`)**.
  - `users` re-verified in the bucket-check MCP run (`firebase.fs.1`): HTTP `403` (`denied`).
- **Exact document schemas and ownership fields:** `Untested` (requires app source code or authorized authenticated access).

## 3. Storage Bucket Verification

Both possible default Firebase Storage bucket names inside authorized project `anybook-a5632` were checked via MCP `firebase_audit` (`maxResults=1`, read-only GET, zero writes):

| Bucket Name | Source | HTTP Status | Result | Label |
| --- | --- | --- | --- | --- |
| `anybook-a5632.firebasestorage.app` | Discovered in public JS bundle (`0-6_o3v8e1a71.js@109276`) | `404` | `not_found` (bucket not found at this exact name) | `Live production read-only result` |
| `anybook-a5632.appspot.com` | Standard legacy Firebase Storage bucket format | `404` | `not_found` (bucket not found at this exact name) | `Live production read-only result` |

- Ledger for `anybook-a5632.appspot.com` check: `ok: true`, `entries: 3`, `requests: 2`, `failures: 0`, `head.seq: 2`, `sha256: b60b2d9d1aaccbcbae396655903325689f48199b2cfba93ea759d30c95f91644`.
- Custom non-default bucket names (if any) are `Untested` without app config (`firebase.json` / source).

## 4. Security Rules Inspection (`firestore.rules` & `storage.rules`)

- **Real `anybook-a5632` Security Rules:** **`Untested`** (`rulesInspected: false`). Neither `firestore.rules` nor `storage.rules` is present locally. HTTP `403` responses on default collections are **not** claimed as static rules inspection or proof that custom collections/writes are protected.
- **Static Analyzer Enhancement (`Static source-code finding` — `leak-audit` tooling):** Added `firebase_rules_collection_auth_only` detection in [`src/firebase/audit.ts`](file:///c:/Users/hp/Desktop/leak-audit/src/firebase/audit.ts) to flag non-wildcard collection write/update/delete rules conditioned solely on `request.auth != null`, alongside existing `firebase_rules_public_write` (`if true`) and `firebase_rules_wildcard_auth_only`. Verified by automated unit tests (46/46 passing).

## 5. Account A (`audit-user-a`) and Account B (`audit-user-b`) Testing Results

- **Live staging (`Live staging result`):** `Untested` — no staging or Vercel preview deployment URL exists in workspace config or environment variables.
- **Firebase Emulator Suite (`Firebase emulator result`):** `Untested` — `firebase` CLI, `java` runtime, `firebase.json`, and app `.rules` files are not present.
- **Live production (`Live production read-only result`):** **Not attempted** — policy forbids creating accounts or mutating records on production without staging/authorized registration config, and production `/` returned HTTP `403` (`x-vercel-challenge-token`).
- **Controlled local fixtures (`Static source-code finding` — `test/unit/backend-idor-crud.test.ts` & `test/unit/conditional-auth.test.ts`):** Verified full two-account lifecycle (create A/B synthetic records, bidirectional A↔B probes, forged-owner rejection, failed auth `401`, expired session `401`, guaranteed cleanup + verification).

## 6. Cross-Account Read Results

- **Real target (staging / emulator / live):** `Untested` (see blockers above).
- **Controlled fixtures (`Static source-code finding`):**
  - Vulnerable mock: Account A read Account B's synthetic record (`unauthorizedReads: 2` incl. storage).
  - Secured mock (bidirectional A→B and B→A): both reads returned HTTP `403` (`properly_rejected`).

## 7. Cross-Account Modification Results

- **Real target (staging / emulator / live):** `Untested` (never executed against live customer data).
- **Controlled fixtures (`Static source-code finding`):**
  - Vulnerable mock: Account A modified Account B's synthetic record (`unauthorizedModifications: 2` incl. mass assignment).
  - Secured mock (bidirectional A→B and B→A): both `PATCH` attempts returned HTTP `403` (`properly_rejected`).

## 8. Cross-Account Deletion Results

- **Real target (staging / emulator / live):** `Untested` (never executed against live customer data).
- **Controlled fixtures (`Static source-code finding`):**
  - Vulnerable mock: Account A deleted Account B's synthetic record (`unauthorizedDeletions: 1`).
  - Secured mock (bidirectional A→B and B→A): both `DELETE` attempts returned HTTP `403` (`properly_rejected`).

## 9. Mass Assignment & Forged-Owner Creation Results

- **Real target (staging / emulator / live):** `Untested`.
- **Enhancement added (`Static source-code finding` — [`src/idor/analyze.ts`](file:///c:/Users/hp/Desktop/leak-audit/src/idor/analyze.ts)):**
  - Added `includeReverse` mode to `runSyntheticCrudIsolation`, including `cross_account_create_forged_owner` (`POST` as Account A with `ownerId: accountBId, userId: accountBId`), reverse `B → A` read/modify/delete, and reverse `accountBStorageUrl` check.
  - Verified in [`test/unit/backend-idor-crud.test.ts`](file:///c:/Users/hp/Desktop/leak-audit/test/unit/backend-idor-crud.test.ts): secured mock rejected all `10/10` cross-account operations with `403`, and expired/invalid tokens created `0` records with `cleanupVerified: true`.

## 10. Storage Isolation Results

- **Live production read-only (`Live production read-only result`):** Both `anybook-a5632.firebasestorage.app` and `anybook-a5632.appspot.com` returned HTTP `404` (`not_found`). No public bucket listing was exposed on either name.
- **Cross-account private file access (staging / emulator):** `Untested`.
- **Controlled fixtures (`Static source-code finding`):** Verified both `A → B` and `B → A` private storage object isolation (`storage_cross_account_read`).

## 11. Confirmed Vulnerabilities and Severity

- **Live production confirmed vulnerabilities (`Live production read-only result`):**
  - **`0` critical, `0` high, `0` medium** observed on reachable endpoints.
  - **`3` low/info DNS hardening findings** from previous live run (documented in [`BACKEND-SECURITY-AUDIT-REPORT.md`](file:///c:/Users/hp/Desktop/leak-audit/BACKEND-SECURITY-AUDIT-REPORT.md)): missing SPF (`low`, `CWE-290`), missing DMARC (`low`, `CWE-290`), absent CAA (`info`, `CWE-295`).
  - **`0` unauthorized Firebase reads** across 10 default Firestore collections (HTTP `403`) and 2 Storage bucket names (HTTP `404`).
- **Live two-account IDOR / BOLA / mass-assignment / rules vulnerabilities:** **`Untested`** (cannot be confirmed or ruled out until blockers are removed).

## 12. Evidence and Reproducible Test Steps

1. **Deeper MCP-only `recon_scan` (stopped cleanly on Vercel WAF challenge):**
   - Command: `node .../scratch/deep-recon-anybook.mjs`
   - Result: HTTP `403` on `/`, headers `x-vercel-challenge-token`, `x-vercel-mitigated`, `retry-after`. Stopped after **`1` request** (of `60` cap).
   - Ledger: `ok: true`, `entries: 2`, `requests: 1`, `failures: 0`, `head.seq: 1`, `sha256: e212e8cfe3ead22999f337f8e4a288281d1e95582feac7fec25be1de7ce08fe4`.
2. **MCP-only legacy bucket check (`anybook-a5632.appspot.com`):**
   - Command: `node .../scratch/check-appspot-bucket.mjs`
   - Result: `anybook-a5632/users` → HTTP `403` (`denied`), `anybook-a5632.appspot.com` → HTTP `404` (`not_found`).
   - Ledger: `ok: true`, `entries: 3`, `requests: 2`, `failures: 0`, `head.seq: 2`, `sha256: b60b2d9d1aaccbcbae396655903325689f48199b2cfba93ea759d30c95f91644`.
3. **Full automated regression suite (`Static source-code finding`):**
   - Command: `npm test` (`npm run clean && tsc -p tsconfig.json && node --test dist/test/unit/*.test.js`)
   - Result: **`46 / 46` passed**, `0` failed, `0` skipped, `duration_ms: 57708.5321`.

## 13. Cleanup Verification

- **Live production (`Live production read-only result`):** `0` accounts created, `0` sessions created, `0` documents/objects created or modified. Nothing to delete on production.
- **Controlled fixtures (`Static source-code finding`):**
  - `backend-idor-crud.test.ts`: `cleanupVerified: true` and `records.size === 0` across vulnerable, secured bidirectional A↔B, forged-owner, and expired-session scenarios.
  - `conditional-auth.test.ts`: full temp-account creation, isolation probes, deletion, verification, incomplete-cleanup reporting, and blocking of log/security-record deletion all passed.

## 14. Failed, Blocked, and Untested Checks

| Check | Status | Exact Reason / Blocker |
| --- | --- | --- |
| Live `recon_scan` (deeper chunk crawl) | **Blocked** | Vercel returned HTTP `403` (`x-vercel-challenge-token`, `x-vercel-mitigated`, `retry-after`) on request `1`. Not bypassed. |
| App source inspection (`firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`, `vercel.json`) | **Untested** | `any-book` application source repository is not present in this workspace or on disk. |
| Staging / Vercel preview deployment | **Untested** | No staging URL configured or found in repo/env. |
| Firebase Emulator Suite two-account CRUD & rules execution | **Untested** | `firebase` CLI not installed, `java` runtime not installed, and real app `.rules` files are missing. |
| Live production account creation (`audit-user-a`, `audit-user-b`) | **Untested** | Production write/account creation is disallowed without staging URL or explicit registration/cleanup config, and WAF blocks origin access. |
| Custom Firestore collection names & Storage paths | **Untested** | Not recoverable without app source code or non-challenged bundle access. |
| Live cross-account read/modify/delete/mass-assignment/storage | **Untested** | Depends on staging deployment or Firebase Emulator with actual app rules and two authenticated test accounts. |

## 15. Recommended Fixes & Exact Steps to Unblock Real Execution

1. **Provide the `any-book` app source or Firebase config files** (`firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`) so static rules inspection (`firebase_audit` with `rules_paths`) and exact collection discovery can run.
2. **Install emulator prerequisites** if running locally: install Java (JDK 17+) and `firebase-tools` (`npm i -g firebase-tools`), then run `firebase emulators:start --only auth,firestore,storage` against the app's real rules.
3. **Or provide a staging/preview URL** without Vercel's anti-bot checkpoint (plus authorized test registration or two disposable test accounts `audit-user-a` and `audit-user-b`) so `runSyntheticCrudIsolation({ includeReverse: true, ... })` can execute real end-to-end A↔B CRUD, forged-owner, mass-assignment, and Storage checks.
4. **Verify Storage configuration:** Since both `anybook-a5632.firebasestorage.app` and `anybook-a5632.appspot.com` returned HTTP `404`, confirm whether Storage is actually enabled or uses a differently named bucket.
5. **Security Rules hardening checklist (once `.rules` files are available):**
   - Never use `allow read, write: if true;`.
   - Never rely solely on `request.auth != null` on wildcard or user-owned collections.
   - Require `resource.data.userId == request.auth.uid` (reads/updates/deletes) and `request.resource.data.userId == request.auth.uid` (creates).
   - Freeze `role`, `ownerId`, `userId`, and `tenantId` using `request.resource.data.diff(resource.data).affectedKeys()`.
