import {
  buildFirebaseStorageProbe,
  buildFirestoreProbe,
  classifyFirestoreResponse,
  classifyPublicBucketListing,
  type AdapterFinding,
} from "../adapters/backends.js";
import { OutOfScopeError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createFetcher, ReconAbort } from "../recon/fetcher.js";
import type { Inventory } from "../recon/inventory.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import type { Scope } from "../scope.js";
import { VERSION } from "../version.js";

export const DEFAULT_FIRESTORE_COLLECTIONS: readonly string[] = [
  "users",
  "profiles",
  "books",
  "items",
  "orders",
  "notes",
  "posts",
  "settings",
  "messages",
  "config",
];

export interface FirebaseProjectAssessment {
  projectId: string;
  storageBucket?: string;
  authorizedInScope: boolean;
  relevantChecks: string[];
  authorizationPrompt?: string;
  note: string;
}

export interface FirebaseScopeAssessment {
  detected: boolean;
  projects: FirebaseProjectAssessment[];
  requiresPermission: boolean;
  summary: string;
}

export interface FirebaseCheckResult {
  kind: "firestore_collection" | "storage_bucket";
  target: string;
  status: "exposed" | "denied" | "not_found" | "inconclusive" | "blocked";
  httpStatus: number | null;
  detail: string;
  correlationId: string;
}

export interface FirebaseAuditReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  projectId: string;
  storageBucket?: string;
  authorized: true;
  requests: { attempted: number; cap: number };
  checked: FirebaseCheckResult[];
  findings: AdapterFinding[];
  skipped: string[];
  notTested: string[];
  note: string;
}

export interface FirebaseAuditOptions {
  scope: Scope;
  guard: Guard;
  recorder: Recorder;
  redactor: Redactor;
  projectId: string;
  storageBucket?: string;
  collections?: readonly string[];
  maxRequests?: number;
  now?: () => number;
}

/**
 * Assess discovered Firebase backend dependencies against the current scope.
 * Never treats a public project ID or browser API key as a vulnerability by itself.
 */
export function assessFirebaseScope(
  inventory: Inventory | undefined,
  scope: Scope,
): FirebaseScopeAssessment {
  const authorized = new Set<string>((scope.targets.firebase_projects ?? []).map((p) => p.toLowerCase()));
  const detected = inventory?.backends.firebase ?? [];
  const projects: FirebaseProjectAssessment[] = [];
  const seen = new Set<string>();

  for (const fb of detected) {
    const projectId = fb.projectId?.trim();
    if (!projectId || seen.has(projectId.toLowerCase())) continue;
    seen.add(projectId.toLowerCase());
    const isAuth = authorized.has(projectId.toLowerCase());
    const relevantChecks = [
      "Firestore anonymous read check (GET with pageSize=1, no writes or dumps)",
      ...(fb.storageBucket ? [`Firebase Storage bucket listing check (${fb.storageBucket}, maxResults=1)`] : []),
      "Data isolation review (requires explicit test accounts/tokens when Firestore rules require auth)",
    ];
    projects.push({
      projectId,
      ...(fb.storageBucket !== undefined ? { storageBucket: fb.storageBucket } : {}),
      authorizedInScope: isAuth,
      relevantChecks,
      ...(!isAuth
        ? {
            authorizationPrompt: `Firebase project "${projectId}" was detected as a backend dependency of the target app. Direct Firestore/Storage checks are out of scope. Explicitly authorize adding "${projectId}" to scope.targets.firebase_projects (via scope_authorize_firebase) before running firebase_audit.`,
          }
        : {}),
      note: "A publicly visible Firebase project ID or browser API key is normal client configuration and is not a vulnerability by itself. Security depends on Firestore and Storage Security Rules.",
    });
  }

  // Also include explicitly authorized Firebase projects not seen in frontend HTML (e.g. WAF-blocked page).
  for (const projectId of authorized) {
    if (seen.has(projectId)) continue;
    seen.add(projectId);
    projects.push({
      projectId,
      authorizedInScope: true,
      relevantChecks: [
        "Firestore anonymous read check (GET with pageSize=1, no writes or dumps)",
        "Firebase Storage bucket listing check (maxResults=1)",
        "Data isolation review (requires explicit test accounts/tokens when Firestore rules require auth)",
      ],
      note: "Authorized in scope.targets.firebase_projects. Run firebase_audit for safe read-only checks.",
    });
  }

  const requiresPermission = projects.some((p) => !p.authorizedInScope);
  const summary = projects.length === 0
    ? "No Firebase project detected or authorized."
    : requiresPermission
      ? `Detected ${projects.length} Firebase project(s); explicit scope authorization is required before testing: ${projects.filter((p) => !p.authorizedInScope).map((p) => p.projectId).join(", ")}.`
      : `${projects.length} Firebase project(s) authorized for safe read-only testing.`;

  return {
    detected: projects.length > 0,
    projects,
    requiresPermission,
    summary,
  };
}

/**
 * Safe, non-destructive Firebase audit (Firestore pageSize=1 GET + Storage maxResults=1 GET).
 * Refuses to run unless the projectId is explicitly authorized in scope.targets.firebase_projects.
 */
export async function runFirebaseAudit(opts: FirebaseAuditOptions): Promise<FirebaseAuditReport> {
  const projectId = opts.projectId.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{4,30}$/.test(projectId)) {
    throw new UsageError(`invalid Firebase project ID: ${opts.projectId}`);
  }
  const allowed = new Set<string>((opts.scope.targets.firebase_projects ?? []).map((p) => p.toLowerCase()));
  if (!allowed.has(projectId)) {
    throw new OutOfScopeError(
      `Firebase project "${projectId}" is not authorized in scope.targets.firebase_projects. Ask for explicit permission and authorize it via scope_authorize_firebase first.`,
    );
  }

  const now = opts.now ?? Date.now;
  const maxRequests = Math.min(Math.max(opts.maxRequests ?? 12, 1), 25);
  const fetcher = createFetcher({ guard: opts.guard, recorder: opts.recorder, maxRequests });
  const collections = (opts.collections && opts.collections.length > 0 ? opts.collections : DEFAULT_FIRESTORE_COLLECTIONS)
    .map((c) => c.trim())
    .filter((c) => /^[A-Za-z0-9_-]{1,64}$/.test(c))
    .slice(0, 15);

  const storageBucket = opts.storageBucket?.trim() || `${projectId}.firebasestorage.app`;
  const checked: FirebaseCheckResult[] = [];
  const findings: AdapterFinding[] = [];
  const skipped: string[] = [];
  const notTested: string[] = [
    "No Firestore writes, deletes, or bulk dumps were performed.",
    "No Firebase Auth endpoints (identitytoolkit/securetoken) were contacted.",
    "A publicly visible Firebase project ID or browser API key was not scored as a vulnerability by itself.",
    "Authenticated cross-user Firestore data isolation requires client-provided Firebase ID tokens or authorized test accounts.",
  ];

  let seq = 0;
  try {
    // 1. Firestore Security Rules / anonymous read checks (pageSize=1, GET only)
    for (const col of collections) {
      if (fetcher.remaining() <= 0) {
        skipped.push(`firestore/${col} (request cap reached)`);
        continue;
      }
      const probe = buildFirestoreProbe(projectId, col);
      const cid = `firebase.fs.${++seq}`;
      const res = await fetcher.request(probe.url, cid, { method: "GET", headers: { accept: "application/json" } });
      if (!res.ok) {
        checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "inconclusive", httpStatus: null, detail: `Not requested (${res.why}).`, correlationId: cid });
        continue;
      }
      const status = res.got.status;
      if (status === 401 || status === 403) {
        checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "denied", httpStatus: status, detail: `Unauthenticated read denied (HTTP ${status}).`, correlationId: cid });
      } else if (status === 404) {
        checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "not_found", httpStatus: status, detail: "Collection or database not found (HTTP 404).", correlationId: cid });
      } else if (status === 200) {
        const finding = classifyFirestoreResponse(projectId, col, status, res.got.body);
        if (finding !== null) {
          findings.push({
            ...finding,
            title: opts.redactor.text(finding.title),
            detail: opts.redactor.text(finding.detail),
          });
          checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "exposed", httpStatus: status, detail: `Unauthenticated read returned document metadata (values redacted).`, correlationId: cid });
        } else {
          checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "denied", httpStatus: status, detail: "HTTP 200 returned no readable documents.", correlationId: cid });
        }
      } else {
        checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "inconclusive", httpStatus: status, detail: `Unexpected HTTP ${status}.`, correlationId: cid });
      }
    }

    // 2. Firebase Storage bucket listing check (maxResults=1, GET only)
    if (fetcher.remaining() > 0) {
      const storageProbe = buildFirebaseStorageProbe(storageBucket);
      const cid = `firebase.st.${++seq}`;
      const res = await fetcher.request(storageProbe.url, cid, { method: "GET", headers: { accept: "application/json" } });
      if (!res.ok) {
        checked.push({ kind: "storage_bucket", target: storageBucket, status: "inconclusive", httpStatus: null, detail: `Not requested (${res.why}).`, correlationId: cid });
      } else if (res.got.status === 401 || res.got.status === 403) {
        checked.push({ kind: "storage_bucket", target: storageBucket, status: "denied", httpStatus: res.got.status, detail: `Unauthenticated bucket listing denied (HTTP ${res.got.status}).`, correlationId: cid });
      } else if (res.got.status === 404) {
        checked.push({ kind: "storage_bucket", target: storageBucket, status: "not_found", httpStatus: res.got.status, detail: "Storage bucket not found at this bucket name (HTTP 404).", correlationId: cid });
      } else if (res.got.status === 200) {
        const finding = classifyPublicBucketListing(storageBucket, "firebase", res.got.status, res.got.body);
        if (finding !== null) {
          findings.push({
            ...finding,
            title: opts.redactor.text(finding.title),
            detail: opts.redactor.text(finding.detail),
          });
          checked.push({ kind: "storage_bucket", target: storageBucket, status: "exposed", httpStatus: 200, detail: "Public bucket listing enabled.", correlationId: cid });
        } else {
          checked.push({ kind: "storage_bucket", target: storageBucket, status: "denied", httpStatus: 200, detail: "HTTP 200 without public object listing.", correlationId: cid });
        }
      } else {
        checked.push({ kind: "storage_bucket", target: storageBucket, status: "inconclusive", httpStatus: res.got.status, detail: `Unexpected HTTP ${res.got.status}.`, correlationId: cid });
      }
    } else {
      skipped.push(`storage/${storageBucket} (request cap reached)`);
    }
  } catch (e) {
    if (!(e instanceof ReconAbort)) throw e;
    notTested.push(`Firebase audit stopped early: ${e.code} (${e.message})`);
  }

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(now()).toISOString(),
    projectId,
    storageBucket,
    authorized: true,
    requests: { attempted: fetcher.spent, cap: fetcher.cap },
    checked,
    findings,
    skipped,
    notTested,
    note: "Safe read-only Firebase Security Rules check complete. Public project IDs and browser API keys are not counted as vulnerabilities by themselves.",
  };
}

export function summarizeFirebaseAudit(r: FirebaseAuditReport): string {
  const exposed = r.checked.filter((c) => c.status === "exposed").length;
  const denied = r.checked.filter((c) => c.status === "denied").length;
  return `firebase          ${r.projectId}: ${r.checked.length} check(s) (exposed:${exposed}, denied:${denied}, findings:${r.findings.length})`;
}
