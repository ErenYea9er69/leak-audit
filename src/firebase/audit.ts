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

export interface FirebaseRulesFile {
  name: string;
  content: string;
}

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
  kind: "firestore_collection" | "storage_bucket" | "rules_static";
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
  rulesInspected: boolean;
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
  allowDefaultGuesses?: boolean;
  rulesFiles?: readonly FirebaseRulesFile[];
  maxRequests?: number;
  now?: () => number;
}

/**
 * Static analyzer for actual Firestore (`firestore.rules`) and Storage (`storage.rules`) source files.
 * Never infers rules from HTTP responses alone.
 */
export function analyzeFirebaseRulesSource(files: readonly FirebaseRulesFile[]): AdapterFinding[] {
  const findings: AdapterFinding[] = [];
  let seq = 0;

  for (const file of files) {
    const isStorage = /storage\.rules$/i.test(file.name) || /service\s+firebase\.storage/i.test(file.content);
    const kind = isStorage ? "storage" : "firestore";
    const text = file.content;

    if (/allow\s+(?:read|write|read\s*,\s*write|list|get)\s*:\s*if\s+true\b/i.test(text)) {
      const hasWrite = /allow\s+(?:write|read\s*,\s*write|create|update|delete)\s*:\s*if\s+true\b/i.test(text);
      const hasList = /allow\s+(?:read|list|read\s*,\s*write)\s*:\s*if\s+true\b/i.test(text);
      findings.push({
        id: `firebase.rules.${++seq}`,
        backend: "firebase",
        code: hasWrite ? "firebase_rules_public_write" : "firebase_rules_public_read",
        severity: hasWrite ? "critical" : "high",
        grade: "TRACED",
        cwe: "CWE-862",
        object: file.name,
        title: `${kind === "storage" ? "Storage" : "Firestore"} rules allow unauthenticated ${hasWrite ? "write" : hasList ? "read/list" : "access"} (\`if true\`)`,
        detail: `Rule file ${file.name} explicitly permits unauthenticated access via \`if true\`.`,
        remediation: `Replace \`if true\` with explicit authentication and ownership predicates (e.g. \`request.auth != null && request.auth.uid == resource.data.userId\`).`,
      });
    }

    if (/match\s+\/\{(?:document|allPaths)=\*\*\}/i.test(text) && /allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;/i.test(text)) {
      findings.push({
        id: `firebase.rules.${++seq}`,
        backend: "firebase",
        code: "firebase_rules_wildcard_auth_only",
        severity: "high",
        grade: "TRACED",
        cwe: "CWE-639",
        object: file.name,
        title: `Wildcard ${kind === "storage" ? "Storage" : "Firestore"} rule grants access to ANY authenticated user without ownership check`,
        detail: `Rule file ${file.name} checks only \`request.auth != null\` on a wildcard path, allowing cross-user read/write (IDOR).`,
        remediation: "Scope rules to specific collections/paths and enforce owner/tenant equality (`request.auth.uid == userId` or `resource.data.ownerId`).",
      });
    } else if (/allow\s+(?:write|update|delete|read\s*,\s*write)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;/i.test(text)) {
      findings.push({
        id: `firebase.rules.${++seq}`,
        backend: "firebase",
        code: "firebase_rules_collection_auth_only",
        severity: "high",
        grade: "TRACED",
        cwe: "CWE-639",
        object: file.name,
        title: `${kind === "storage" ? "Storage" : "Firestore"} rule permits write/update/delete for any authenticated user without ownership predicate`,
        detail: `Rule file ${file.name} contains a write/update/delete rule conditioned only on \`request.auth != null\`.`,
        remediation: "Enforce ownership (`resource.data.userId == request.auth.uid`) and restrict immutable fields (`role`, `ownerId`) with `diff().affectedKeys()`.",
      });
    }
  }

  return findings;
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
      "Firestore/Storage Security Rules static review (only when actual .rules files are supplied)",
      "Data isolation review (requires test accounts/tokens when rules require auth)",
    ];
    projects.push({
      projectId,
      ...(fb.storageBucket !== undefined ? { storageBucket: fb.storageBucket } : {}),
      authorizedInScope: isAuth,
      relevantChecks,
      ...(!isAuth
        ? {
            authorizationPrompt: `Firebase project "${projectId}" was detected as a backend dependency. Enable include_first_party_backends, authorize it via scope_authorize_firebase, or add "${projectId}" to scope.targets.firebase_projects before running firebase_audit.`,
          }
        : {}),
      note: "A publicly visible Firebase project ID or browser API key is normal client configuration and is not a vulnerability by itself. Security depends on Firestore and Storage Security Rules.",
    });
  }

  for (const projectId of authorized) {
    if (seen.has(projectId)) continue;
    seen.add(projectId);
    projects.push({
      projectId,
      authorizedInScope: true,
      relevantChecks: [
        "Firestore anonymous read check (GET with pageSize=1, no writes or dumps)",
        "Firebase Storage bucket listing check (maxResults=1)",
        "Firestore/Storage Security Rules static review (when .rules source is supplied)",
      ],
      note: "Authorized in scope.targets.firebase_projects. Run firebase_audit for safe read-only checks.",
    });
  }

  const requiresPermission = projects.some((p) => !p.authorizedInScope);
  const summary = projects.length === 0
    ? "No Firebase project detected or authorized."
    : requiresPermission
      ? `Detected ${projects.length} Firebase project(s); authorization required for: ${projects.filter((p) => !p.authorizedInScope).map((p) => p.projectId).join(", ")}.`
      : `${projects.length} first-party Firebase project(s) authorized for safe read-only testing.`;

  return {
    detected: projects.length > 0,
    projects,
    requiresPermission,
    summary,
  };
}

/**
 * Safe, non-destructive Firebase audit (Firestore pageSize=1 GET + Storage maxResults=1 GET + optional static .rules review).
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
      `Firebase project "${projectId}" is not authorized in scope.targets.firebase_projects.`,
    );
  }

  const now = opts.now ?? Date.now;
  const maxRequests = Math.min(Math.max(opts.maxRequests ?? 12, 1), 25);
  const fetcher = createFetcher({ guard: opts.guard, recorder: opts.recorder, maxRequests });
  const explicitCollections = (opts.collections ?? [])
    .map((c) => c.trim())
    .filter((c) => /^[A-Za-z0-9_-]{1,64}$/.test(c));
  const collections = (
    explicitCollections.length > 0
      ? explicitCollections
      : opts.allowDefaultGuesses === true
        ? DEFAULT_FIRESTORE_COLLECTIONS
        : []
  ).slice(0, 15);

  const storageBucket = opts.storageBucket?.trim() || (opts.allowDefaultGuesses === true ? `${projectId}.firebasestorage.app` : undefined);
  const checked: FirebaseCheckResult[] = [];
  const findings: AdapterFinding[] = [];
  const skipped: string[] = [];
  const rulesInspected = (opts.rulesFiles?.length ?? 0) > 0;
  const notTested: string[] = [
    "No Firestore writes, deletes, or bulk dumps were performed against live project data.",
    "No Firebase Auth endpoints (identitytoolkit/securetoken) were contacted.",
    "A publicly visible Firebase project ID or browser API key was not scored as a vulnerability by itself.",
    "HTTP 403 on selected paths does NOT prove complete backend protection; HTTP 404 (missing resource) does NOT prove secure access control.",
    "Authenticated cross-user Firestore data isolation requires two accounts or Firebase ID tokens.",
  ];
  if (collections.length === 0) {
    notTested.push("No Firestore collection names were discovered in public bundles/routes; skipped speculative collection guessing.");
  }

  if (rulesInspected) {
    const ruleFindings = analyzeFirebaseRulesSource(opts.rulesFiles!);
    findings.push(...ruleFindings.map((f) => ({ ...f, title: opts.redactor.text(f.title), detail: opts.redactor.text(f.detail) })));
    checked.push({
      kind: "rules_static",
      target: opts.rulesFiles!.map((f) => f.name).join(", "),
      status: ruleFindings.length > 0 ? "exposed" : "denied",
      httpStatus: null,
      detail: `Inspected ${opts.rulesFiles!.length} Security Rules source file(s); found ${ruleFindings.length} issue(s).`,
      correlationId: "firebase.rules.static",
    });
  } else {
    notTested.push("Actual firestore.rules / storage.rules source files were not supplied; Security Rules were NOT claimed inspected from HTTP responses alone.");
  }

  let seq = 0;
  try {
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
          checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "exposed", httpStatus: status, detail: "Unauthenticated read returned document metadata (values redacted).", correlationId: cid });
        } else {
          checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "denied", httpStatus: status, detail: "HTTP 200 returned no readable documents.", correlationId: cid });
        }
      } else {
        checked.push({ kind: "firestore_collection", target: `${projectId}/${col}`, status: "inconclusive", httpStatus: status, detail: `Unexpected HTTP ${status}.`, correlationId: cid });
      }
    }

    if (storageBucket === undefined) {
      notTested.push("No Firebase Storage bucket name was discovered in public evidence; skipped speculative bucket guessing.");
    } else if (fetcher.remaining() > 0) {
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
    ...(storageBucket !== undefined ? { storageBucket } : {}),
    authorized: true,
    rulesInspected,
    requests: { attempted: fetcher.spent, cap: fetcher.cap },
    checked,
    findings,
    skipped,
    notTested,
    note: "Black-box read-only Firebase check complete. Public project IDs and browser API keys are not vulnerabilities by themselves; HTTP 403 on selected paths does not prove full backend protection, and HTTP 404 does not prove secure access control.",
  };
}

export function summarizeFirebaseAudit(r: FirebaseAuditReport): string {
  const exposed = r.checked.filter((c) => c.status === "exposed").length;
  const denied = r.checked.filter((c) => c.status === "denied").length;
  return `firebase          ${r.projectId}: ${r.checked.length} check(s) (exposed:${exposed}, denied:${denied}, findings:${r.findings.length}, rulesInspected:${r.rulesInspected})`;
}
