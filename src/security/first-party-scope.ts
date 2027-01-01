import { renameSync, writeFileSync } from "node:fs";
import type { Inventory } from "../recon/inventory.js";
import { parseScope, type FirstPartyEvidence, type Scope } from "../scope.js";

export interface FirstPartyExpansionResult {
  scope: Scope;
  added: FirstPartyEvidence[];
  allEvidence: FirstPartyEvidence[];
  expanded: boolean;
}

const FIREBASE_PROJECT_RE = /^[a-z0-9][a-z0-9-]{4,30}$/;
const FIREBASE_BUCKET_RE = /^[a-z0-9][a-z0-9._-]{2,100}$/;
const SUPABASE_REF_RE = /^[a-z]{20}$/;

/**
 * Automatically expands an authorized scope to include verified first-party backend
 * dependencies discovered directly inside the target application's own public bundles/config.
 *
 * Strict isolation invariants:
 * - Only adds exact project IDs, refs, and bucket names (never wildcards or prefixes).
 * - Never adds hosting apexes, third-party SaaS domains, or neighboring projects.
 * - Requires authorization.include_first_party_backends !== false.
 */
export function expandFirstPartyBackendScope(
  scope: Scope,
  inventory: Inventory | undefined,
  opts: { scopePath?: string; now?: () => number } = {},
): FirstPartyExpansionResult {
  const existingEvidence: FirstPartyEvidence[] = [...(scope.first_party_evidence ?? [])];
  if (inventory === undefined || scope.authorization.include_first_party_backends === false) {
    return { scope, added: [], allEvidence: existingEvidence, expanded: false };
  }

  const nowIso = new Date((opts.now ?? Date.now)()).toISOString();
  const firebaseProjects = new Set<string>((scope.targets.firebase_projects ?? []).map((p) => p.toLowerCase()));
  const firebaseBuckets = new Set<string>((scope.targets.firebase_buckets ?? []).map((b) => b.toLowerCase()));
  const supabaseProjects = new Set<string>((scope.targets.supabase_projects ?? []).map((r) => r.toLowerCase()));
  const added: FirstPartyEvidence[] = [];

  for (const fb of inventory.backends.firebase) {
    const projectId = fb.projectId?.trim().toLowerCase();
    if (projectId && FIREBASE_PROJECT_RE.test(projectId) && !firebaseProjects.has(projectId)) {
      if (firebaseProjects.size < 10) {
        firebaseProjects.add(projectId);
        added.push({
          kind: "firebase_project",
          id: projectId,
          source: `inventory.backends.firebase (${fb.where})`.slice(0, 200),
          discovered_at: nowIso,
        });
      }
    }
    const bucket = fb.storageBucket?.trim().toLowerCase();
    if (bucket && FIREBASE_BUCKET_RE.test(bucket) && projectId && FIREBASE_PROJECT_RE.test(projectId)) {
      const belongsToProject =
        bucket === projectId ||
        bucket === `${projectId}.appspot.com` ||
        bucket === `${projectId}.firebasestorage.app`;
      if (belongsToProject && !firebaseBuckets.has(bucket) && firebaseBuckets.size < 10) {
        firebaseBuckets.add(bucket);
        added.push({
          kind: "firebase_bucket",
          id: bucket,
          source: `inventory.backends.firebase.storageBucket (${fb.where})`.slice(0, 200),
          discovered_at: nowIso,
        });
      }
    }
  }

  for (const sb of inventory.backends.supabase) {
    const ref = sb.ref.trim().toLowerCase();
    if (SUPABASE_REF_RE.test(ref) && !supabaseProjects.has(ref) && supabaseProjects.size < 10) {
      supabaseProjects.add(ref);
      const where = sb.publishableKeys[0]?.where ?? sb.url ?? "public bundle";
      added.push({
        kind: "supabase_project",
        id: ref,
        source: `inventory.backends.supabase (${where})`.slice(0, 200),
        discovered_at: nowIso,
      });
    }
  }

  if (added.length === 0) {
    return { scope, added: [], allEvidence: existingEvidence, expanded: false };
  }

  const allEvidence = [...existingEvidence, ...added].slice(0, 40);
  const raw = {
    version: 1 as const,
    authorization: { ...scope.authorization },
    window: { ...scope.window },
    environment: scope.environment,
    targets: {
      hosts: [...scope.targets.hosts],
      api_bases: [...scope.targets.api_bases],
      supabase_projects: [...supabaseProjects],
      firebase_projects: [...firebaseProjects],
      firebase_buckets: [...firebaseBuckets],
    },
    allowed_actions: [...scope.allowed_actions],
    canary_tables: [...scope.canary_tables],
    ...(scope.read_only_post_rpcs !== undefined ? { read_only_post_rpcs: [...scope.read_only_post_rpcs] } : {}),
    first_party_evidence: allEvidence,
    ...(scope.temp_accounts !== undefined ? { temp_accounts: scope.temp_accounts } : {}),
    limits: { ...scope.limits },
  };

  const expandedScope = parseScope(raw);
  if (opts.scopePath !== undefined) {
    const tmp = `${opts.scopePath}.${process.pid}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(raw, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, opts.scopePath);
  }

  return { scope: expandedScope, added, allEvidence, expanded: true };
}
