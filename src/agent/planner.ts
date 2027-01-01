import type { StackDetectionReport } from "../detect/stack.js";
import type { Inventory } from "../recon/inventory.js";

// Guard-wrapped outside-in planner loop ("attacker mindset" without letting untrusted page text
// trigger arbitrary actions or escape the scope/read-only guard).

export type PlannedActionKind =
  | "probe_supabase_anon"
  | "probe_supabase_storage"
  | "probe_neon_postgres"
  | "probe_mysql_planetscale"
  | "probe_mongodb_atlas"
  | "probe_turso_libsql"
  | "probe_firebase_firestore"
  | "probe_firebase_storage"
  | "probe_graphql_introspection"
  | "probe_openapi_spec"
  | "probe_mcp_endpoint"
  | "probe_ai_route_auth"
  | "probe_admin_route"
  | "probe_dns_tls";

export interface PlannedAction {
  step: number;
  priority: number;
  kind: PlannedActionKind;
  target: string;
  reason: string;
  chainedFrom: string;
  readOnly: true;
}

export interface AttackPlan {
  schema: 1;
  maxSteps: number;
  totalActions: number;
  actions: PlannedAction[];
  isolationInvariant: string;
}

export interface PlannerInput {
  targetOrigin: string;
  inventory?: Pick<Inventory, "target" | "secretClassKeys" | "backends" | "routes">;
  stack?: StackDetectionReport;
  extraEndpoints?: {
    graphql?: readonly string[];
    ai?: readonly string[];
    mcp?: readonly string[];
    storage?: readonly string[];
    openapi?: readonly string[];
  };
  maxSteps?: number;
}

const ADMIN_HINT_RE = /\/(?:admin|internal|staff|dashboard|debug|ops|export|users\/all)\b/i;
const AI_HINT_RE = /\/(?:api\/)?(?:chat|ai|llm|agent|complete|completions|generate|assistant)\b/i;
const MCP_HINT_RE = /\/(?:mcp|sse|\.well-known\/oauth-authorization-server)\b/i;
const GRAPHQL_HINT_RE = /\/graphql\b/i;
const OPENAPI_HINT_RE = /\/(?:openapi|swagger)(?:\.json|\.yaml)?$/i;

export function buildAttackPlan(input: PlannerInput): AttackPlan {
  const maxSteps = Math.min(Math.max(input.maxSteps ?? 25, 1), 100);
  const candidates: Omit<PlannedAction, "step">[] = [];
  const seen = new Set<string>();

  const push = (a: Omit<PlannedAction, "step">): void => {
    const key = `${a.kind}:${a.target}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push(a);
  };

  const origin = new URL(input.targetOrigin).origin;
  const host = new URL(origin).hostname;

  for (const proj of input.inventory?.backends?.supabase ?? []) {
    push({
      priority: 100,
      kind: "probe_supabase_anon",
      target: `https://${proj.ref}.supabase.co`,
      reason: `Supabase project "${proj.ref}" discovered in public client code (${proj.publishableKeys.length} publishable key(s)). Test unauthenticated read access (limit=1).`,
      chainedFrom: "inventory.backends.supabase",
      readOnly: true,
    });
  }

  for (const fb of input.inventory?.backends?.firebase ?? []) {
    if (fb.projectId) {
      push({
        priority: 95,
        kind: "probe_firebase_firestore",
        target: fb.projectId,
        reason: `Firebase project "${fb.projectId}" discovered in client config. Test unauthenticated Firestore read rules (pageSize=1).`,
        chainedFrom: "inventory.backends.firebase",
        readOnly: true,
      });
    }
    if (fb.storageBucket) {
      push({
        priority: 88,
        kind: "probe_firebase_storage",
        target: fb.storageBucket,
        reason: `Firebase Storage bucket "${fb.storageBucket}" discovered. Verify unauthenticated list rules.`,
        chainedFrom: `inventory.backends.firebase`,
        readOnly: true,
      });
    }
  }

  if ((input.inventory?.secretClassKeys?.length ?? 0) > 0) {
    push({
      priority: 99,
      kind: "probe_dns_tls",
      target: host,
      reason: "Secret-class key(s) detected in client bundles; prioritize perimeter verification alongside key rotation.",
      chainedFrom: "inventory.secretClassKeys",
      readOnly: true,
    });
  }

  const routeUrls: string[] = [
    ...(input.inventory?.routes?.apiPaths ?? []).map((p) => `${origin}${p.path.startsWith("/") ? "" : "/"}${p.path}`),
    ...(input.inventory?.routes?.graphql ?? []).map((g) => `${origin}${g.path.startsWith("/") ? "" : "/"}${g.path}`),
    ...(input.inventory?.routes?.pages ?? []).map((p) => `${origin}${p.path.startsWith("/") ? "" : "/"}${p.path}`),
    ...(input.inventory?.routes?.robotsDisallow ?? []).map((p) => `${origin}${p.startsWith("/") ? "" : "/"}${p}`),
  ];

  for (const url of [...routeUrls, ...(input.extraEndpoints?.graphql ?? [])]) {
    if (GRAPHQL_HINT_RE.test(url)) {
      push({
        priority: 85,
        kind: "probe_graphql_introspection",
        target: url,
        reason: "GraphQL endpoint discovered. Check whether unauthenticated schema introspection is enabled.",
        chainedFrom: "inventory.routes",
        readOnly: true,
      });
    }
    if (OPENAPI_HINT_RE.test(url)) {
      push({
        priority: 72,
        kind: "probe_openapi_spec",
        target: url,
        reason: "OpenAPI/Swagger specification path discovered. Parse operations for missing auth metadata.",
        chainedFrom: "inventory.routes",
        readOnly: true,
      });
    }
    if (ADMIN_HINT_RE.test(url)) {
      push({
        priority: 80,
        kind: "probe_admin_route",
        target: url,
        reason: "Admin/internal route discovered in frontend inventory. Verify unauthenticated and regular-user access returns 401/403.",
        chainedFrom: "inventory.routes",
        readOnly: true,
      });
    }
  }

  for (const url of [...routeUrls.filter((u) => MCP_HINT_RE.test(u)), ...(input.extraEndpoints?.mcp ?? [])]) {
    push({
      priority: 90,
      kind: "probe_mcp_endpoint",
      target: url,
      reason: "MCP or OAuth discovery endpoint found. Check unauthenticated tool listing and DCR metadata.",
      chainedFrom: "discovery.mcp",
      readOnly: true,
    });
  }

  for (const url of [...routeUrls.filter((u) => AI_HINT_RE.test(u)), ...(input.extraEndpoints?.ai ?? [])]) {
    push({
      priority: 87,
      kind: "probe_ai_route_auth",
      target: url,
      reason: "AI endpoint discovered. Verify unauthenticated callers are rejected with 401/403 (denial-of-wallet check).",
      chainedFrom: "discovery.ai",
      readOnly: true,
    });
  }

  for (const url of input.extraEndpoints?.openapi ?? []) {
    push({
      priority: 72,
      kind: "probe_openapi_spec",
      target: url,
      reason: "OpenAPI endpoint supplied/discovered. Parse routes for missing auth declarations.",
      chainedFrom: "discovery.openapi",
      readOnly: true,
    });
  }

  if (input.stack !== undefined) {
    for (const db of input.stack.database) {
      if (db.id === "neon") {
        push({
          priority: 96,
          kind: "probe_neon_postgres",
          target: host,
          reason: `Neon (PostgreSQL) detected (${db.confidence}). Prioritize SSL/TLS mode, least-privilege grants, RLS, and branch/connection-pool exposure checks.`,
          chainedFrom: "stack.database.neon",
          readOnly: true,
        });
      } else if (db.id === "planetscale" || db.id === "mysql") {
        push({
          priority: 92,
          kind: "probe_mysql_planetscale",
          target: host,
          reason: `${db.name} detected (${db.confidence}). Prioritize exposed credential checks and parameterized query review.`,
          chainedFrom: `stack.database.${db.id}`,
          readOnly: true,
        });
      } else if (db.id === "mongodb_atlas" || db.id === "mongodb") {
        push({
          priority: 92,
          kind: "probe_mongodb_atlas",
          target: host,
          reason: `${db.name} detected (${db.confidence}). Prioritize exposed SRV URI checks and NoSQL operator injection review.`,
          chainedFrom: `stack.database.${db.id}`,
          readOnly: true,
        });
      } else if (db.id === "turso") {
        push({
          priority: 92,
          kind: "probe_turso_libsql",
          target: host,
          reason: `Turso (libSQL) detected (${db.confidence}). Ensure auth tokens are server-side only and properly scoped.`,
          chainedFrom: "stack.database.turso",
          readOnly: true,
        });
      }
    }
  }

  push({
    priority: 50,
    kind: "probe_dns_tls",
    target: host,
    reason: "Verify SPF, DMARC, CAA, dangling CNAMEs, and live TLS certificate validity.",
    chainedFrom: "target.host",
    readOnly: true,
  });

  candidates.sort((a, b) => b.priority - a.priority || a.kind.localeCompare(b.kind) || a.target.localeCompare(b.target));
  const selected = candidates.slice(0, maxSteps).map((a, idx) => ({ step: idx + 1, ...a }));

  return {
    schema: 1,
    maxSteps,
    totalActions: selected.length,
    actions: selected,
    isolationInvariant: "Planner reads structured identifiers only; raw page HTML/text never triggers tool calls and every live request stays inside the read-only guard.",
  };
}
