import type { InternalsFinding, RlsCoverageEntry, ViewEntry, FunctionEntry } from "./types.js";

// Ground-truth deployed PostgreSQL catalog ingest (pg_class, pg_policies, pg_proc, pg_matviews).
// Operators run LIVE_CATALOG_SQL in a READ ONLY transaction against staging/prod and pass the JSON
// output via `--catalog <file>` to eliminate repo-vs-prod drift without adding direct DB networking to src/.

export const LIVE_CATALOG_SQL = `SELECT json_build_object(
  'capturedAt', clock_timestamp(),
  'database', current_database(),
  'serverVersion', current_setting('server_version'),
  'transactionReadOnly', current_setting('transaction_read_only') = 'on',
  'tables', coalesce((
    SELECT json_agg(json_build_object(
      'schema', n.nspname, 'table', c.relname, 'rlsEnabled', c.relrowsecurity, 'rlsForced', c.relforcerowsecurity
    )) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  ), '[]'::json),
  'policies', coalesce((
    SELECT json_agg(json_build_object(
      'schema', schemaname, 'table', tablename, 'name', policyname,
      'permissive', permissive, 'command', cmd, 'roles', roles,
      'usingExpr', qual, 'withCheckExpr', with_check
    )) FROM pg_policies
  ), '[]'::json),
  'views', coalesce((
    SELECT json_agg(json_build_object(
      'schema', n.nspname, 'name', c.relname, 'materialized', (c.relkind = 'm'),
      'securityInvoker', coalesce('security_invoker=true' = ANY(c.reloptions) OR 'security_invoker=on' = ANY(c.reloptions), false)
    )) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('v', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  ), '[]'::json),
  'functions', coalesce((
    SELECT json_agg(json_build_object(
      'schema', n.nspname, 'name', p.proname, 'securityDefiner', p.prosecdef,
      'searchPathPinned', coalesce(exists(SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) cfg WHERE cfg LIKE 'search_path=%'), false),
      'volatility', CASE p.provolatile WHEN 'i' THEN 'IMMUTABLE' WHEN 's' THEN 'STABLE' ELSE 'VOLATILE' END,
      'returnsRows', p.proretset
    )) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  ), '[]'::json)
) AS catalog;`;

export interface LiveCatalogSnapshot {
  /** Added by LIVE_CATALOG_SQL. Optional for older manually assembled snapshots. */
  capturedAt?: string;
  database?: string;
  serverVersion?: string;
  transactionReadOnly?: boolean;
  tables: { schema: string; table: string; rlsEnabled: boolean; rlsForced?: boolean }[];
  policies: {
    schema: string;
    table: string;
    name: string;
    permissive: "PERMISSIVE" | "RESTRICTIVE" | boolean;
    command: string;
    roles: string[];
    usingExpr: string | null;
    withCheckExpr: string | null;
  }[];
  views: { schema: string; name: string; materialized: boolean; securityInvoker: boolean }[];
  functions: { schema: string; name: string; securityDefiner: boolean; searchPathPinned: boolean; volatility?: "IMMUTABLE" | "STABLE" | "VOLATILE"; returnsRows?: boolean }[];
}

const isTrue = (expr: string | null): boolean =>
  expr !== null && (/^\s*(?:true|1\s*=\s*1)\s*$/i.test(expr) || /\bOR\s+(?:true|1\s*=\s*1)\b/i.test(expr));

function rolesCover(guardRoles: readonly string[], targetRoles: readonly string[]): boolean {
  const guard = new Set(guardRoles.map((r) => r.toLowerCase()));
  const target = targetRoles.map((r) => r.toLowerCase());
  if (guard.has("public")) return true;
  if (target.includes("public")) return false;
  return target.length > 0 && target.every((r) => guard.has(r));
}

function restrictiveExprFor(p: LiveCatalogSnapshot["policies"][number], clause: "USING" | "WITH CHECK"): string | null {
  if (clause === "USING") return p.usingExpr;
  if (p.withCheckExpr !== null) return p.withCheckExpr;
  return p.command.toUpperCase() === "ALL" || p.command.toUpperCase() === "UPDATE" ? p.usingExpr : null;
}

export function analyzeLiveCatalog(
  snapshot: LiveCatalogSnapshot,
  exposedSchemas: readonly string[] = ["public"],
): {
  rlsCoverage: RlsCoverageEntry[];
  views: ViewEntry[];
  functions: FunctionEntry[];
  findings: InternalsFinding[];
} {
  const exposed = new Set(exposedSchemas.map((s) => s.toLowerCase()));
  const findings: InternalsFinding[] = [];
  const rlsCoverage: RlsCoverageEntry[] = [];
  let seq = 0;

  const byTable = new Map<string, LiveCatalogSnapshot["policies"]>();
  for (const p of snapshot.policies) {
    const key = `${p.schema}.${p.table}`;
    const list = byTable.get(key) ?? [];
    list.push(p);
    byTable.set(key, list);
  }

  for (const t of snapshot.tables) {
    const key = `${t.schema}.${t.table}`;
    const pols = byTable.get(key) ?? [];
    const ops = { select: false, insert: false, update: false, delete: false };
    for (const p of pols) {
      const cmd = p.command.toUpperCase();
      if (cmd === "ALL") ops.select = ops.insert = ops.update = ops.delete = true;
      else if (cmd === "SELECT") ops.select = true;
      else if (cmd === "INSERT") ops.insert = true;
      else if (cmd === "UPDATE") ops.update = true;
      else if (cmd === "DELETE") ops.delete = true;
    }
    const missingOperations: RlsCoverageEntry["missingOperations"] = [];
    if (!ops.select) missingOperations.push("SELECT");
    if (!ops.insert) missingOperations.push("INSERT");
    if (!ops.update) missingOperations.push("UPDATE");
    if (!ops.delete) missingOperations.push("DELETE");
    rlsCoverage.push({
      schema: t.schema,
      table: t.table,
      rlsEnabled: t.rlsEnabled,
      rlsForced: t.rlsForced === true,
      operations: ops,
      missingOperations,
      policyCount: pols.length,
      file: "(live-catalog)",
    });

    if (!exposed.has(t.schema.toLowerCase())) continue;
    if (!t.rlsEnabled) {
      findings.push({
        id: `cat.${++seq}.${pols.length > 0 ? "0007" : "0013"}`,
        category: "rls_coverage",
        severity: pols.length > 0 ? "critical" : "high",
        code: pols.length > 0 ? "0007" : "0013",
        title: pols.length > 0 ? "Deployed policies exist but RLS is disabled (live catalog)" : "RLS is disabled on deployed exposed table (live catalog)",
        object: key,
        detail: `Live pg_class reports relrowsecurity=false on ${key} with ${pols.length} policy(s).`,
        remediation: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY;`,
      });
    }

    for (const p of pols) {
      const isPermissive = p.permissive === true || String(p.permissive).toUpperCase() === "PERMISSIVE";
      if (!isPermissive) continue;
      const cmd = p.command.toUpperCase();
      const hasRestrictiveGuard = (clause: "USING" | "WITH CHECK"): boolean => {
        const requiredCommands = cmd === "ALL"
          ? clause === "USING" ? ["SELECT", "UPDATE", "DELETE"] : ["INSERT", "UPDATE"]
          : [cmd];
        return requiredCommands.every((requiredCommand) => pols.some((other) => {
          const otherPerm = other.permissive === true || String(other.permissive).toUpperCase() === "PERMISSIVE";
          if (otherPerm) return false;
          const otherCmd = other.command.toUpperCase();
          if (otherCmd !== "ALL" && otherCmd !== requiredCommand) return false;
          if (!rolesCover(other.roles, p.roles)) return false;
          const expression = restrictiveExprFor(other, clause);
          return expression !== null && !isTrue(expression);
        }));
      };
      if (isTrue(p.usingExpr)) {
        const usingGuard = hasRestrictiveGuard("USING");
        findings.push({
          id: `cat.${++seq}.policy_always_true`,
          category: "policy_logic",
          severity: usingGuard ? "low" : "high",
          code: "policy_always_true",
          title: usingGuard
            ? `Permissive policy USING (true) mitigated by RESTRICTIVE policy (live catalog)`
            : `Deployed RLS policy USING clause is unconditionally true (live catalog)`,
          object: `${key} policy "${p.name}"`,
          detail: usingGuard
            ? `Permissive policy "${p.name}" uses (${p.usingExpr}), ANDed with a non-trivial RESTRICTIVE USING predicate covering roles (${p.roles.join(", ")}).`
            : `Live pg_policies shows USING (${p.usingExpr}) without a matching-command, matching-role non-trivial RESTRICTIVE USING guard.`,
          remediation: usingGuard ? "Verify the RESTRICTIVE policy enforces tenant/user isolation." : "Replace with an auth.uid() or tenant predicate.",
        });
      }
      const effectiveWithCheck = restrictiveExprFor(p, "WITH CHECK");
      if (isTrue(effectiveWithCheck)) {
        const checkGuard = hasRestrictiveGuard("WITH CHECK");
        findings.push({
          id: `cat.${++seq}.policy_always_true_check`,
          category: "policy_logic",
          severity: checkGuard ? "low" : "high",
          code: "policy_always_true_check",
          title: checkGuard ? "Permissive policy WITH CHECK (true) mitigated by RESTRICTIVE policy" : "Deployed RLS policy WITH CHECK clause is unconditionally true",
          object: `${key} policy "${p.name}"`,
          detail: checkGuard
            ? `Permissive policy "${p.name}" has effective WITH CHECK (${effectiveWithCheck}), ANDed with non-trivial RESTRICTIVE WITH CHECK predicates covering the same command and roles (${p.roles.join(", ")}).`
            : `Live pg_policies shows effective WITH CHECK (${effectiveWithCheck}) without matching-command, matching-role non-trivial RESTRICTIVE WITH CHECK predicates.`,
          remediation: checkGuard ? "Verify the RESTRICTIVE policy enforces ownership/tenant isolation on new rows." : "Replace the unconditional check with an auth.uid() or tenant ownership predicate.",
        });
      }
    }
  }

  const views: ViewEntry[] = snapshot.views.map((v) => ({
    schema: v.schema,
    name: v.name,
    materialized: v.materialized,
    securityInvoker: v.securityInvoker,
    revokedFromPublicApi: false,
    file: "(live-catalog)",
  }));
  for (const v of views) {
    if (!exposed.has(v.schema.toLowerCase())) continue;
    if (v.materialized) {
      findings.push({
        id: `cat.${++seq}.0016`,
        category: "view_bypass",
        severity: "high",
        code: "0016",
        title: "Deployed materialized view in exposed schema ignores RLS (live catalog)",
        object: `${v.schema}.${v.name}`,
        detail: `Live pg_class shows materialized view ${v.schema}.${v.name}.`,
        remediation: `REVOKE ALL ON ${v.schema}.${v.name} FROM anon, authenticated;`,
      });
    } else if (!v.securityInvoker) {
      findings.push({
        id: `cat.${++seq}.0010`,
        category: "view_bypass",
        severity: "high",
        code: "0010",
        title: "Deployed view missing security_invoker=true (live catalog)",
        object: `${v.schema}.${v.name}`,
        detail: `Live pg_class.reloptions lacks security_invoker=true on ${v.schema}.${v.name}.`,
        remediation: `ALTER VIEW ${v.schema}.${v.name} SET (security_invoker = true);`,
      });
    }
  }

  const functions: FunctionEntry[] = snapshot.functions.map((fn) => ({
    schema: fn.schema,
    name: fn.name,
    securityDefiner: fn.securityDefiner,
    searchPathPinned: fn.searchPathPinned,
    volatility: fn.volatility ?? "UNKNOWN",
    returnsRows: fn.returnsRows === true,
    grantedTo: [],
    revokedFrom: [],
    file: "(live-catalog)",
  }));
  for (const fn of functions) {
    if (!exposed.has(fn.schema.toLowerCase())) continue;
    if (fn.securityDefiner && !fn.searchPathPinned) {
      findings.push({
        id: `cat.${++seq}.0011`,
        category: "definer_function",
        severity: "high",
        code: "0011",
        title: "Deployed SECURITY DEFINER function lacks pinned search_path (live catalog)",
        object: `${fn.schema}.${fn.name}`,
        detail: `Live pg_proc.proconfig has no search_path setting for ${fn.schema}.${fn.name}.`,
        remediation: `ALTER FUNCTION ${fn.schema}.${fn.name}(...) SET search_path = '';`,
      });
    }
  }

  return { rlsCoverage, views, functions, findings };
}
