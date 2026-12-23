import type { InternalsFinding, RlsCoverageEntry, ViewEntry, FunctionEntry, GrantEntry } from "./types.js";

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
      'schema', n.nspname, 'name', p.proname, 'identityArguments', pg_get_function_identity_arguments(p.oid), 'securityDefiner', p.prosecdef,
      'searchPathPinned', coalesce(exists(SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) cfg WHERE cfg LIKE 'search_path=%'), false),
      'volatility', CASE p.provolatile WHEN 'i' THEN 'IMMUTABLE' WHEN 's' THEN 'STABLE' ELSE 'VOLATILE' END,
      'returnsRows', p.proretset
    )) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  ), '[]'::json),
  'grants', coalesce((
    SELECT json_agg(g.grant_record) FROM (
      SELECT json_build_object(
        'schema', n.nspname, 'object', c.relname,
        'objectKind', CASE WHEN c.relkind IN ('v', 'm') THEN 'view' ELSE 'table' END,
        'grantee', CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
        'privilege', a.privilege_type, 'effective', false
      ) AS grant_record
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
      WHERE c.relkind IN ('r', 'p', 'v', 'm')
        AND n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND (a.grantee = 0 OR pg_get_userbyid(a.grantee) IN ('anon', 'authenticated', 'service_role'))
      UNION ALL
      SELECT json_build_object(
        'schema', n.nspname, 'object', n.nspname, 'objectKind', 'schema',
        'grantee', CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
        'privilege', a.privilege_type, 'effective', false
      ) AS grant_record
      FROM pg_namespace n
      CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND (a.grantee = 0 OR pg_get_userbyid(a.grantee) IN ('anon', 'authenticated', 'service_role'))
      UNION ALL
      SELECT json_build_object(
        'schema', n.nspname,
        'object', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
        'objectKind', 'function',
        'grantee', CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
        'privilege', a.privilege_type, 'effective', false
      ) AS grant_record
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND (a.grantee = 0 OR pg_get_userbyid(a.grantee) IN ('anon', 'authenticated', 'service_role'))
      UNION ALL
      -- Effective privileges include PUBLIC grants and inherited role membership.
      SELECT json_build_object(
        'schema', n.nspname, 'object', c.relname,
        'objectKind', CASE WHEN c.relkind IN ('v', 'm') THEN 'view' ELSE 'table' END,
        'grantee', roles.role_name, 'privilege', privileges.privilege, 'effective', true
      ) AS grant_record
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN (VALUES ('anon'), ('authenticated'), ('service_role')) AS roles(role_name)
      CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE')) AS privileges(privilege)
      WHERE c.relkind IN ('r', 'p', 'v', 'm')
        AND n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname = roles.role_name)
        AND has_table_privilege(roles.role_name, c.oid, privileges.privilege)
      UNION ALL
      SELECT json_build_object(
        'schema', n.nspname, 'object', n.nspname, 'objectKind', 'schema',
        'grantee', roles.role_name, 'privilege', privileges.privilege, 'effective', true
      ) AS grant_record
      FROM pg_namespace n
      CROSS JOIN (VALUES ('anon'), ('authenticated'), ('service_role')) AS roles(role_name)
      CROSS JOIN (VALUES ('USAGE'), ('CREATE')) AS privileges(privilege)
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname = roles.role_name)
        AND has_schema_privilege(roles.role_name, n.oid, privileges.privilege)
      UNION ALL
      SELECT json_build_object(
        'schema', n.nspname,
        'object', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
        'objectKind', 'function',
        'grantee', roles.role_name, 'privilege', 'EXECUTE', 'effective', true
      ) AS grant_record
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN (VALUES ('anon'), ('authenticated'), ('service_role')) AS roles(role_name)
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
        AND EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname = roles.role_name)
        AND has_function_privilege(roles.role_name, p.oid, 'EXECUTE')
    ) g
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
  functions: { schema: string; name: string; identityArguments?: string; securityDefiner: boolean; searchPathPinned: boolean; volatility?: "IMMUTABLE" | "STABLE" | "VOLATILE"; returnsRows?: boolean }[];
  /** Exact ACL rows from pg_class, pg_namespace and pg_proc. Missing means an older snapshot without grant evidence. */
  grants?: { schema: string; object: string; objectKind: "table" | "view" | "function" | "schema"; grantee: string; privilege: string; effective?: boolean }[];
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

const DATA_API_ROLES = ["anon", "authenticated"] as const;
type DataApiRole = typeof DATA_API_ROLES[number];
const API_PRIVILEGES = ["SELECT", "INSERT", "UPDATE", "DELETE"] as const;

function hasAcl(
  grants: NonNullable<LiveCatalogSnapshot["grants"]>,
  schema: string,
  object: string,
  objectKind: "table" | "view" | "function" | "schema",
  role: DataApiRole,
  privilege: string,
): boolean {
  const schemaGrant = objectKind === "schema"
    ? grants.some((g) => g.schema === schema && g.objectKind === "schema" && g.object === schema && (g.grantee.toLowerCase() === role || g.grantee.toUpperCase() === "PUBLIC") && g.privilege.toUpperCase() === privilege && g.effective === true)
    : grants.some((g) => g.schema === schema && g.object === schema && g.objectKind === "schema" && (g.grantee.toLowerCase() === role || g.grantee.toUpperCase() === "PUBLIC") && g.privilege.toUpperCase() === "USAGE" && g.effective === true);
  if (!schemaGrant) return false;
  if (objectKind === "schema") return true;
  return grants.some((g) => g.schema === schema && g.object === object && g.objectKind === objectKind && (g.grantee.toLowerCase() === role || g.grantee.toUpperCase() === "PUBLIC") && g.privilege.toUpperCase() === privilege && g.effective === true);
}

function grantEntries(grants: NonNullable<LiveCatalogSnapshot["grants"]>): GrantEntry[] {
  const grouped = new Map<string, GrantEntry>();
  for (const g of grants) {
    const key = `${g.objectKind}\u0000${g.schema}\u0000${g.object}\u0000${g.grantee}\u0000${g.effective === true ? "effective" : "direct"}`;
    const displayObject = g.objectKind === "schema" ? g.object : `${g.schema}.${g.object}`;
    const entry = grouped.get(key) ?? { objectKind: g.objectKind, object: displayObject, privileges: [], grantee: g.grantee, ...(g.effective === true ? { effective: true } : { effective: false }), file: "(live-catalog)" };
    if (!entry.privileges.includes(g.privilege.toUpperCase())) entry.privileges.push(g.privilege.toUpperCase());
    grouped.set(key, entry);
  }
  return [...grouped.values()].sort((a, b) => a.object.localeCompare(b.object) || a.grantee.localeCompare(b.grantee));
}

function tableApiPrivileges(
  grants: NonNullable<LiveCatalogSnapshot["grants"]>,
  schema: string,
  table: string,
  role: DataApiRole,
): string[] {
  return API_PRIVILEGES.filter((privilege) => hasAcl(grants, schema, table, "table", role, privilege));
}

function functionApiRoles(
  fn: LiveCatalogSnapshot["functions"][number],
  grants: NonNullable<LiveCatalogSnapshot["grants"]>,
): DataApiRole[] {
  if (fn.identityArguments === undefined) return [];
  const signature = `${fn.name}(${fn.identityArguments})`;
  return DATA_API_ROLES.filter((role) =>
    hasAcl(grants, fn.schema, fn.schema, "schema", role, "USAGE")
    && hasAcl(grants, fn.schema, signature, "function", role, "EXECUTE"),
  );
}

function policyApiRoles(
  p: LiveCatalogSnapshot["policies"][number],
  schema: string,
  table: string,
  grants: NonNullable<LiveCatalogSnapshot["grants"]>,
): DataApiRole[] {
  const roleNames = p.roles.map((r) => r.toLowerCase());
  const candidates = DATA_API_ROLES.filter((role) => roleNames.includes("public") || roleNames.includes(role));
  const command = p.command.toUpperCase();
  const privileges = command === "ALL" ? API_PRIVILEGES : [command as typeof API_PRIVILEGES[number]];
  return candidates.filter((role) => privileges.some((privilege) => hasAcl(grants, schema, table, "table", role, privilege)));
}

export function analyzeLiveCatalog(
  snapshot: LiveCatalogSnapshot,
  exposedSchemas: readonly string[] = ["public"],
): {
  rlsCoverage: RlsCoverageEntry[];
  views: ViewEntry[];
  functions: FunctionEntry[];
  grants: GrantEntry[];
  notTested: string[];
  findings: InternalsFinding[];
} {
  const exposed = new Set(exposedSchemas.map((s) => s.toLowerCase()));
  const findings: InternalsFinding[] = [];
  const rlsCoverage: RlsCoverageEntry[] = [];
  const notTested: string[] = [];
  const grantsPresent = Array.isArray(snapshot.grants);
  const rawGrants = snapshot.grants ?? [];
  const grantsKnown = grantsPresent && rawGrants.every((g) => typeof g.effective === "boolean");
  const grants = grantEntries(rawGrants);
  if (!grantsPresent) notTested.push("This live catalog predates grant collection. Table, view and function reachability through Data API ACLs cannot be established from this snapshot; no remote exposure finding is asserted from RLS or policy state alone.");
  else if (!grantsKnown) notTested.push("This catalog contains direct ACL rows but no complete effective-privilege evidence. Inherited role membership and PUBLIC-derived access cannot be established; no Data API reachability or exposure finding is asserted from these ACL rows alone.");
  if (grantsKnown && snapshot.functions.some((fn) => fn.identityArguments === undefined)) notTested.push("The live catalog snapshot lacks function identity arguments. Data API EXECUTE reachability for those functions cannot be matched to exact overloads and is not asserted.");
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
    const anonPrivileges = grantsKnown ? tableApiPrivileges(rawGrants, t.schema, t.table, "anon") : [];
    const authenticatedPrivileges = grantsKnown ? tableApiPrivileges(rawGrants, t.schema, t.table, "authenticated") : [];
    const anonSelectable = anonPrivileges.includes("SELECT");
    const authenticatedSelectable = authenticatedPrivileges.includes("SELECT");
    rlsCoverage.push({
      schema: t.schema,
      table: t.table,
      rlsEnabled: t.rlsEnabled,
      rlsForced: t.rlsForced === true,
      operations: ops,
      missingOperations,
      policyCount: pols.length,
      ...(grantsKnown ? { anonSelectable, authenticatedSelectable, grantsKnown: true } : { grantsKnown: false }),
      file: "(live-catalog)",
    });

    if (!exposed.has(t.schema.toLowerCase())) continue;
    const apiRoles = [
      ...(anonPrivileges.length > 0 ? [`anon (${anonPrivileges.join(", ")})`] : []),
      ...(authenticatedPrivileges.length > 0 ? [`authenticated (${authenticatedPrivileges.join(", ")})`] : []),
    ];
    const apiReachable = grantsKnown && apiRoles.length > 0;
    if (!t.rlsEnabled && apiReachable) {
      findings.push({
        id: `cat.${++seq}.${pols.length > 0 ? "0007" : "0013"}`,
        category: "rls_coverage",
        severity: pols.length > 0 ? "critical" : "high",
        code: pols.length > 0 ? "0007" : "0013",
        title: pols.length > 0 ? "Deployed policies exist but RLS is disabled (live catalog)" : "RLS is disabled on deployed exposed table (live catalog)",
        object: key,
        detail: `Live pg_class reports relrowsecurity=false on ${key}; live schema and relation ACLs grant Data API access to ${apiRoles.join(" and ")}. With RLS disabled, these role grants are not narrowed by row policies.`,
        remediation: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; then verify the actual row predicate with the corresponding Data API role.`,
      });
    }

    if (!grantsKnown) continue;
    for (const p of pols) {
      const effectiveRoles = policyApiRoles(p, t.schema, t.table, rawGrants);
      if (effectiveRoles.length === 0) continue;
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
          if (!rolesCover(other.roles, effectiveRoles)) return false;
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

  const views: ViewEntry[] = snapshot.views.map((v) => {
    const anonSelectable = grantsKnown && hasAcl(rawGrants, v.schema, v.name, "view", "anon", "SELECT");
    const authenticatedSelectable = grantsKnown && hasAcl(rawGrants, v.schema, v.name, "view", "authenticated", "SELECT");
    return {
      schema: v.schema,
      name: v.name,
      materialized: v.materialized,
      securityInvoker: v.securityInvoker,
      revokedFromPublicApi: false,
      ...(grantsKnown ? { dataApiSelectable: anonSelectable || authenticatedSelectable } : {}),
      file: "(live-catalog)",
    };
  });
  for (const v of views) {
    if (!exposed.has(v.schema.toLowerCase())) continue;
    if (!grantsKnown || v.dataApiSelectable !== true) continue;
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
    identityArguments: fn.identityArguments ?? "",
    securityDefiner: fn.securityDefiner,
    searchPathPinned: fn.searchPathPinned,
    volatility: fn.volatility ?? "UNKNOWN",
    returnsRows: fn.returnsRows === true,
    grantedTo: grantsKnown ? functionApiRoles(fn, rawGrants) : [],
    revokedFrom: [],
    file: "(live-catalog)",
  }));
  for (const fn of functions) {
    if (!exposed.has(fn.schema.toLowerCase())) continue;
    if (!grantsKnown) continue;
    if (fn.securityDefiner && !fn.searchPathPinned && fn.grantedTo.length > 0) {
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

  return { rlsCoverage, views, functions, grants, notTested, findings };
}
