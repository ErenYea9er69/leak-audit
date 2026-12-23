import type { FunctionEntry, GrantEntry, InternalsFinding, RlsCoverageEntry, SqlFileInput, ViewEntry } from "./types.js";

// Static SQL analyzer for Supabase / PostgreSQL migrations and schema dumps.
// Pure and offline: reads DDL text in memory, strips comments while preserving line numbers,
// and reports RLS coverage, policy logic flaws, view bypasses, SECURITY DEFINER functions, and grant hygiene.

const EXPOSED_SCHEMAS = new Set(["public"]);

function stripCommentsPreserveLines(sql: string): string {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      while (i < n && sql[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < n) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    if (ch === "'") {
      out += ch;
      i++;
      while (i < n) {
        const c = sql[i]!;
        out += c;
        i++;
        if (c === "'") {
          if (sql[i] === "'") {
            out += sql[i];
            i++;
          } else break;
        }
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

function unquoteIdent(raw: string): string {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) return s.slice(1, -1).replace(/""/g, '"');
  return s.toLowerCase();
}

function splitQualified(raw: string): { schema: string; name: string } {
  const cleaned = raw.trim();
  const dot = cleaned.indexOf(".");
  if (dot === -1) return { schema: "public", name: unquoteIdent(cleaned) };
  return {
    schema: unquoteIdent(cleaned.slice(0, dot)),
    name: unquoteIdent(cleaned.slice(dot + 1)),
  };
}

function splitStatements(sql: string): { text: string; startOffset: number }[] {
  const stmts: { text: string; startOffset: number }[] = [];
  let start = 0;
  let i = 0;
  let inSingle = false;
  let dollarTag: string | null = null;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i]!;
    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        i += dollarTag.length;
        dollarTag = null;
      } else {
        i++;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (sql[i + 1] === "'") i += 2;
        else {
          inSingle = false;
          i++;
        }
      } else {
        i++;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i++;
      continue;
    }
    if (ch === "$") {
      const m = /^\$[A-Za-z_0-9]*\$/.exec(sql.slice(i, i + 32));
      if (m !== null) {
        dollarTag = m[0];
        i += dollarTag.length;
        continue;
      }
    }
    if (ch === ";") {
      const text = sql.slice(start, i).trim();
      if (text !== "") stmts.push({ text, startOffset: start });
      start = i + 1;
    }
    i++;
  }
  const tail = sql.slice(start).trim();
  if (tail !== "") stmts.push({ text: tail, startOffset: start });
  return stmts;
}

function extractParenClause(stmt: string, keywordRe: RegExp): string | null {
  const m = keywordRe.exec(stmt);
  if (m === null) return null;
  let i = m.index + m[0].length;
  while (i < stmt.length && /\s/.test(stmt[i]!)) i++;
  if (stmt[i] !== "(") return null;
  let depth = 0;
  const start = i + 1;
  while (i < stmt.length) {
    const c = stmt[i]!;
    if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return stmt.slice(start, i).trim();
    }
    i++;
  }
  return stmt.slice(start).trim();
}

const isTrueExpr = (expr: string): boolean => /^\s*(?:true|1\s*=\s*1)\s*$/i.test(expr) || /\bOR\s+(?:true|1\s*=\s*1)\b/i.test(expr);

function rolesCover(guardRoles: readonly string[], targetRoles: readonly string[]): boolean {
  const guard = new Set(guardRoles.map((r) => r.toLowerCase()));
  const target = targetRoles.map((r) => r.toLowerCase());
  if (guard.has("public")) return true;
  if (target.includes("public")) return false;
  return target.length > 0 && target.every((r) => guard.has(r));
}

function restrictiveExprFor(
  policy: { command: string; roles: readonly string[]; usingExpr: string | null; withCheckExpr: string | null },
  clause: "USING" | "WITH CHECK",
): string | null {
  if (clause === "USING") return policy.usingExpr;
  // PostgreSQL reuses USING as WITH CHECK for ALL/UPDATE policies when WITH CHECK is omitted.
  if (policy.withCheckExpr !== null) return policy.withCheckExpr;
  return policy.command.toUpperCase() === "ALL" || policy.command.toUpperCase() === "UPDATE" ? policy.usingExpr : null;
}

function hasRestrictiveCover(
  policies: readonly { command: string; permissive: boolean; roles: readonly string[]; usingExpr: string | null; withCheckExpr: string | null }[],
  command: string,
  targetRoles: readonly string[],
  clause: "USING" | "WITH CHECK",
): boolean {
  const applicableCommands = command.toUpperCase() === "ALL"
    ? clause === "USING" ? ["SELECT", "UPDATE", "DELETE"] : ["INSERT", "UPDATE"]
    : [command.toUpperCase()];
  return applicableCommands.every((requiredCommand) => policies.some((other) => {
    if (other.permissive) return false;
    const otherCommand = other.command.toUpperCase();
    if (otherCommand !== "ALL" && otherCommand !== requiredCommand) return false;
    if (!rolesCover(other.roles, targetRoles)) return false;
    const expr = restrictiveExprFor(other, clause);
    return expr !== null && !isTrueExpr(expr);
  }));
}

const hasUserMetadata = (expr: string): boolean => /\buser_metadata\b/i.test(expr);
const hasNullableAuthUid = (expr: string): boolean =>
  /\bauth\.uid\s*\(\s*\)\s*(?:!=|<>)/i.test(expr) && !/\bauth\.uid\s*\(\s*\)\s+IS\s+NOT\s+NULL\b/i.test(expr);

interface TableState {
  schema: string;
  table: string;
  rlsEnabled: boolean;
  rlsForced: boolean;
  policies: {
    name: string;
    command: "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "ALL";
    permissive: boolean;
    roles: string[];
    explicitTo: boolean;
    usingExpr: string | null;
    withCheckExpr: string | null;
    file: string;
    line: number;
  }[];
  file: string;
}

export interface SqlAnalysisResult {
  rlsCoverage: RlsCoverageEntry[];
  views: ViewEntry[];
  functions: FunctionEntry[];
  grants: GrantEntry[];
  findings: InternalsFinding[];
}

export function analyzeSqlFiles(files: readonly SqlFileInput[], opts?: { exposedSchemas?: readonly string[] }): SqlAnalysisResult {
  const EXPOSED_SCHEMAS = new Set((opts?.exposedSchemas ?? ["public"]).map((s) => s.toLowerCase()));
  const tables = new Map<string, TableState>();
  const views = new Map<string, ViewEntry>();
  const functions = new Map<string, FunctionEntry>();
  const grants: GrantEntry[] = [];
  const findings: InternalsFinding[] = [];
  let seq = 0;

  const ensureTable = (rawName: string, file: string): TableState => {
    const { schema, name } = splitQualified(rawName);
    const key = `${schema}.${name}`;
    let t = tables.get(key);
    if (t === undefined) {
      t = { schema, table: name, rlsEnabled: false, rlsForced: false, policies: [], file };
      tables.set(key, t);
    }
    return t;
  };

  const addFinding = (f: Omit<InternalsFinding, "id">): void => {
    findings.push({ id: `sql.${++seq}.${f.code}`, ...f });
  };

  const IDENT_TOKEN = `(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)(?:\\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*))?`;

  for (const file of files) {
    const cleaned = stripCommentsPreserveLines(file.content);
    for (const { text, startOffset } of splitStatements(cleaned)) {
      const line = lineOf(cleaned, startOffset);

      // PL/pgSQL can create or change policies dynamically. Do not silently treat a DO/function
      // block as a complete static policy inventory when its body contains policy DDL.
      if (/^DO\b/i.test(text) && /\b(?:CREATE|ALTER|DROP)\s+POLICY\b/i.test(text)) {
        addFinding({
          category: "policy_logic",
          severity: "medium",
          code: "dynamic_policy_ddl",
          title: "Policy DDL inside a DO block is not evaluated by the static SQL analyzer",
          object: "(dynamic policy DDL)",
          detail: `The DO block in ${file.name}:${line} contains CREATE, ALTER, or DROP POLICY text. The analyzer does not execute PL/pgSQL or resolve dynamic SQL; use a deployed catalog snapshot to inspect the resulting policy state.`,
          file: file.name,
          line,
          remediation: "Capture the deployed pg_policies and pg_class catalog with LIVE_CATALOG_SQL; do not treat this repository-only result as complete.",
        });
        continue;
      }

      // CREATE TABLE
      const createTable = new RegExp(`^CREATE\\s+(?:TEMP(?:ORARY)?\\s+|UNLOGGED\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(${IDENT_TOKEN})\\b`, "i").exec(text);
      if (createTable !== null && !/^CREATE\s+TEMP/i.test(text)) {
        const t = ensureTable(createTable[1]!, file.name);
        t.file = file.name;
        continue;
      }

      // ALTER TABLE ... ENABLE/DISABLE/FORCE ROW LEVEL SECURITY
      const alterRls = new RegExp(`^ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:ONLY\\s+)?(${IDENT_TOKEN})\\s+(ENABLE|DISABLE|FORCE|NO\\s+FORCE)\\s+ROW\\s+LEVEL\\s+SECURITY\\b`, "i").exec(text);
      if (alterRls !== null) {
        const t = ensureTable(alterRls[1]!, file.name);
        const action = alterRls[2]!.toUpperCase().replace(/\s+/g, " ");
        if (action === "ENABLE") t.rlsEnabled = true;
        else if (action === "DISABLE") t.rlsEnabled = false;
        else if (action === "FORCE") t.rlsForced = true;
        else if (action === "NO FORCE") t.rlsForced = false;
        continue;
      }

      // DROP POLICY
      const dropPolicy = new RegExp(`^DROP\\s+POLICY\\s+(?:IF\\s+EXISTS\\s+)?(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_$]*))\\s+ON\\s+(${IDENT_TOKEN})`, "i").exec(text);
      if (dropPolicy !== null) {
        const policyName = (dropPolicy[1] ?? dropPolicy[2]!).toLowerCase();
        const t = ensureTable(dropPolicy[3]!, file.name);
        t.policies = t.policies.filter((p) => p.name.toLowerCase() !== policyName);
        continue;
      }

      // ALTER POLICY, including a role/USING/WITH CHECK change or a rename.
      const alterPolicy = new RegExp(
        `^ALTER\\s+POLICY\\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_$]*))\\s+ON\\s+(${IDENT_TOKEN})([\\s\\S]*)$`,
        "i",
      ).exec(text);
      if (alterPolicy !== null) {
        const policyName = (alterPolicy[1] ?? alterPolicy[2]!).toLowerCase();
        const t = ensureTable(alterPolicy[3]!, file.name);
        const existing = t.policies.find((p) => p.name.toLowerCase() === policyName);
        const tail = alterPolicy[4] ?? "";
        const rename = /\bRENAME\s+TO\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_$]*))/i.exec(tail);
        if (existing === undefined) {
          addFinding({
            category: "policy_logic",
            severity: "medium",
            code: "policy_alter_unresolved",
            title: "ALTER POLICY references a policy not defined in the supplied SQL inputs",
            object: `${t.schema}.${t.table} policy "${policyName}"`,
            detail: `The analyzer cannot reconstruct the final policy because ${file.name}:${line} alters a policy whose CREATE POLICY statement is outside the supplied files or hidden in dynamic SQL.`,
            file: file.name,
            line,
            remediation: "Include the migration that creates the policy or supply a deployed catalog snapshot.",
          });
        } else if (rename !== null) {
          existing.name = rename[1] ?? rename[2]!;
          existing.file = file.name;
          existing.line = line;
        } else {
          const toMatch = /\bTO\s+([A-Za-z0-9_.,\s"]+)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i.exec(tail);
          if (toMatch !== null) {
            existing.explicitTo = true;
            existing.roles = toMatch[1]!.split(",").map((r) => unquoteIdent(r));
          }
          const usingExpr = extractParenClause(tail, /\bUSING\b/i);
          const withCheckExpr = extractParenClause(tail, /\bWITH\s+CHECK\b/i);
          if (usingExpr !== null) existing.usingExpr = usingExpr;
          if (withCheckExpr !== null) existing.withCheckExpr = withCheckExpr;
          existing.file = file.name;
          existing.line = line;
        }
        continue;
      }

      // CREATE POLICY
      const createPolicy = new RegExp(
        `^CREATE\\s+POLICY\\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_$]*))\\s+ON\\s+(${IDENT_TOKEN})`,
        "i",
      ).exec(text);
      if (createPolicy !== null) {
        const policyName = createPolicy[1] ?? createPolicy[2]!;
        const t = ensureTable(createPolicy[3]!, file.name);
        const forMatch = /\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b/i.exec(text);
        const command = (forMatch?.[1]?.toUpperCase() ?? "ALL") as TableState["policies"][number]["command"];
        const permissive = !/\bAS\s+RESTRICTIVE\b/i.test(text);
        const toMatch = /\bTO\s+([A-Za-z0-9_.,\s"]+)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i.exec(text);
        const explicitTo = toMatch !== null;
        const roles = toMatch !== null ? toMatch[1]!.split(",").map((r) => unquoteIdent(r)) : ["public"];
        const usingExpr = extractParenClause(text, /\bUSING\b/i);
        const withCheckExpr = extractParenClause(text, /\bWITH\s+CHECK\b/i);
        t.policies.push({ name: policyName, command, permissive, roles, explicitTo, usingExpr, withCheckExpr, file: file.name, line });

        continue;
      }

      // CREATE VIEW
      const createView = new RegExp(`^CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:TEMP(?:ORARY)?\\s+)?VIEW\\s+(${IDENT_TOKEN})\\b`, "i").exec(text);
      if (createView !== null && !/^CREATE\s+(?:OR\s+REPLACE\s+)?TEMP/i.test(text)) {
        const { schema, name } = splitQualified(createView[1]!);
        const securityInvoker = /WITH\s*\([^)]*\bsecurity_invoker(?:\s*=\s*(?:true|on|1))?\s*(?:,|\))/i.test(text);
        views.set(`${schema}.${name}`, {
          schema,
          name,
          materialized: false,
          securityInvoker,
          revokedFromPublicApi: false,
          file: file.name,
          line,
        });
        continue;
      }

      // ALTER VIEW ... SET (security_invoker = true)
      const alterView = new RegExp(`^ALTER\\s+VIEW\\s+(?:IF\\s+EXISTS\\s+)?(${IDENT_TOKEN})\\s+SET\\s*\\(([^)]+)\\)`, "i").exec(text);
      if (alterView !== null) {
        const { schema, name } = splitQualified(alterView[1]!);
        const v = views.get(`${schema}.${name}`);
        if (v !== undefined && /\bsecurity_invoker(?:\s*=\s*(?:true|on|1))?(?:\s*,|\s*$)/i.test(alterView[2]!)) v.securityInvoker = true;
        continue;
      }

      // CREATE MATERIALIZED VIEW
      const createMatView = new RegExp(`^CREATE\\s+MATERIALIZED\\s+VIEW\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(${IDENT_TOKEN})\\b`, "i").exec(text);
      if (createMatView !== null) {
        const { schema, name } = splitQualified(createMatView[1]!);
        views.set(`${schema}.${name}`, {
          schema,
          name,
          materialized: true,
          securityInvoker: false,
          revokedFromPublicApi: false,
          file: file.name,
          line,
        });
        continue;
      }

      // CREATE FUNCTION
      const createFn = new RegExp(`^CREATE\\s+(?:OR\\s+REPLACE\\s+)?FUNCTION\\s+(${IDENT_TOKEN})\\s*\\(`, "i").exec(text);
      if (createFn !== null) {
        if (/\bEXECUTE\b/i.test(text) && /\b(?:CREATE|ALTER|DROP)\s+POLICY\b/i.test(text)) {
          addFinding({
            category: "policy_logic",
            severity: "medium",
            code: "dynamic_policy_ddl",
            title: "Dynamic policy DDL inside a function is not evaluated by the static SQL analyzer",
            object: createFn[1]!,
            detail: `The function in ${file.name}:${line} combines EXECUTE with policy DDL text. The analyzer does not execute PL/pgSQL or resolve dynamic SQL; use a deployed catalog snapshot to inspect the resulting policy state.`,
            file: file.name,
            line,
            remediation: "Capture the deployed pg_policies and pg_class catalog with LIVE_CATALOG_SQL; do not treat this repository-only result as complete.",
          });
        }
        const { schema, name } = splitQualified(createFn[1]!);
        const securityDefiner = /\bSECURITY\s+DEFINER\b/i.test(text);
        const spMatch = /\bSET\s+search_path\s*(?:=|TO)\s*([^;\n]+?)(?=\s+(?:AS|SECURITY|LANGUAGE|IMMUTABLE|STABLE|VOLATILE|PARALLEL|COST|ROWS)\b|\s*$)/i.exec(text);
        const searchPath = spMatch?.[1]?.trim();
        // Ignore function body text when reading declaration attributes. PostgreSQL defaults functions to VOLATILE.
        const declaration = text.replace(/(\$[A-Za-z_0-9]*\$)[\s\S]*?\1/g, " ").replace(/'(?:''|[^'])*'/g, " ");
        const volatilityMatch = /\b(IMMUTABLE|STABLE|VOLATILE)\b/i.exec(declaration);
        const volatility = (volatilityMatch?.[1]?.toUpperCase() ?? "VOLATILE") as FunctionEntry["volatility"];
        const returnsRows = /\bRETURNS\s+(?:SETOF\b|TABLE\s*\()/i.test(declaration);
        const functionKey = `${schema}.${name}`;
        const previous = functions.get(functionKey);
        functions.set(functionKey, {
          schema,
          name,
          volatility: previous?.volatility === undefined ? volatility : previous.volatility === volatility ? volatility : "VOLATILE",
          returnsRows: previous === undefined ? returnsRows : previous.returnsRows === true && returnsRows,
          securityDefiner: securityDefiner || previous?.securityDefiner === true,
          searchPathPinned: searchPath !== undefined && searchPath !== "" || previous?.searchPathPinned === true,
          ...(searchPath !== undefined ? { searchPath } : previous?.searchPath !== undefined ? { searchPath: previous.searchPath } : {}),
          grantedTo: previous?.grantedTo ?? [],
          revokedFrom: previous?.revokedFrom ?? [],
          file: file.name,
          line,
        });
        continue;
      }

      // GRANT
      const grantMatch = new RegExp(
        `^GRANT\\s+(.+?)\\s+ON\\s+(?:(TABLE|SEQUENCE|FUNCTION|SCHEMA)\\s+)?(${IDENT_TOKEN}(?:\\s*\\([^)]*\\))?)\\s+TO\\s+(.+)$`,
        "i",
      ).exec(text);
      if (grantMatch !== null) {
        const privileges = grantMatch[1]!.split(",").map((p) => p.trim().toUpperCase());
        const kindWord = (grantMatch[2] ?? "TABLE").toLowerCase() as GrantEntry["objectKind"];
        const objRaw = grantMatch[3]!.replace(/\([^)]*\)/, "").trim();
        const { schema, name } = splitQualified(objRaw);
        const object = `${schema}.${name}`;
        const grantees = grantMatch[4]!.split(",").map((g) => unquoteIdent(g.replace(/\s+WITH\s+GRANT\s+OPTION/i, "")));
        for (const grantee of grantees) {
          grants.push({ objectKind: kindWord, object, privileges, grantee, file: file.name, line });
          if (kindWord === "function") {
            const fn = functions.get(object);
            if (fn !== undefined && !fn.grantedTo.includes(grantee)) fn.grantedTo.push(grantee);
          }
          if (["anon", "authenticated", "public"].includes(grantee)) {
            const overlyBroad = privileges.includes("ALL") || privileges.includes("ALL PRIVILEGES") || privileges.includes("TRUNCATE") || privileges.includes("REFERENCES");
            if (overlyBroad) {
              addFinding({
                category: "grant_hygiene",
                severity: grantee === "anon" || grantee === "public" ? "high" : "medium",
                code: "overbroad_grant",
                title: `Overbroad GRANT (${privileges.join(", ")}) to ${grantee}`,
                object,
                detail: `${grantee} receives ${privileges.join(", ")} on ${kindWord} ${object}.`,
                file: file.name,
                line,
                remediation: "Grant only the minimal privileges required (e.g., SELECT) and rely on RLS for row authorization.",
              });
            }
          }
        }
        continue;
      }

      // ALTER DEFAULT PRIVILEGES ... GRANT ...
      const defaultPriv = /^ALTER\s+DEFAULT\s+PRIVILEGES\b.+\bGRANT\s+(.+?)\s+ON\s+(TABLES|SEQUENCES|FUNCTIONS)\s+TO\s+(.+)$/i.exec(text);
      if (defaultPriv !== null) {
        const privileges = defaultPriv[1]!.split(",").map((p) => p.trim().toUpperCase());
        const onWhat = defaultPriv[2]!.toLowerCase();
        const grantees = defaultPriv[3]!.split(",").map((g) => unquoteIdent(g));
        for (const grantee of grantees) {
          grants.push({ objectKind: "default", object: `default:${onWhat}`, privileges, grantee, file: file.name, line });
          if (["anon", "public"].includes(grantee)) {
            addFinding({
              category: "grant_hygiene",
              severity: "high",
              code: "default_privileges_anon",
              title: `Default privileges grant ${privileges.join(", ")} on future ${onWhat} to ${grantee}`,
              object: `default:${onWhat}`,
              detail: `New ${onWhat} created later automatically grant ${privileges.join(", ")} to ${grantee}.`,
              file: file.name,
              line,
              remediation: "Revoke default privileges from anon/public and grant access explicitly per object.",
            });
          }
        }
        continue;
      }

      // ALTER FUNCTION ... SET search_path = ...
      const alterFn = new RegExp(`^ALTER\\s+FUNCTION\\s+(${IDENT_TOKEN})\\s*\\([^)]*\\)\\s+SET\\s+search_path\\s*(?:=|TO)\\s*([^;\\n]+)`, "i").exec(text);
      if (alterFn !== null) {
        const { schema, name } = splitQualified(alterFn[1]!);
        const fn = functions.get(`${schema}.${name}`);
        if (fn !== undefined) {
          fn.searchPathPinned = true;
          fn.searchPath = alterFn[2]!.trim();
        }
        continue;
      }

      // GRANT ... ON ALL TABLES IN SCHEMA ...
      const grantAll = /^GRANT\s+(.+?)\s+ON\s+ALL\s+(TABLES|SEQUENCES|FUNCTIONS)\s+IN\s+SCHEMA\s+([A-Za-z_][A-Za-z0-9_$]*)\s+TO\s+(.+)$/i.exec(text);
      if (grantAll !== null) {
        const privileges = grantAll[1]!.split(",").map((p) => p.trim().toUpperCase());
        const onWhat = grantAll[2]!.toLowerCase();
        const schema = unquoteIdent(grantAll[3]!);
        const grantees = grantAll[4]!.split(",").map((g) => unquoteIdent(g));
        for (const grantee of grantees) {
          grants.push({ objectKind: "schema", object: `${schema}.* (${onWhat})`, privileges, grantee, file: file.name, line });
          if (["anon", "public"].includes(grantee) && (privileges.includes("ALL") || privileges.includes("ALL PRIVILEGES") || privileges.includes("TRUNCATE"))) {
            addFinding({
              category: "grant_hygiene",
              severity: "high",
              code: "overbroad_grant",
              title: `Overbroad GRANT (${privileges.join(", ")}) on ALL ${onWhat} in schema ${schema} to ${grantee}`,
              object: `${schema}.*`,
              detail: `${grantee} receives ${privileges.join(", ")} on all ${onWhat} in schema ${schema}.`,
              file: file.name,
              line,
              remediation: "Revoke broad grants from anon/public and grant access explicitly per object.",
            });
          }
        }
        continue;
      }

      // REVOKE
      const revokeMatch = new RegExp(`^REVOKE\\s+(.+?)\\s+ON\\s+(?:(TABLE|FUNCTION)\\s+)?(${IDENT_TOKEN}(?:\\s*\\([^)]*\\))?)\\s+FROM\\s+(.+)$`, "i").exec(text);
      if (revokeMatch !== null) {
        const privs = revokeMatch[1]!.split(",").map((p) => p.trim().toUpperCase());
        const kindWord = (revokeMatch[2] ?? "TABLE").toLowerCase();
        const objRaw = revokeMatch[3]!.replace(/\([^)]*\)/, "").trim();
        const { schema, name } = splitQualified(objRaw);
        const key = `${schema}.${name}`;
        const targets = revokeMatch[4]!.split(",").map((r) => unquoteIdent(r));
        if (kindWord === "function") {
          const fn = functions.get(key);
          if (fn !== undefined && (privs.includes("EXECUTE") || privs.includes("ALL") || privs.includes("ALL PRIVILEGES"))) {
            for (const r of targets) if (!fn.revokedFrom.includes(r)) fn.revokedFrom.push(r);
          }
        } else {
          const v = views.get(key);
          const revokesRead = privs.includes("ALL") || privs.includes("ALL PRIVILEGES") || privs.includes("SELECT");
          if (v !== undefined && revokesRead && (targets.includes("anon") || targets.includes("public"))) v.revokedFromPublicApi = true;
        }
      }
    }
  }

  // Evaluate unconditional predicates only after every file has been parsed. A matching
  // RESTRICTIVE policy may appear later in the migration order, so evaluating inline
  // would create order-dependent false positives.
  for (const t of tables.values()) {
    for (const policy of t.policies) {
      const object = `${t.schema}.${t.table} policy "${policy.name}"`;
      if (policy.roles.includes("public")) {
        addFinding({
          category: "policy_logic",
          severity: "medium",
          code: "policy_to_public",
          title: "RLS policy applies TO public (includes unauthenticated anon role)",
          object,
          detail: policy.explicitTo
            ? `Policy "${policy.name}" explicitly targets TO public.`
            : `Policy "${policy.name}" omits TO <role>, so PostgreSQL defaults it to TO public.`,
          file: policy.file,
          line: policy.line,
          remediation: "Scope the policy explicitly with TO authenticated unless anonymous access is intentional.",
        });
      }
      const effectiveWithCheck = restrictiveExprFor(policy, "WITH CHECK");
      if ((policy.command === "UPDATE" || policy.command === "INSERT" || policy.command === "ALL") && effectiveWithCheck === null) {
        addFinding({
          category: "policy_logic",
          severity: policy.command === "INSERT" ? "high" : "medium",
          code: "policy_missing_with_check",
          title: `RLS ${policy.command} policy lacks WITH CHECK clause`,
          object,
          detail: `Policy "${policy.name}" for ${policy.command} has no effective WITH CHECK expression to validate newly written rows.`,
          file: policy.file,
          line: policy.line,
          remediation: "Add an explicit WITH CHECK (...) clause matching ownership/tenant constraints.",
        });
      }
      for (const [label, expr] of [["USING", policy.usingExpr], ["WITH CHECK", policy.withCheckExpr]] as const) {
        if (expr === null) continue;
        if (hasUserMetadata(expr)) {
          addFinding({
            category: "policy_logic",
            severity: "critical",
            code: "policy_user_metadata",
            title: "RLS policy trusts user-editable user_metadata claim",
            object,
            detail: `${label} references user_metadata, which authenticated users can modify on themselves.`,
            file: policy.file,
            line: policy.line,
            remediation: "Use app_metadata or a server-managed roles table instead of user_metadata.",
          });
        }
        if (hasNullableAuthUid(expr)) {
          addFinding({
            category: "policy_logic",
            severity: "medium",
            code: "policy_nullable_auth_uid",
            title: "RLS policy compares auth.uid() with inequality without NULL guard",
            object,
            detail: `${label} uses auth.uid() != / <> without checking auth.uid() IS NOT NULL.`,
            file: policy.file,
            line: policy.line,
            remediation: "Guard with auth.uid() IS NOT NULL or use IS DISTINCT FROM / equality checks.",
          });
        }
      }
      if (!policy.permissive) continue;
      for (const [label, expr] of [["USING", restrictiveExprFor(policy, "USING")], ["WITH CHECK", restrictiveExprFor(policy, "WITH CHECK")]] as const) {
        if (expr === null || !isTrueExpr(expr)) continue;
        const mitigated = hasRestrictiveCover(t.policies, policy.command, policy.roles, label);
        addFinding({
          category: "policy_logic",
          severity: mitigated ? "low" : "high",
          code: label === "USING" ? "policy_always_true" : "policy_always_true_check",
          title: mitigated
            ? `RLS policy ${label} clause is true (mitigated by RESTRICTIVE policy)`
            : `RLS policy ${label} clause is unconditionally true`,
          object,
          detail: mitigated
            ? `${label} (${expr}) is ANDed with a non-trivial RESTRICTIVE ${label} predicate that covers the same command and targeted roles on ${t.schema}.${t.table}.`
            : `${label} (${expr}) allows unrestricted ${label === "USING" ? "row visibility" : "new-row validation"} for targeted roles (${policy.roles.join(", ")}).`,
          file: policy.file,
          line: policy.line,
          remediation: mitigated
            ? `Confirm the RESTRICTIVE ${label} predicate enforces ownership/tenant isolation.`
            : label === "USING"
              ? "Replace the unconditional predicate with an auth.uid() or tenant ownership check."
              : "Replace the unconditional check with an auth.uid() or tenant ownership predicate.",
        });
      }
    }
  }

  // Synthesize RLS coverage findings.
  const rlsCoverage: RlsCoverageEntry[] = [];
  for (const t of tables.values()) {
    const ops = { select: false, insert: false, update: false, delete: false };
    for (const p of t.policies) {
      if (p.command === "ALL") ops.select = ops.insert = ops.update = ops.delete = true;
      else if (p.command === "SELECT") ops.select = true;
      else if (p.command === "INSERT") ops.insert = true;
      else if (p.command === "UPDATE") ops.update = true;
      else if (p.command === "DELETE") ops.delete = true;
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
      rlsForced: t.rlsForced,
      operations: ops,
      missingOperations,
      policyCount: t.policies.length,
      file: t.file,
    });

    if (EXPOSED_SCHEMAS.has(t.schema) && !t.rlsEnabled) {
      addFinding({
        category: "rls_coverage",
        severity: t.policies.length > 0 ? "critical" : "high",
        code: t.policies.length > 0 ? "0007" : "0013",
        title: t.policies.length > 0 ? "Policies exist but RLS is disabled" : "RLS is disabled on exposed table",
        object: `${t.schema}.${t.table}`,
        detail: t.policies.length > 0
          ? `${t.policies.length} RLS policy(s) are defined on ${t.schema}.${t.table}, but ENABLE ROW LEVEL SECURITY was not found.`
          : `No ENABLE ROW LEVEL SECURITY statement was found for ${t.schema}.${t.table}.`,
        file: t.file,
        remediation: `ALTER TABLE ${t.schema}.${t.table} ENABLE ROW LEVEL SECURITY;`,
      });
    } else if (EXPOSED_SCHEMAS.has(t.schema) && t.rlsEnabled && missingOperations.length > 0) {
      addFinding({
        category: "rls_coverage",
        severity: "low",
        code: "rls_missing_operations",
        title: "RLS table has no policy for one or more operations",
        object: `${t.schema}.${t.table}`,
        detail: `Missing policies for: ${missingOperations.join(", ")}. (Denied by default when RLS is enabled.)`,
        file: t.file,
        remediation: "Confirm whether those operations are intentionally blocked, or add explicit per-operation policies.",
      });
    }
  }

  // Synthesize view bypass findings.
  for (const v of views.values()) {
    if (!EXPOSED_SCHEMAS.has(v.schema)) continue;
    if (v.materialized && !v.revokedFromPublicApi) {
      addFinding({
        category: "view_bypass",
        severity: "high",
        code: "0016",
        title: "Materialized view in exposed schema ignores RLS",
        object: `${v.schema}.${v.name}`,
        detail: `Materialized view ${v.schema}.${v.name} does not enforce RLS and was not revoked from anon/public.`,
        ...(v.file !== undefined ? { file: v.file } : {}),
        ...(v.line !== undefined ? { line: v.line } : {}),
        remediation: `REVOKE ALL ON ${v.schema}.${v.name} FROM anon, authenticated;`,
      });
    } else if (!v.materialized && !v.securityInvoker && !v.revokedFromPublicApi) {
      addFinding({
        category: "view_bypass",
        severity: "high",
        code: "0010",
        title: "View missing security_invoker=true can bypass RLS",
        object: `${v.schema}.${v.name}`,
        detail: `View ${v.schema}.${v.name} runs with the view creator's privileges unless security_invoker = true is set.`,
        ...(v.file !== undefined ? { file: v.file } : {}),
        ...(v.line !== undefined ? { line: v.line } : {}),
        remediation: `ALTER VIEW ${v.schema}.${v.name} SET (security_invoker = true);`,
      });
    }
  }

  // Synthesize SECURITY DEFINER function findings.
  for (const fn of functions.values()) {
    if (!fn.securityDefiner) continue;
    const exposed = EXPOSED_SCHEMAS.has(fn.schema) && !fn.revokedFrom.includes("public") && !fn.revokedFrom.includes("anon");
    if (!fn.searchPathPinned) {
      addFinding({
        category: "definer_function",
        severity: exposed ? "high" : "medium",
        code: "0011",
        title: "SECURITY DEFINER function lacks pinned search_path",
        object: `${fn.schema}.${fn.name}`,
        detail: `${fn.schema}.${fn.name} is SECURITY DEFINER without SET search_path = '' (or explicit schema).`,
        ...(fn.file !== undefined ? { file: fn.file } : {}),
        ...(fn.line !== undefined ? { line: fn.line } : {}),
        remediation: `Add SET search_path = '' (or explicit safe schema) to ${fn.schema}.${fn.name}.`,
      });
    } else if (exposed) {
      addFinding({
        category: "definer_function",
        severity: "medium",
        code: "definer_function_exposed",
        title: "SECURITY DEFINER function may be callable via RPC",
        object: `${fn.schema}.${fn.name}`,
        detail: `${fn.schema}.${fn.name} uses SECURITY DEFINER with search_path=${fn.searchPath}, and no REVOKE from anon/public was seen.`,
        ...(fn.file !== undefined ? { file: fn.file } : {}),
        ...(fn.line !== undefined ? { line: fn.line } : {}),
        remediation: `Verify authorization inside ${fn.schema}.${fn.name} or REVOKE EXECUTE FROM anon, public.`,
      });
    }
  }

  return {
    rlsCoverage,
    views: [...views.values()],
    functions: [...functions.values()],
    grants,
    findings,
  };
}
