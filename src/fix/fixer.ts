import type { AuditReport, ReportFinding } from "../report/types.js";
import { VERSION } from "../version.js";
import type { FixPatch, FixPlan } from "./types.js";

// Config fixer + Patch PR builder: produces minimal SQL/config fixes and one regression test per finding.

const safeSqlIdent = (raw: string): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_.]/g, "").trim();
  return cleaned === "" ? "public.target_table" : cleaned;
};

function stripProjectPrefix(obj: string): string {
  const m = /^[a-z]{20}\.([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)$/.exec(obj);
  return m !== null ? m[1]! : obj;
}

function buildPatchForFinding(f: ReportFinding): FixPatch {
  const base = {
    findingId: f.id,
    phase: f.phase,
    severity: f.severity,
    cwe: f.cwe,
    object: f.object,
    title: f.title,
  };

  if (f.phase === "secrets" || f.cwe === "CWE-798") {
    return {
      ...base,
      kind: "rotation_checklist",
      patch: [
        `# Credential Rotation Checklist (${f.id})`,
        `1. Revoke/rotate the exposed credential at its provider immediately (${f.object}).`,
        `2. Replace hardcoded references with environment variables / secret manager bindings.`,
        `3. Purge the credential from git history if committed (e.g., git filter-repo).`,
        `4. Verify old credential returns 401/403 and re-run \`stranger-test secrets\`.`,
      ].join("\n"),
      regressionTest: `// Regression check for ${f.id}: confirm secret scan reports zero matches for this location\nassert.equal(secretsReport.summary.stillPresentSecrets, 0);`,
    };
  }

  if (f.phase === "internals" && /security_invoker|0010/i.test(f.title)) {
    const view = safeSqlIdent(f.object);
    return {
      ...base,
      kind: "sql",
      patch: `-- Fix for ${f.id}: enforce caller RLS on view ${view}\nALTER VIEW ${view} SET (security_invoker = true);`,
      regressionTest: `// Regression test for ${f.id}: confirm reloptions contains security_invoker=true on ${view}`,
    };
  }

  if (f.phase === "internals" && /materialized view|0016/i.test(f.title)) {
    const mv = safeSqlIdent(f.object);
    return {
      ...base,
      kind: "sql",
      patch: `-- Fix for ${f.id}: remove public API access from materialized view ${mv}\nREVOKE ALL ON TABLE ${mv} FROM anon, authenticated;`,
      regressionTest: `// Regression test for ${f.id}: anonymous SELECT on ${mv} must fail with SQLSTATE 42501`,
    };
  }

  if (f.phase === "internals" && /SECURITY DEFINER|0011/i.test(f.title)) {
    const fn = safeSqlIdent(f.object);
    return {
      ...base,
      kind: "sql",
      patch: [
        `-- Fix for ${f.id}: pin search_path and restrict execution on ${fn}`,
        `-- Note: replace () with the function's parameter types if overloaded or parameterized`,
        `ALTER FUNCTION ${fn}() SET search_path = '';`,
        `REVOKE EXECUTE ON FUNCTION ${fn}() FROM anon, public;`,
      ].join("\n"),
      regressionTest: `// Regression test for ${f.id}: confirm proconfig includes search_path="" and anon lacks EXECUTE on ${fn}`,
    };
  }

  if (f.phase === "anon" || (f.phase === "internals" && /RLS|0013|0007/i.test(f.title))) {
    const rawTable = f.object.split(/\s+policy\s+/i)[0] ?? f.object;
    const table = safeSqlIdent(stripProjectPrefix(rawTable));
    const policyName = f.object.match(/\bpolicy\s+"([^"]+)"/i)?.[1];
    const dropLine = policyName !== undefined ? `DROP POLICY IF EXISTS "${policyName.replace(/"/g, '""')}" ON ${table};\n` : "";
    return {
      ...base,
      kind: "sql",
      patch: [
        `-- Fix for ${f.id}: enable RLS and restrict access on ${table}`,
        `-- Note: adjust auth.uid() = user_id if this table uses owner_id / org_id / tenant_id`,
        `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;`,
        `REVOKE ALL ON TABLE ${table} FROM anon;`,
        `${dropLine}CREATE POLICY "${table.replace(/\./g, "_")}_owner_select"`,
        `  ON ${table} FOR SELECT TO authenticated`,
        `  USING (auth.uid() = user_id);`,
        `CREATE POLICY "${table.replace(/\./g, "_")}_owner_update"`,
        `  ON ${table} FOR UPDATE TO authenticated`,
        `  USING (auth.uid() = user_id)`,
        `  WITH CHECK (auth.uid() = user_id);`,
      ].join("\n"),
      regressionTest: `// Regression test for ${f.id}: anonymous read on ${table} must be denied (42501 or empty under RLS)\n-- Verify in SQL: SET ROLE anon; SELECT * FROM ${table} LIMIT 1; -- expect permission denied or 0 rows`,
    };
  }

  if (f.phase === "storage") {
    const bucket = f.object.split("/")[0]?.replace(/[^A-Za-z0-9._-]/g, "") || "private_bucket";
    return {
      ...base,
      kind: "sql",
      patch: [
        `-- Fix for ${f.id}: lock down storage bucket "${bucket}" with folder ownership`,
        `UPDATE storage.buckets SET public = false WHERE id = '${bucket}';`,
        `-- Remove any existing broad SELECT/INSERT policies on "${bucket}" first so permissive policies do not OR together`,
        `DROP POLICY IF EXISTS "${bucket}_owner_select" ON storage.objects;`,
        `DROP POLICY IF EXISTS "${bucket}_owner_insert" ON storage.objects;`,
        `CREATE POLICY "${bucket}_owner_select" ON storage.objects FOR SELECT TO authenticated`,
        `  USING (bucket_id = '${bucket}' AND (storage.foldername(name))[1] = auth.uid()::text);`,
        `CREATE POLICY "${bucket}_owner_insert" ON storage.objects FOR INSERT TO authenticated`,
        `  WITH CHECK (bucket_id = '${bucket}' AND (storage.foldername(name))[1] = auth.uid()::text);`,
      ].join("\n"),
      regressionTest: `// Regression test for ${f.id}: unauthenticated GET on ${bucket} private object must return 400/401/403/404`,
    };
  }

  return {
    ...base,
    kind: "config_guidance",
    patch: `-- Guidance for ${f.id} (${f.cwe}): ${f.remediation ?? f.impact}`,
    regressionTest: `// Regression test for ${f.id}: re-run audit and verify finding ${f.cwe} on ${f.object} is no longer reported`,
  };
}

export function buildFixPlan(report: AuditReport, nowMs: number = Date.now()): FixPlan {
  const patches = report.findings.map(buildPatchForFinding);
  const sqlBlocks = patches.filter((p) => p.kind === "sql").map((p) => p.patch);
  const combinedMigrationSql = sqlBlocks.length > 0 ? `${sqlBlocks.join("\n\n")}\n` : "-- No automated SQL patches generated.\n";

  const mdLines = [
    `# Security Remediation PR — Stranger Test`,
    ``,
    `Generated: ${new Date(nowMs).toISOString()} · Findings addressed: **${patches.length}**`,
    ``,
    `## Summary`,
    ``,
    `| ID | Severity | CWE | Object | Fix Type |`,
    `|---|---|---|---|---|`,
    ...patches.map((p) => `| ${p.findingId} | ${p.severity.toUpperCase()} | ${p.cwe} | \`${p.object}\` | ${p.kind} |`),
    ``,
    `## Patches & Regression Tests`,
    ``,
  ];
  for (const p of patches) {
    mdLines.push(`### ${p.findingId} — ${p.title}`);
    mdLines.push(p.kind === "sql" ? "```sql" : "```md");
    mdLines.push(p.patch);
    mdLines.push("```");
    mdLines.push(`**Regression test:**`);
    mdLines.push("```ts");
    mdLines.push(p.regressionTest);
    mdLines.push("```");
    mdLines.push(``);
  }

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(nowMs).toISOString(),
    patches,
    combinedMigrationSql,
    prMarkdown: `${mdLines.join("\n")}\n`,
  };
}
