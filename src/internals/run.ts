import type { AnonReport } from "../anon/types.js";
import { RedactionError } from "../errors.js";
import type { Redactor } from "../redact.js";
import { VERSION } from "../version.js";
import { parseAdvisorOutput } from "./advisor.js";
import { analyzeLiveCatalog, type LiveCatalogSnapshot } from "./catalog.js";
import { auditSecretKeyPaths } from "./secret-paths.js";
import { analyzeSqlFiles } from "./sql.js";
import type {
  AnonCrossRef,
  InternalsCategory,
  InternalsFinding,
  InternalsReport,
  InternalsSeverity,
  RlsCoverageEntry,
  SourceFileInput,
  SqlFileInput,
} from "./types.js";

export interface InternalsOptions {
  redactor: Redactor;
  advisorOutput?: unknown;
  sqlFiles?: readonly SqlFileInput[];
  serverFiles?: readonly SourceFileInput[];
  anonReport?: AnonReport;
  exposedSchemas?: readonly string[];
  liveCatalog?: LiveCatalogSnapshot;
  now?: () => number;
}

function crossReferenceAnon(anonReport: AnonReport | undefined, coverage: readonly RlsCoverageEntry[]): AnonCrossRef[] {
  if (anonReport === undefined) return [];
  const byTable = new Map<string, RlsCoverageEntry>();
  for (const c of coverage) byTable.set(`${c.schema}.${c.table}`, c);
  const out: AnonCrossRef[] = [];
  for (const p of anonReport.projects) {
    for (const r of p.results) {
      if (r.kind !== "table") continue;
      if (r.outcome !== "empty" && r.verdict !== "READABLE") continue;
      const schema = r.schema ?? "public";
      const cov = byTable.get(`${schema}.${r.name}`);
      if (cov === undefined) {
        out.push({
          schema,
          table: r.name,
          anonVerdict: r.verdict,
          anonOutcome: r.outcome,
          rlsEnabled: "unknown",
          hasSelectPolicy: "unknown",
          explanation: "Table was not found in the provided SQL migrations; RLS state could not be confirmed offline.",
        });
        continue;
      }
      let explanation: string;
      if (r.outcome === "empty") {
        explanation = cov.rlsEnabled
          ? cov.operations.select
            ? "200 [] likely means RLS SELECT policy blocked anonymous rows (verify policy predicate)."
            : "200 [] is explained by RLS enabled with NO SELECT policy (default deny)."
          : "RLS is DISABLED in SQL — 200 [] means the table is currently empty, NOT protected!";
      } else {
        explanation = cov.rlsEnabled
          ? "Table is READABLE anonymously despite RLS being enabled — check for overly permissive SELECT policies."
          : "Table is READABLE anonymously because RLS is DISABLED.";
      }
      out.push({
        schema,
        table: r.name,
        anonVerdict: r.verdict,
        anonOutcome: r.outcome,
        rlsEnabled: cov.rlsEnabled,
        hasSelectPolicy: cov.operations.select,
        explanation,
      });
    }
  }
  return out;
}

function sanitizeInternalsReport(report: InternalsReport, redactor: Redactor): InternalsReport {
  const walk = (v: unknown, depth: number): unknown => {
    if (depth > 20) throw new RedactionError("the internals report nests too deeply");
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1)]));
    }
    return v;
  };
  const clean = walk(report, 0) as InternalsReport;
  const text = JSON.stringify(clean);
  if (JSON.stringify(walk(clean, 0)) !== text) {
    throw new RedactionError("the internals report is not stable under redaction; nothing was written");
  }
  return clean;
}

export function runInternals(opts: InternalsOptions): InternalsReport {
  const now = opts.now ?? Date.now;
  const startedAt = now();
  const findings: InternalsFinding[] = [];
  const notTested: string[] = [];

  let advisorLints = 0;
  if (opts.advisorOutput !== undefined) {
    const adv = parseAdvisorOutput(opts.advisorOutput);
    advisorLints = adv.lintCount;
    findings.push(...adv.findings);
  } else {
    notTested.push("Supabase Security Advisor JSON was not supplied; advisor lints (0007/0010/0013) were not ingested.");
  }

  const sqlFiles = opts.sqlFiles ?? [];
  const sql = sqlFiles.length > 0 ? analyzeSqlFiles(sqlFiles, { exposedSchemas: opts.exposedSchemas ?? ["public"] }) : { rlsCoverage: [], views: [], functions: [], grants: [], findings: [] };
  if (sqlFiles.length > 0) findings.push(...sql.findings);
  else notTested.push("No SQL migration or schema dump files were supplied; RLS/view/function/grant analysis was skipped.");

  let effectiveRls = sql.rlsCoverage;
  let effectiveViews = sql.views;
  let effectiveFunctions = sql.functions;
  let effectiveGrants = sql.grants;
  if (opts.liveCatalog !== undefined) {
    const cat = analyzeLiveCatalog(opts.liveCatalog, opts.exposedSchemas ?? ["public"]);
    findings.push(...cat.findings);
    effectiveRls = [...effectiveRls, ...cat.rlsCoverage];
    effectiveViews = [...effectiveViews, ...cat.views];
    effectiveFunctions = [...effectiveFunctions, ...cat.functions];
    effectiveGrants = [...effectiveGrants, ...cat.grants];
    notTested.push(...cat.notTested);
    if (opts.liveCatalog.capturedAt === undefined || opts.liveCatalog.database === undefined || opts.liveCatalog.serverVersion === undefined) {
      notTested.push("The supplied live catalog snapshot lacks one or more capture metadata fields (capturedAt, database, serverVersion); its source and freshness cannot be checked from the file.");
    }
    if (opts.liveCatalog.transactionReadOnly !== true) {
      notTested.push("The supplied catalog snapshot does not confirm transaction_read_only=on. The catalog SQL is read-only, but the snapshot does not record a verified read-only transaction setting.");
    }
    notTested.push("The live catalog is an operator-supplied point-in-time snapshot. Its database metadata is recorded, but the tool does not independently verify that the connection targeted the intended Supabase project.");
  } else {
    notTested.push("No live pg_* catalog snapshot (--catalog) supplied; deployed DB drift vs repo SQL is unverified.");
  }

  const serverFiles = opts.serverFiles ?? [];
  const secrets = serverFiles.length > 0 ? auditSecretKeyPaths(serverFiles) : { entries: [], findings: [] };
  if (serverFiles.length > 0) findings.push(...secrets.findings);
  else notTested.push("No server or Edge Function source files were supplied; service_role path audit was skipped.");

  const anonCrossRef = crossReferenceAnon(opts.anonReport, effectiveRls);

  const bySeverity: Record<InternalsSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byCategory: Record<InternalsCategory, number> = {
    advisor: 0,
    rls_coverage: 0,
    policy_logic: 0,
    view_bypass: 0,
    definer_function: 0,
    grant_hygiene: 0,
    secret_key_path: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity]++;
    byCategory[f.category]++;
  }

  const report: InternalsReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    inputs: {
      advisorLints,
      sqlFiles: sqlFiles.length,
      serverFiles: serverFiles.length,
      anonReportProvided: opts.anonReport !== undefined,
      liveCatalogProvided: opts.liveCatalog !== undefined,
    },
    ...(opts.liveCatalog !== undefined ? {
      catalogSnapshot: {
        ...(opts.liveCatalog.capturedAt !== undefined ? { capturedAt: opts.liveCatalog.capturedAt } : {}),
        ...(opts.liveCatalog.database !== undefined ? { database: opts.liveCatalog.database } : {}),
        ...(opts.liveCatalog.serverVersion !== undefined ? { serverVersion: opts.liveCatalog.serverVersion } : {}),
        ...(opts.liveCatalog.transactionReadOnly !== undefined ? { transactionReadOnly: opts.liveCatalog.transactionReadOnly } : {}),
        targetIndependentlyVerified: false as const,
      },
    } : {}),
    summary: {
      totalFindings: findings.length,
      bySeverity,
      byCategory,
      tablesScanned: effectiveRls.length,
      tablesWithoutRls: effectiveRls.filter((t) => !t.rlsEnabled).length,
      tablesMissingPolicies: effectiveRls.filter((t) => t.rlsEnabled && t.missingOperations.length > 0).length,
      viewsMissingSecurityInvoker: effectiveViews.filter((v) => !v.materialized && !v.securityInvoker && !v.revokedFromPublicApi && v.dataApiSelectable !== false).length,
      exposedMaterializedViews: effectiveViews.filter((v) => v.materialized && !v.revokedFromPublicApi).length,
      definerFunctionsUnpinned: effectiveFunctions.filter((f) => f.securityDefiner && !f.searchPathPinned).length,
      uncheckedSecretKeyPaths: secrets.entries.filter((e) => !e.hasAuthzCheck || e.kind === "sb_secret_literal").length,
    },
    rlsCoverage: effectiveRls,
    views: effectiveViews,
    functions: effectiveFunctions,
    grants: effectiveGrants,
    secretKeyPaths: secrets.entries,
    anonCrossRef,
    findings,
    notTested,
  };

  return sanitizeInternalsReport(report, opts.redactor);
}

export function summarizeInternals(r: InternalsReport): string {
  const lines = [
    `internals         ${r.summary.totalFindings} finding(s): critical:${r.summary.bySeverity.critical} high:${r.summary.bySeverity.high} medium:${r.summary.bySeverity.medium} low:${r.summary.bySeverity.low}`,
    `inputs            advisor:${r.inputs.advisorLints} sql:${r.inputs.sqlFiles} server:${r.inputs.serverFiles} live_catalog:${r.inputs.liveCatalogProvided === true ? "yes" : "no"}`,
    `coverage          tables:${r.summary.tablesScanned} (rls off:${r.summary.tablesWithoutRls}, missing ops:${r.summary.tablesMissingPolicies}) views_no_invoker:${r.summary.viewsMissingSecurityInvoker} matviews:${r.summary.exposedMaterializedViews} definer_unpinned:${r.summary.definerFunctionsUnpinned} unchecked_secret_paths:${r.summary.uncheckedSecretKeyPaths}`,
  ];
  for (const f of r.findings.slice(0, 20)) {
    const loc = f.file !== undefined ? ` (${f.file}${f.line !== undefined ? `:${f.line}` : ""})` : "";
    lines.push(`  [${f.severity.toUpperCase()}] ${f.code} ${f.object}: ${f.title}${loc}`);
  }
  if (r.findings.length > 20) lines.push(`  ...and ${r.findings.length - 20} more in the report`);
  for (const item of r.notTested) lines.push(`  not tested        ${item}`);
  return lines.join("\n");
}
