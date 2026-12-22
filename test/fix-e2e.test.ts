import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  UsageError,
  buildAuditReport,
  buildFixPlan,
  createRedactor,
  diffReports,
  parseScope,
  runInternals,
  runSecrets,
  summarizeRetest,
  toSarif,
} from "../src/index.js";
import { fixCommand, retestCommand, sarifCommand } from "../src/fix/command.js";

function makeScope() {
  const now = Date.now();
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Fix Test Owner",
      owner_email: "owner@fix-test.example",
      permission_ref: "SOW-2026-FIX",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: { hosts: ["app.fix-test.example"], api_bases: [], supabase_projects: ["abcdefghijklmnopqrst"] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 200, max_requests_per_second: 3 },
    emergency_contact: { name: "Ops Lead", email: "ops@fix-test.example", phone: "+21620123456" },
  });
}

describe("Phase 12 fix, retest differ, and SARIF CI gate", () => {
  let tmpDir: string;

  before(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-fix-"));
  });

  after(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("generates SQL patches, rotation checklists, regression tests, and PR markdown", () => {
    const scope = makeScope();
    const redactor = createRedactor();
    const vulnerableSql = `
      CREATE TABLE public.invoices (id uuid primary key, user_id uuid, total numeric);
      CREATE VIEW public.open_invoices AS SELECT * FROM public.invoices;
      CREATE MATERIALIZED VIEW public.invoice_mv AS SELECT count(*) AS n FROM public.invoices;
      CREATE FUNCTION public.admin_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;
    `;
    const internals = runInternals({ redactor, sqlFiles: [{ name: "vuln.sql", content: vulnerableSql }] });
    const fakeSecret = ["sk_live_", "PHASE12FIXTURE000000000"].join("");
    const secrets = runSecrets({ redactor, repoFiles: [{ name: "src/pay.ts", content: `const k = "${fakeSecret}";` }] });
    const report = buildAuditReport({ scope, redactor, internals, secrets });

    const plan = buildFixPlan(report);
    assert.equal(plan.patches.length, report.findings.length);
    assert.match(plan.combinedMigrationSql, /ALTER TABLE public\.invoices ENABLE ROW LEVEL SECURITY;/);
    assert.match(plan.combinedMigrationSql, /ALTER VIEW public\.open_invoices SET \(security_invoker = true\);/);
    assert.match(plan.combinedMigrationSql, /REVOKE ALL ON TABLE public\.invoice_mv FROM anon, authenticated;/);
    assert.match(plan.combinedMigrationSql, /SET search_path = '';/);
    assert.match(plan.prMarkdown, /Credential Rotation Checklist/);
    assert.ok(!plan.prMarkdown.includes(fakeSecret));
  });

  it("computes before/after retest diffs and detects regressions", () => {
    const scope = makeScope();
    const redactor = createRedactor();
    const beforeInternals = runInternals({
      redactor,
      sqlFiles: [{ name: "v1.sql", content: "CREATE TABLE public.orders (id uuid primary key, user_id uuid);" }],
    });
    const afterFixedInternals = runInternals({
      redactor,
      sqlFiles: [
        {
          name: "v2.sql",
          content: `
            CREATE TABLE public.orders (id uuid primary key, user_id uuid);
            ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
            CREATE POLICY "o_sel" ON public.orders FOR SELECT TO authenticated USING (auth.uid() = user_id);
            CREATE POLICY "o_ins" ON public.orders FOR INSERT TO authenticated WITH CHECK (auth.uid() = user_id);
            CREATE POLICY "o_upd" ON public.orders FOR UPDATE TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
            CREATE POLICY "o_del" ON public.orders FOR DELETE TO authenticated USING (auth.uid() = user_id);
          `,
        },
      ],
    });
    const beforeReport = buildAuditReport({ scope, redactor, internals: beforeInternals });
    const afterFixedReport = buildAuditReport({ scope, redactor, internals: afterFixedInternals });

    const fixedDiff = diffReports(beforeReport, afterFixedReport);
    assert.ok(fixedDiff.summary.fixed >= 1);
    assert.equal(fixedDiff.summary.regressed, false);
    assert.match(summarizeRetest(fixedDiff), /FIXED/);

    const regressedDiff = diffReports(afterFixedReport, beforeReport);
    assert.ok(regressedDiff.summary.newFindings >= 1);
    assert.equal(regressedDiff.summary.regressed, true);
  });

  it("exports valid SARIF 2.1.0 and runs fix/retest/sarif CLI commands", () => {
    const scope = makeScope();
    const redactor = createRedactor();
    const internals = runInternals({
      redactor,
      sqlFiles: [{ name: "v1.sql", content: "CREATE TABLE public.leads (id uuid primary key);" }],
    });
    const report = buildAuditReport({ scope, redactor, internals });
    const sarif = toSarif(report);

    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]!.tool.driver.name, "stranger-test");
    assert.ok(sarif.runs[0]!.results.length >= 1);
    assert.equal(sarif.runs[0]!.results[0]!.level, "error");

    const reportPath = join(tmpDir, "audit.json");
    const fixedReportPath = join(tmpDir, "audit-fixed.json");
    const sqlOut = join(tmpDir, "fix.sql");
    const prOut = join(tmpDir, "fix-pr.md");
    const sarifOut = join(tmpDir, "results.sarif");
    const cleanReport = buildAuditReport({ scope, redactor });
    writeFileSync(reportPath, JSON.stringify(report));
    writeFileSync(fixedReportPath, JSON.stringify(cleanReport));

    assert.equal(fixCommand(join(tmpDir, "scope.json"), ["--report", reportPath, "--sql-out", sqlOut, "--out", prOut], () => undefined), 0);
    assert.match(readFileSync(sqlOut, "utf8"), /ENABLE ROW LEVEL SECURITY/);
    assert.equal(retestCommand([reportPath, fixedReportPath], () => undefined), 0);
    assert.equal(retestCommand([fixedReportPath, reportPath], () => undefined), 50);
    assert.equal(sarifCommand([reportPath, "--out", sarifOut], () => undefined), 0);
    assert.equal(JSON.parse(readFileSync(sarifOut, "utf8")).version, "2.1.0");
    assert.throws(() => fixCommand(join(tmpDir, "scope.json"), [], () => undefined), UsageError);
  });
});
