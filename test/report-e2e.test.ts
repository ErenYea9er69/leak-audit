import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  UsageError,
  buildAuditReport,
  createRedactor,
  parseScope,
  renderHtml,
  renderMarkdown,
  runInternals,
  runSecrets,
  scoreSeverity,
  type AnonReport,
  type IsolationReport,
} from "../src/index.js";
import { reportCommand } from "../src/report/command.js";

function makeScope() {
  const now = Date.now();
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Report Test Owner",
      owner_email: "owner@report-test.example",
      permission_ref: "SOW-2026-RPT",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: { hosts: ["app.report-test.example"], api_bases: [], supabase_projects: ["abcdefghijklmnopqrst"] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 200, max_requests_per_second: 3 },
    emergency_contact: { name: "Ops Lead", email: "ops@report-test.example", phone: "+21620123456" },
  });
}

describe("Phase 11 unified report (evidence grading, severity caps, CWE, Markdown/HTML export)", () => {
  let tmpDir: string;

  before(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-rpt-"));
  });

  after(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("applies hard caps for live secrets and proven cross-tenant reads", () => {
    assert.equal(
      scoreSeverity({ dataSensitivity: "low", exposure: "repo", authRequired: "admin", grade: "TRACED", isLiveSecret: true }).severity,
      "critical",
    );
    assert.equal(
      scoreSeverity({ dataSensitivity: "low", exposure: "cross_account", authRequired: "user", grade: "PROVEN", isProvenCrossTenant: true }).severity,
      "critical",
    );
  });

  it("aggregates real Phase 7 (Qualia SQL), Phase 9 (secrets), Phase 4, and Phase 5 outputs into redacted Markdown & HTML", () => {
    const scope = makeScope();
    const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
    const qualiaSql = readFileSync(
      new URL("../../test/real/qualia/supabase/migrations/20260116183310_1bb23cc6-5f03-47f1-891a-e75db278a5e7.sql", import.meta.url),
      "utf8",
    );
    const internals = runInternals({ redactor, sqlFiles: [{ name: "qualia.sql", content: qualiaSql }] });
    const fakeSecret = ["sk_live_", "PHASE11TESTFIXTURE000000"].join("");
    const secrets = runSecrets({ redactor, repoFiles: [{ name: "src/billing.ts", content: `const k = "${fakeSecret}";` }] });

    const ledgerHead = { seq: 42, sha256: "a".repeat(64) };
    const anon: AnonReport = {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 1, cap: 10 },
      ledgerHead,
      summary: { tested: 1, readable: 1, notReadable: 0, inconclusive: 0, readableSensitive: 1, highestLevel: "high" },
      projects: [
        {
          ref: "abcdefghijklmnopqrst",
          host: "abcdefghijklmnopqrst.supabase.co",
          keyControl: null,
          results: [
            {
              kind: "table",
              name: "customers",
              schema: "public",
              target: "abcdefghijklmnopqrst",
              verdict: "READABLE",
              outcome: "rows",
              httpStatus: 200,
              returned: 3,
              count: { value: 420, basis: "header", lowerBound: false },
              sensitivity: { level: "high", categories: ["email"], columns: [], tableSignals: [], rowsLooked: 3 },
              reproduction: { curl: `curl -sS -i 'https://abcdefghijklmnopqrst.supabase.co/rest/v1/customers?select=*&limit=3' \\\n  -H "apikey: $ANON_KEY"`, verdict: "READABLE", expect: "rows" },
              correlationIds: ["anon.t1.customers"],
            },
          ],
        },
      ],
      notTested: ["GraphQL POST not tested"],
    };

    const isolation: IsolationReport = {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 2, cap: 20 },
      roles: [],
      summary: {
        tested: 1,
        leaked: 1,
        blocked: 0,
        inconclusive: 0,
        byKind: {
          horizontal_idor: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
          vertical_privilege: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
          tenant_boundary: { tested: 1, leaked: 1, blocked: 0, inconclusive: 0 },
          direct_api_bypass: { tested: 0, leaked: 0, blocked: 0, inconclusive: 0 },
        },
      },
      results: [
        {
          kind: "tenant_boundary",
          name: "org_invoices",
          target: "abcdefghijklmnopqrst.supabase.co/rest/v1/invoices",
          attackerRole: "user_a",
          ownerRole: "tenant_2",
          verdict: "LEAKED",
          outcome: "cross_account_rows",
          httpStatus: 200,
          returned: 1,
          matchedOwnerRecord: true,
          correlationIds: ["iso.t1.user_a.org_invoices"],
        },
      ],
      notTested: [],
    };

    const report = buildAuditReport({ scope, redactor, anon, isolation, internals, secrets });
    assert.ok(report.counts.total >= 4);
    assert.ok(report.counts.bySeverity.critical >= 2);
    assert.ok(report.counts.byGrade.PROVEN >= 2);
    assert.ok(report.counts.byGrade.TRACED >= 1);
    assert.equal(report.appendix.ledgerHead?.seq, 42);
    assert.ok(report.notTested.includes("GraphQL POST not tested"));
    assert.ok(!JSON.stringify(report).includes(fakeSecret));

    const md = renderMarkdown(report);
    assert.match(md, /# Stranger Test — Security Audit Report/);
    assert.match(md, /SOW-2026-RPT/);
    assert.match(md, /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/);
    assert.match(md, /CWE-862/);

    const html = renderHtml(report);
    assert.match(html, /<!doctype html>/);
    assert.match(html, /Executive Summary/);
    assert.match(html, /SOW-2026-RPT/);
  });

  it("runs report CLI command to export HTML/Markdown and rejects bad flags", async () => {
    const scope = makeScope();
    const outMd = join(tmpDir, "audit.md");
    const outHtml = join(tmpDir, "audit.html");
    const intFile = join(tmpDir, "internals.json");
    const redactor = createRedactor();
    writeFileSync(intFile, JSON.stringify(runInternals({ redactor, sqlFiles: [{ name: "a.sql", content: "CREATE TABLE public.t (id int);" }] })));

    assert.equal(await reportCommand(scope, join(tmpDir, "scope.json"), ["--internals", intFile, "--format", "md", "--out", outMd], () => undefined), 0);
    assert.equal(await reportCommand(scope, join(tmpDir, "scope.json"), ["--internals", intFile, "--format", "html", "--out", outHtml], () => undefined), 0);
    assert.match(readFileSync(outMd, "utf8"), /RLS is disabled/);
    assert.match(readFileSync(outHtml, "utf8"), /<!doctype html>/);

    await assert.rejects(reportCommand(scope, join(tmpDir, "scope.json"), ["--format", "xml"], () => undefined), UsageError);
  });
});
