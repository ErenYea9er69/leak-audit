import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  UsageError,
  analyzeSqlFiles,
  auditSecretKeyPaths,
  createRedactor,
  parseAdvisorOutput,
  runInternals,
  summarizeInternals,
  type AnonReport,
} from "../src/index.js";
import { internalsCommand } from "../src/internals/command.js";

// End-to-end Phase 7 tests using the real Qualia Supabase migration in test/real/qualia/supabase/migrations/
// plus real Postgres/Supabase DDL patterns, real advisor lint JSON shapes, and real server code paths.

describe("Phase 7 Supabase internals (real SQL migration, advisor lints, secret paths)", () => {
  let tmpDir: string;
  let qualiaSql: string;
  let qualiaName: string;

  before(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-internals-"));
    qualiaName = "20260116183310_1bb23cc6-5f03-47f1-891a-e75db278a5e7.sql";
    qualiaSql = readFileSync(new URL(`../../test/real/qualia/supabase/migrations/${qualiaName}`, import.meta.url), "utf8");
  });

  after(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("audits the real Qualia Supabase migration accurately", () => {
    const res = analyzeSqlFiles([{ name: qualiaName, content: qualiaSql }]);

    const projects = res.rlsCoverage.find((t) => t.schema === "public" && t.table === "projects");
    const audits = res.rlsCoverage.find((t) => t.schema === "public" && t.table === "audits");
    assert.ok(projects?.rlsEnabled, "projects should have RLS enabled");
    assert.deepEqual(projects?.missingOperations, []);
    assert.ok(audits?.rlsEnabled, "audits should have RLS enabled");
    assert.deepEqual(audits?.missingOperations, []);

    // Policies omit TO <role>, so they default to TO public; UPDATE policies omit WITH CHECK.
    assert.ok(res.findings.some((f) => f.code === "policy_to_public" && f.object.includes("public.projects")));
    assert.ok(res.findings.some((f) => f.code === "policy_missing_with_check" && f.object.includes("public.projects")));
    assert.ok(res.findings.some((f) => f.code === "policy_missing_with_check" && f.object.includes("public.audits")));

    // update_updated_at_column has SET search_path = public and is NOT security definer.
    const triggerFn = res.functions.find((f) => f.name === "update_updated_at_column");
    assert.ok(triggerFn?.searchPathPinned);
    assert.equal(triggerFn?.securityDefiner, false);
  });

  it("catches RLS off (0013), policy-without-RLS (0007), definer views (0010), matviews (0016), unpinned SECURITY DEFINER (0011), grants, and bad policies", () => {
    const sql = `
      CREATE TABLE public.invoices (id uuid primary key, owner_id uuid, total numeric);
      CREATE TABLE public.raw_events (id uuid primary key, payload jsonb);
      CREATE TABLE public.legacy_notes (id uuid primary key, body text);
      CREATE POLICY "allow_all_notes" ON public.legacy_notes FOR ALL USING (true);
      CREATE POLICY "bad_meta" ON public.invoices FOR SELECT TO authenticated USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
      CREATE POLICY "bad_neq" ON public.invoices FOR DELETE TO authenticated USING (auth.uid() != owner_id);

      CREATE VIEW public.open_invoices AS SELECT * FROM public.invoices;
      CREATE VIEW public.safe_invoices WITH (security_invoker = true) AS SELECT * FROM public.invoices;
      CREATE MATERIALIZED VIEW public.invoice_totals AS SELECT count(*) AS n FROM public.invoices;

      CREATE OR REPLACE FUNCTION public.run_admin() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
      BEGIN
        PERFORM 1;
      END;
      $$;

      CREATE OR REPLACE FUNCTION public.run_safe_admin() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
      BEGIN
        PERFORM 1;
      END;
      $$;
      REVOKE EXECUTE ON FUNCTION public.run_safe_admin() FROM anon, public;

      GRANT ALL ON TABLE public.invoices TO anon;
      ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT ON TABLES TO anon;
    `;
    const res = analyzeSqlFiles([{ name: "audit.sql", content: sql }]);
    const codes = new Set(res.findings.map((f) => f.code));
    assert.ok(codes.has("0013"), "missing 0013 RLS disabled");
    assert.ok(codes.has("0007"), "missing 0007 policy without RLS");
    assert.ok(codes.has("0010"), "missing 0010 security_invoker view");
    assert.ok(codes.has("0016"), "missing 0016 materialized view");
    assert.ok(codes.has("0011"), "missing 0011 unpinned SECURITY DEFINER");
    assert.ok(codes.has("policy_always_true"));
    assert.ok(codes.has("policy_user_metadata"));
    assert.ok(codes.has("policy_nullable_auth_uid"));
    assert.ok(codes.has("overbroad_grant"));
    assert.ok(codes.has("default_privileges_anon"));

    // safe_invoices must NOT trigger 0010
    assert.ok(!res.findings.some((f) => f.code === "0010" && f.object.includes("safe_invoices")));
    // run_safe_admin has pinned search_path and revoked from anon/public
    assert.ok(!res.findings.some((f) => f.object.includes("run_safe_admin")));
  });

  it("ingests Supabase Security Advisor JSON exports", () => {
    const advisor = {
      lints: [
        { name: "rls_disabled_in_public", level: "ERROR", metadata: { schema: "public", name: "customers" }, detail: "RLS is disabled" },
        { name: "policy_exists_rls_disabled", level: "ERROR", metadata: { schema: "public", name: "orders" } },
        { name: "security_definer_view", level: "ERROR", metadata: { schema: "public", name: "staff_view" } },
      ],
    };
    const parsed = parseAdvisorOutput(advisor);
    assert.equal(parsed.lintCount, 3);
    assert.deepEqual(parsed.findings.map((f) => f.code), ["0013", "0007", "0010"]);
    assert.deepEqual(parsed.findings.map((f) => f.object), ["public.customers", "public.orders", "public.staff_view"]);
  });

  it("flags unchecked service_role paths and redacts hardcoded sb_secret_ keys", () => {
    const fakeSecret = "sb_secret_TESTFIXTUREONLY1234567890";
    const audit = auditSecretKeyPaths([
      {
        name: "functions/unsafe/index.ts",
        content: `const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nawait admin.from("users").delete();`,
      },
      {
        name: "functions/safe/index.ts",
        content: `const { data: { user } } = await client.auth.getUser();\nif (!user) return new Response(null, { status: 401 });\nconst admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);`,
      },
      {
        name: "functions/hardcoded/index.ts",
        content: `const key = "${fakeSecret}";`,
      },
    ]);
    assert.ok(audit.findings.some((f) => f.code === "service_role_without_authz" && f.file === "functions/unsafe/index.ts"));
    assert.ok(!audit.findings.some((f) => f.file === "functions/safe/index.ts"));
    assert.ok(audit.findings.some((f) => f.code === "hardcoded_sb_secret" && f.severity === "critical"));
    assert.ok(!JSON.stringify(audit).includes(fakeSecret), "raw sb_secret_ value must never appear in output");
  });

  it("cross-references Phase 4 empty 200 [] results with SQL RLS state", () => {
    const anonReport = {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 2, cap: 10 },
      summary: { tested: 2, readable: 0, notReadable: 2, inconclusive: 0, readableSensitive: 0, highestLevel: "none" },
      projects: [
        {
          ref: "abcdefghijklmnopqrst",
          host: "abcdefghijklmnopqrst.supabase.co",
          keyControl: null,
          results: [
            { kind: "table", name: "projects", schema: "public", target: "abcdefghijklmnopqrst", verdict: "NOT_READABLE", outcome: "empty", httpStatus: 200, returned: 0, correlationIds: ["a1"] },
            { kind: "table", name: "empty_no_rls", schema: "public", target: "abcdefghijklmnopqrst", verdict: "NOT_READABLE", outcome: "empty", httpStatus: 200, returned: 0, correlationIds: ["a2"] },
          ],
        },
      ],
      notTested: [],
    } as AnonReport;

    const report = runInternals({
      redactor: createRedactor(),
      sqlFiles: [
        { name: qualiaName, content: qualiaSql },
        { name: "extra.sql", content: "CREATE TABLE public.empty_no_rls (id uuid primary key);" },
      ],
      anonReport,
    });

    const projRef = report.anonCrossRef.find((c) => c.table === "projects");
    const emptyRef = report.anonCrossRef.find((c) => c.table === "empty_no_rls");
    assert.equal(projRef?.rlsEnabled, true);
    assert.equal(emptyRef?.rlsEnabled, false);
    assert.match(emptyRef?.explanation ?? "", /NOT protected/);
    assert.match(summarizeInternals(report), /internals/);
  });

  it("runs internals CLI command against files on disk and refuses bad flags", async () => {
    const sqlPath = join(tmpDir, "schema.sql");
    const advPath = join(tmpDir, "advisor.json");
    const outPath = join(tmpDir, "out.internals.json");
    writeFileSync(sqlPath, qualiaSql);
    writeFileSync(advPath, JSON.stringify([{ name: "rls_disabled_in_public", metadata: { schema: "public", name: "leads" } }]));

    const code = await internalsCommand(join(tmpDir, "scope.json"), ["--sql", sqlPath, "--advisor", advPath, "--out", outPath], [], () => undefined);
    assert.equal(code, 0);
    const written = JSON.parse(readFileSync(outPath, "utf8")) as { inputs: { advisorLints: number; sqlFiles: number } };
    assert.equal(written.inputs.advisorLints, 1);
    assert.equal(written.inputs.sqlFiles, 1);

    await assert.rejects(internalsCommand(join(tmpDir, "scope.json"), ["--bogus"], [], () => undefined), UsageError);
  });
});
