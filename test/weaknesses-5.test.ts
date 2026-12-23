import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ActionNotAllowedError,
  LIVE_CATALOG_SQL,
  analyzeLiveCatalog,
  analyzeSqlFiles,
  buildAuditReport,
  createGuard,
  createRedactor,
  parseScope,
  renderHtml,
  renderMarkdown,
  runInternals,
  type MassAssignmentReport,
} from "../src/index.js";
import { PROJECT, REF, makeGuard, scopeObject } from "./helpers.js";

describe("5 ranked weaknesses regression tests", () => {
  it("#1: read-only POST allowlist allows bounded storage list, GraphQL queries, and declared RPCs while blocking mutations", async () => {
    const scope = parseScope(
      scopeObject({
        allowed_actions: ["read"],
        canary_tables: [],
        read_only_post_rpcs: ["public_stats"],
      }),
    );
    const { guard, env } = makeGuard({
      allowed_actions: ["read"],
      canary_tables: [],
      read_only_post_rpcs: ["public_stats"],
    });
    assert.ok(scope.read_only_post_rpcs?.includes("public_stats"));

    // Allowed: storage list with limit <= 3
    await guard.request({
      method: "POST",
      url: `${PROJECT}/storage/v1/object/list/avatars`,
      body: JSON.stringify({ prefix: "", limit: 3, offset: 0 }),
    });
    // Blocked: storage list with limit > 3
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/storage/v1/object/list/avatars`,
        body: JSON.stringify({ prefix: "", limit: 10 }),
      }),
      ActionNotAllowedError,
    );

    // Storage listing cannot page through a bucket or use traversal prefixes.
    await assert.rejects(
      guard.request({ method: "POST", url: `${PROJECT}/storage/v1/object/list/avatars`, body: JSON.stringify({ prefix: "", limit: 3, offset: 3 }) }),
      ActionNotAllowedError,
    );
    await assert.rejects(
      guard.request({ method: "POST", url: `${PROJECT}/storage/v1/object/list/avatars`, body: JSON.stringify({ prefix: "../", limit: 3 }) }),
      ActionNotAllowedError,
    );

    // Allowed: the exact metadata-only GraphQL query shape emitted by the runner.
    await guard.request({
      method: "POST",
      url: `${PROJECT}/graphql/v1`,
      body: JSON.stringify({ query: "query { usersCollection(first: 3) { edges { node { __typename } } } }" }),
    });
    // Blocked: a query that selects real data, GraphQL mutation or first > 3
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/graphql/v1`,
        body: JSON.stringify({ query: "{ usersCollection(first: 3) { edges { node { email } } } }" }),
      }),
      ActionNotAllowedError,
    );
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/graphql/v1`,
        body: JSON.stringify({ query: "mutation { deleteFromUsersCollection { affectedCount } }" }),
      }),
      ActionNotAllowedError,
    );
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/graphql/v1`,
        body: JSON.stringify({ query: "query { usersCollection(first: 10) { edges { node { id } } } }" }),
      }),
      ActionNotAllowedError,
    );

    // A same-named function in another schema cannot be reached through a profile header.
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/rest/v1/rpc/public_stats?limit=3`,
        headers: { "Accept-Profile": "private" },
        body: JSON.stringify({}),
      }),
      ActionNotAllowedError,
    );

    // Blocked: a project's configured default exposed schema might not be public.
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/rest/v1/rpc/public_stats?limit=3`,
        body: JSON.stringify({}),
      }),
      ActionNotAllowedError,
    );

    // Allowed only when both the function lookup and response schema are pinned to public.
    await guard.request({
      method: "POST",
      url: `${PROJECT}/rest/v1/rpc/public_stats?limit=3`,
      headers: { "Accept-Profile": "public", "Content-Profile": "public" },
      body: JSON.stringify({}),
    });
    // Even an allowlisted stable RPC receives no caller-supplied arguments.
    await assert.rejects(
      guard.request({ method: "POST", url: `${PROJECT}/rest/v1/rpc/public_stats?limit=3`, headers: { "Accept-Profile": "public", "Content-Profile": "public" }, body: JSON.stringify({ account_id: "other" }) }),
      ActionNotAllowedError,
    );
    // Blocked: undeclared POST RPC
    await assert.rejects(
      guard.request({
        method: "POST",
        url: `${PROJECT}/rest/v1/rpc/delete_everything?limit=1`,
        body: JSON.stringify({}),
      }),
      ActionNotAllowedError,
    );
    // Storage list, metadata-only GraphQL, and the zero-argument approved RPC.
    assert.equal(env.calls.length, 3);
  });

  it("#2: report scopes canary mass-assignment claims explicitly", () => {
    const scope = parseScope(scopeObject({ allowed_actions: ["read", "canary_write"], canary_tables: ["canary_notes"], targets: { hosts: [], api_bases: [], supabase_projects: [REF] } }));
    const massAssignment: MassAssignmentReport = {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 6, cap: 10 },
      summary: { tested: 1, vulnerable: 1, protected: 0, inconclusive: 0 },
      results: [
        {
          name: "canary_notes_probe",
          target: `${REF}.supabase.co/rest/v1/canary_notes`,
          actorRole: "user_a",
          verdict: "VULNERABLE",
          writeStatus: 204,
          verifyStatus: 200,
          fields: [{ field: "role", verdict: "PERSISTED" }],
          cleanup: "restored",
          correlationIds: ["ma.1.write"],
        },
      ],
      exposure: [],
      notTested: [],
    };
    const report = buildAuditReport({ scope, redactor: createRedactor(), massAssignment });
    assert.match(report.findings[0]!.title, /Canary mass-assignment mechanism/);
    assert.match(report.findings[0]!.impact, /Real-table write exposure is TRACED/);
    assert.match(report.executiveSummary.businessImpact, /canary_\*/);
    assert.match(renderMarkdown(report), /TRACED/);
    assert.match(renderHtml(report), /TRACED/);
  });

  it("#3: RESTRICTIVE policy composition respects command, role, and implicit UPDATE WITH CHECK", () => {
    const noMatchingGuard = analyzeSqlFiles([{
      name: "update-policy.sql",
      content: `
        CREATE TABLE public.records (id uuid primary key, owner_id uuid);
        ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "restrict_select_only" ON public.records AS RESTRICTIVE FOR SELECT TO authenticated USING (owner_id = auth.uid());
        CREATE POLICY "open_update" ON public.records FOR UPDATE TO authenticated USING (true);
      `,
    }]);
    const updateUsing = noMatchingGuard.findings.find((f) => f.code === "policy_always_true");
    const updateCheck = noMatchingGuard.findings.find((f) => f.code === "policy_always_true_check");
    assert.equal(updateUsing?.severity, "high", "a SELECT-only restrictive policy cannot mitigate UPDATE USING");
    assert.equal(updateCheck?.severity, "high", "UPDATE inherits USING as WITH CHECK when no explicit check is given");

    const wrongRoleGuard = analyzeSqlFiles([{
      name: "update-role-policy.sql",
      content: `
        CREATE TABLE public.records (id uuid primary key, owner_id uuid);
        ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "restrict_update_anon" ON public.records AS RESTRICTIVE FOR UPDATE TO anon USING (owner_id = auth.uid());
        CREATE POLICY "open_update_authenticated" ON public.records FOR UPDATE TO authenticated USING (true);
      `,
    }]);
    assert.equal(wrongRoleGuard.findings.find((f) => f.code === "policy_always_true")?.severity, "high", "an anon-only restrictive policy cannot mitigate authenticated users");

    const matchingGuard = analyzeSqlFiles([{
      name: "update-policy-safe.sql",
      content: `
        CREATE TABLE public.records (id uuid primary key, owner_id uuid);
        ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "restrict_update" ON public.records AS RESTRICTIVE FOR UPDATE TO authenticated USING (owner_id = auth.uid());
        CREATE POLICY "open_update" ON public.records FOR UPDATE TO authenticated USING (true);
      `,
    }]);
    assert.equal(matchingGuard.findings.find((f) => f.code === "policy_always_true")?.severity, "low");
    assert.equal(matchingGuard.findings.find((f) => f.code === "policy_always_true_check")?.severity, "low");
  });

  it("#3c: ALTER POLICY changes the final analyzed roles and predicates", () => {
    const updated = analyzeSqlFiles([{
      name: "alter-policy.sql",
      content: `
        CREATE TABLE public.records (id uuid primary key, owner_id uuid);
        ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
        CREATE POLICY open_update ON public.records FOR UPDATE TO public USING (true) WITH CHECK (true);
        ALTER POLICY open_update ON public.records TO authenticated USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
      `,
    }]);
    assert.ok(!updated.findings.some((f) => f.code === "policy_to_public"), "the original TO public must not survive ALTER POLICY");
    assert.ok(!updated.findings.some((f) => f.code === "policy_always_true"), "the original USING (true) must not survive ALTER POLICY");
    assert.ok(!updated.findings.some((f) => f.code === "policy_always_true_check"), "the original WITH CHECK (true) must not survive ALTER POLICY");

    const unresolved = analyzeSqlFiles([{
      name: "partial.sql",
      content: `ALTER POLICY unseen ON public.records TO authenticated USING (owner_id = auth.uid());`,
    }]);
    assert.ok(unresolved.findings.some((f) => f.code === "policy_alter_unresolved"));
  });

  it("#3d: dynamic policy DDL is called out instead of being silently ignored", () => {
    const result = analyzeSqlFiles([{
      name: "dynamic.sql",
      content: `DO $$ BEGIN EXECUTE 'CREATE POLICY dynamic_open ON public.records USING (true)'; END $$;`,
    }]);
    assert.ok(result.findings.some((f) => f.code === "dynamic_policy_ddl"));
  });

  it("#3b: RESTRICTIVE policies downgrade permissive USING (true) in SQL and live catalog ingest", () => {
    const sql = `
      CREATE TABLE public.items (id uuid primary key, tenant_id uuid);
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "restrict_tenant" ON public.items AS RESTRICTIVE FOR SELECT TO authenticated USING (tenant_id = auth.uid());
      CREATE POLICY "allow_select" ON public.items FOR SELECT TO authenticated USING (true);
    `;
    const sqlRes = analyzeSqlFiles([{ name: "items.sql", content: sql }]);
    const sqlFinding = sqlRes.findings.find((f) => f.code === "policy_always_true");
    assert.equal(sqlFinding?.severity, "low");
    assert.match(sqlFinding?.title ?? "", /RESTRICTIVE/);

    assert.match(LIVE_CATALOG_SQL, /pg_policies/);
    const catRes = analyzeLiveCatalog({
      tables: [
        { schema: "public", table: "items", rlsEnabled: true },
        { schema: "public", table: "open_tbl", rlsEnabled: false },
      ],
      policies: [
        { schema: "public", table: "items", name: "restrict_tenant", permissive: "RESTRICTIVE", command: "SELECT", roles: ["authenticated"], usingExpr: "(tenant_id = auth.uid())", withCheckExpr: null },
        { schema: "public", table: "items", name: "allow_select", permissive: "PERMISSIVE", command: "SELECT", roles: ["authenticated"], usingExpr: "true", withCheckExpr: null },
      ],
      views: [{ schema: "public", name: "admin_v", materialized: false, securityInvoker: false }],
      functions: [{ schema: "public", name: "do_admin", securityDefiner: true, searchPathPinned: false }],
    });
    assert.ok(catRes.findings.some((f) => f.code === "0013" && f.object === "public.open_tbl"));
    assert.ok(catRes.findings.some((f) => f.code === "0010" && f.object === "public.admin_v"));
    assert.ok(catRes.findings.some((f) => f.code === "0011" && f.object === "public.do_admin"));
    const catTrue = catRes.findings.find((f) => f.code === "policy_always_true");
    assert.equal(catTrue?.severity, "low");
  });

  it("#3e: catalog snapshots retain capture metadata and expose unverifiable target identity", () => {
    const report = runInternals({
      redactor: createRedactor(),
      liveCatalog: {
        capturedAt: "2026-12-23T10:00:00.000Z",
        database: "postgres",
        serverVersion: "17.6",
        transactionReadOnly: true,
        tables: [],
        policies: [],
        views: [],
        functions: [],
      },
    });
    assert.equal(report.inputs.liveCatalogProvided, true);
    assert.deepEqual(report.catalogSnapshot, {
      capturedAt: "2026-12-23T10:00:00.000Z",
      database: "postgres",
      serverVersion: "17.6",
      transactionReadOnly: true,
      targetIndependentlyVerified: false,
    });
    assert.ok(report.notTested.some((n) => /does not independently verify/.test(n)));
    assert.ok(!report.notTested.some((n) => /transaction_read_only=on/.test(n)));
  });

  it("#5: createGuard still enforces read-only scope with no extra options", () => {
    const scope = parseScope(scopeObject({ allowed_actions: ["read"], canary_tables: [] }));
    const guard = createGuard(scope, { transport: (async () => new Response("[]", { status: 200 })) as typeof fetch, sleep: async () => undefined });
    assert.equal(guard.stats().remaining, scope.limits.max_requests);
  });
});
