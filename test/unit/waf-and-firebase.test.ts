import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runBigModeAudit } from "../../src/audit/command.js";
import { classifyAccessResponse, detectAuthRequirement } from "../../src/auth/conditional.js";
import { OutOfScopeError } from "../../src/errors.js";
import { assessFirebaseScope, runFirebaseAudit } from "../../src/firebase/audit.js";
import { createGuard } from "../../src/guard.js";
import { createLedger } from "../../src/ledger.js";
import { createBigModeMcpEngine } from "../../src/mcp/server.js";
import { createRecorder } from "../../src/recorder.js";
import { createRedactor } from "../../src/redact.js";
import { buildAuditReport } from "../../src/report/build.js";
import { renderHtml, renderMarkdown } from "../../src/report/render.js";
import { buildSimpleScopeDraft, parseScope } from "../../src/scope.js";
import { verifyScopeAuthorization } from "../../src/security/auth-context.js";
import type { Inventory } from "../../src/recon/inventory.js";

function makeTempDir(prefix = "leak-audit-waf-fb-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeInventoryWithFirebase(projectId: string, storageBucket: string): Inventory {
  return {
    schema: 1,
    tool: "stranger-test 0.8.0",
    target: { url: "https://any-book.vercel.app/", host: "any-book.vercel.app" },
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    complete: true,
    requests: { attempted: 1, cap: 10, skipped: {} },
    page: { url: "https://any-book.vercel.app/", status: 200, contentType: "text/html", redirects: 0 },
    stack: [],
    backends: {
      supabase: [],
      firebase: [{ projectId, storageBucket, hasApiKey: true, where: "/_next/static/app.js", scope: "out_of_scope" }],
      apis: [],
    },
    thirdPartyKeys: [],
    secretClassKeys: [],
    otherJwtCount: 0,
    scripts: { fetched: [], notFetched: [], externalHosts: [] },
    sourceMaps: [],
    routes: { pages: [], apiPaths: [], serverActions: [], graphql: [], robotsDisallow: [], sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 } },
    resources: [],
    exposure: [],
    notTested: [],
  };
}

test("access classifier distinguishes all 5 states cleanly", () => {
  assert.equal(
    classifyAccessResponse({ path: "/api/me", source: "backend", status: 401 })?.classification,
    "application_auth_wall",
  );
  assert.equal(
    classifyAccessResponse({ path: "/", source: "web", status: 403, headerNames: ["x-vercel-challenge-token", "x-vercel-mitigated"] })?.classification,
    "waf_challenge",
  );
  assert.equal(
    classifyAccessResponse({ path: "/api/admin", source: "backend", status: 403 })?.classification,
    "authorization_failure",
  );
  assert.equal(
    classifyAccessResponse({ path: "/restricted", source: "web", status: 403 })?.classification,
    "application_access_denial",
  );
  assert.equal(
    classifyAccessResponse({ path: "/api/health", source: "backend", status: 503 })?.classification,
    "network_or_server_failure",
  );

  // Server failure marks auth requirement as unknown, never not_required.
  const degraded = detectAuthRequirement({
    targetOrigin: "https://app.example",
    webObservations: [{ path: "/", headStatus: 503, optionsStatus: 503 }],
  });
  assert.equal(degraded.auditStatus, "degraded");
  assert.equal(degraded.authRequirement, "unknown");
  assert.equal(degraded.needsAuthentication, "unknown");
});

test("WAF challenge blocks further requests, preserves evidence, marks status=blocked and auth=unknown, and formats report", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const scopeDraft = buildSimpleScopeDraft({ targetUrl: "https://any-book.vercel.app/", authorized: true, maxRequests: 30, maxRequestsPerSecond: 5 });
    writeFileSync(scopePath, `${JSON.stringify(scopeDraft, null, 2)}\n`);

    let optionsRequests = 0;
    let authInspectRequests = 0;
    const transport: typeof fetch = async (rawUrl, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "OPTIONS") optionsRequests++;
      if (method === "GET" && String(rawUrl).includes("auth")) authInspectRequests++;
      return new Response("<html>Vercel Security Checkpoint</html>", {
        status: 403,
        headers: {
          server: "Vercel",
          "content-type": "text/html; charset=utf-8",
          "x-vercel-challenge-token": "chk_test",
          "x-vercel-mitigated": "challenge",
        },
      });
    };

    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport, resolveHost: async () => ["76.76.21.21"] },
    });

    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      targetUrl: "https://any-book.vercel.app/",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      say: () => undefined,
    });

    assert.equal(result.auditStatus, "blocked");
    assert.equal(result.conditionalAuth.strategy, "blocked_by_waf");
    assert.equal(result.conditionalAuth.assessment.auditStatus, "blocked");
    assert.equal(result.conditionalAuth.assessment.authRequirement, "unknown");
    assert.equal(result.conditionalAuth.assessment.needsAuthentication, "unknown");
    assert.ok(result.blocked.length >= 2);
    assert.ok(result.nextSteps.some((s) => /allowlist/i.test(s)));
    assert.ok(result.nextSteps.some((s) => /staging/i.test(s)));
    // Must stop sending OPTIONS / auth probes after WAF challenge is detected on HEAD.
    assert.equal(optionsRequests, 0);
    assert.equal(authInspectRequests, 0);

    const report = JSON.parse(readFileSync(result.reportPath, "utf8")) as ReturnType<typeof buildAuditReport>;
    assert.equal(report.auditStatus, "blocked");
    assert.equal(report.authRequirement, "unknown");
    assert.match(report.executiveSummary.headline, /^BLOCKED/i);
    assert.ok(report.checkBreakdown.blockedChecks.length >= 1);
    // Evidence inventory preserved on disk; web phase was skipped to avoid probing the blocked origin again.
    assert.ok(result.artifacts["inventory"] !== undefined);
    assert.equal(result.artifacts["web"], undefined);

    const md = renderMarkdown(report);
    const html = renderHtml(report);
    assert.match(md, /Audit Status:\*\* `BLOCKED`/);
    assert.match(md, /Check Breakdown/);
    assert.match(md, /Next Steps/);
    assert.match(html, /BLOCKED/);
    assert.match(html, /Check Breakdown/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Firebase workflow assesses scope, blocks unauthorized projects, isolates authorized project IDs, and runs safe read-only probes", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const baseScope = buildSimpleScopeDraft({ targetUrl: "https://any-book.vercel.app/", authorized: true });
    writeFileSync(scopePath, `${JSON.stringify(baseScope, null, 2)}\n`);

    const inv = makeInventoryWithFirebase("anybook-a5632", "anybook-a5632.firebasestorage.app");
    const before = assessFirebaseScope(inv, baseScope);
    assert.equal(before.detected, true);
    assert.equal(before.requiresPermission, true);
    assert.equal(before.projects[0]!.authorizedInScope, false);
    assert.match(before.projects[0]!.note, /not a vulnerability by itself/i);
    assert.match(before.projects[0]!.authorizationPrompt ?? "", /scope_authorize_firebase/);

    // Must refuse unauthorized Firebase audit via guard/engine.
    const transport: typeof fetch = async (rawUrl) => {
      const u = new URL(String(rawUrl));
      assert.equal(u.searchParams.get("pageSize") ?? u.searchParams.get("maxResults"), "1");
      if (u.hostname === "firestore.googleapis.com" && u.pathname.endsWith("/documents/books")) {
        return new Response(
          JSON.stringify({ documents: [{ fields: { title: { stringValue: "Public Book" }, email: { stringValue: "leak@example.com" } } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.hostname === "firestore.googleapis.com") {
        return new Response(JSON.stringify({ error: { status: "PERMISSION_DENIED" } }), { status: 403 });
      }
      if (u.hostname === "firebasestorage.googleapis.com") {
        return new Response(JSON.stringify({ items: [{ name: "covers/1.jpg" }] }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const unauthEngine = createBigModeMcpEngine({
      defaultScopePath: scopePath,
      guardOptions: { transport, resolveHost: async () => ["142.250.185.74"] },
    });
    const denied = await unauthEngine.callTool("firebase_audit", { scope_path: scopePath, project_id: "anybook-a5632" });
    assert.equal(denied.isError, true);
    assert.equal((denied.structuredContent?.["error"] as { code: string }).code, "OUT_OF_SCOPE");

    // Authorize ONLY anybook-a5632 via MCP scope_authorize_firebase.
    const authRes = await unauthEngine.callTool("scope_authorize_firebase", {
      scope_path: scopePath,
      project_id: "anybook-a5632",
      authorized: true,
    });
    assert.equal(authRes.isError, false);
    assert.deepEqual(authRes.structuredContent?.["firebaseProjects"], ["anybook-a5632"]);

    // Verify a different Firebase project is STILL strictly out of scope!
    const expandedScope = parseScope(JSON.parse(readFileSync(scopePath, "utf8")));
    const guard = createGuard(expandedScope, { transport, resolveHost: async () => ["142.250.185.74"] });
    assert.throws(
      () => guard.evaluate({ method: "GET", url: "https://firestore.googleapis.com/v1/projects/other-proj-999/databases/(default)/documents/users?pageSize=1" }),
      OutOfScopeError,
    );

    // Run safe read-only Firebase audit against authorized anybook-a5632.
    const ledger = createLedger(expandedScope, { dir: `${scopePath}.evidence` });
    const fbReport = await runFirebaseAudit({
      scope: expandedScope,
      guard,
      recorder: createRecorder(guard, ledger),
      redactor: createRedactor(),
      projectId: "anybook-a5632",
      storageBucket: "anybook-a5632.firebasestorage.app",
      collections: ["books", "users"],
    });
    assert.equal(fbReport.authorized, true);
    assert.equal(fbReport.findings.length, 2); // books public read + public storage listing
    const serialized = JSON.stringify(fbReport);
    assert.doesNotMatch(serialized, /leak@example\.com/);
    assert.ok(fbReport.checked.some((c) => c.target === "anybook-a5632/users" && c.status === "denied"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
