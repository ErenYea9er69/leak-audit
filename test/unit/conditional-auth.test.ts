import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runBigModeAudit } from "../../src/audit/command.js";
import {
  detectAuthRequirement,
  resolveClientEnvTokens,
  runWithTempAccounts,
} from "../../src/auth/conditional.js";
import { ActionNotAllowedError, InvalidRequestError } from "../../src/errors.js";
import { createBigModeMcpEngine } from "../../src/mcp/server.js";
import { parseScope } from "../../src/scope.js";
import { verifyScopeAuthorization } from "../../src/security/auth-context.js";

function makeTempDir(prefix = "leak-audit-cond-auth-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeScopeObject(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Date.now();
  return {
    version: 1,
    authorization: {
      authorized: true,
      authorized_at: new Date(now - 86_400_000).toISOString(),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 86_400_000).toISOString(),
    },
    environment: "auto",
    targets: {
      hosts: ["staging.acme-test.example"],
      api_bases: [],
      supabase_projects: [],
    },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 100, max_requests_per_second: 5 },
    ...overrides,
  };
}

function writeScope(dir: string, overrides: Record<string, unknown> = {}): string {
  const scopePath = join(dir, "scope.json");
  writeFileSync(scopePath, `${JSON.stringify(makeScopeObject(overrides), null, 2)}\n`);
  return scopePath;
}

/** Stateful in-memory backend modeling real signup/login/canary/logout/delete/IDOR behavior. */
function createStatefulBackend(opts: { failDelete?: boolean; keepSessionAfterDelete?: boolean; leakCrossUser?: boolean } = {}) {
  const users = new Map<string, { id: string; email: string; password: string }>();
  const sessions = new Map<string, string>(); // token -> userId
  const notes = new Map<string, { id: string; ownerId: string; label: string }>();
  let nextUserId = 1;
  let nextNoteId = 1;
  let unauthHits = 0;

  const transport: typeof fetch = async (rawUrl, init) => {
    const u = new URL(String(rawUrl));
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("authorization") ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const currentUserId = token ? sessions.get(token) : undefined;
    const body = typeof init?.body === "string" && init.body.length > 0
      ? (JSON.parse(init.body) as Record<string, unknown>)
      : {};

    if (method === "HEAD" && u.pathname === "/") {
      return new Response(null, { status: 200, headers: { "content-type": "text/html" } });
    }
    if (method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }
    if (method === "GET" && u.pathname === "/") {
      unauthHits++;
      return new Response(
        `<html><body><a href="/login">Login</a><a href="/api/private">Private</a></body></html>`,
        { status: 200, headers: { "content-type": "text/html" } },
      );
    }
    if (method === "GET" && u.pathname === "/api/private") {
      if (!currentUserId) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401, headers: { "content-type": "application/json" } });
      return new Response(JSON.stringify({ userId: currentUserId, private: true }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "POST" && u.pathname === "/api/signup") {
      const id = `u_${nextUserId++}`;
      const email = String(body["email"] ?? "");
      const password = String(body["password"] ?? "");
      const tok = `tok_${id}_${Math.random().toString(36).slice(2, 12)}`;
      users.set(id, { id, email, password });
      sessions.set(tok, id);
      return new Response(JSON.stringify({ user: { id, email }, access_token: tok }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "GET" && u.pathname === "/api/me") {
      if (!currentUserId || !users.has(currentUserId)) {
        if (opts.keepSessionAfterDelete && token) {
          return new Response(JSON.stringify({ stillActive: true }), { status: 200, headers: { "content-type": "application/json" } });
        }
        return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({ id: currentUserId }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "POST" && u.pathname === "/api/notes") {
      if (!currentUserId) return new Response("unauthorized", { status: 401 });
      const id = `n_${nextNoteId++}`;
      const label = String(body["label"] ?? "note");
      notes.set(id, { id, ownerId: currentUserId, label });
      return new Response(JSON.stringify({ id, ownerId: currentUserId }), { status: 201, headers: { "content-type": "application/json" } });
    }
    const noteMatch = /^\/api\/notes\/([^/]+)$/.exec(u.pathname);
    if (noteMatch) {
      const id = noteMatch[1]!;
      const note = notes.get(id);
      if (!currentUserId) return new Response("unauthorized", { status: 401 });
      if (!note) return new Response("not found", { status: 404 });
      if (method === "GET") {
        if (!opts.leakCrossUser && note.ownerId !== currentUserId) {
          return new Response("forbidden", { status: 403 });
        }
        return new Response(JSON.stringify({ id: note.id, ownerId: note.ownerId, secretLabel: note.label }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "DELETE") {
        if (note.ownerId !== currentUserId) return new Response("forbidden", { status: 403 });
        notes.delete(id);
        return new Response(null, { status: 204 });
      }
    }
    if (method === "POST" && u.pathname === "/api/logout") {
      if (!opts.keepSessionAfterDelete) sessions.delete(token);
      return new Response(null, { status: 204 });
    }
    const userDelMatch = /^\/api\/users\/([^/]+)$/.exec(u.pathname);
    if (method === "DELETE" && userDelMatch) {
      if (opts.failDelete) return new Response(JSON.stringify({ error: "delete_failed" }), { status: 500 });
      const id = userDelMatch[1]!;
      users.delete(id);
      if (!opts.keepSessionAfterDelete) {
        for (const [t, uid] of sessions.entries()) {
          if (uid === id) sessions.delete(t);
        }
      }
      return new Response(null, { status: 204 });
    }
    return new Response("not found", { status: 404 });
  };

  return {
    transport,
    getState: () => ({ users: users.size, sessions: sessions.size, notes: notes.size, unauthHits }),
  };
}

test("conditional auth detects protected routes unauthenticated and refuses unauthorized account creation", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeScope(dir); // read-only, no temp_account_test
    const backend = createStatefulBackend();
    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport: backend.transport, resolveHost: async () => ["93.184.216.34"] },
    });

    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      targetUrl: "https://staging.acme-test.example",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      env: {},
      say: () => undefined,
    });

    assert.equal(result.conditionalAuth.startedUnauthenticated, true);
    assert.equal(result.conditionalAuth.assessment.needsAuthentication, true);
    assert.equal(result.conditionalAuth.strategy, "auth_required_not_authorized");
    assert.equal(result.conditionalAuth.tempAccountsUsed, 0);
    assert.equal(backend.getState().users, 0);
    assert.ok(backend.getState().unauthHits >= 1);

    // Client env token resolver rejects secret-class keys
    assert.throws(
      () => resolveClientEnvTokens({ USER_A_TOKEN: "sb_secret_abcdefghijklmnop" }),
      InvalidRequestError,
    );

    // MCP temp_account_run refuses without temp_account_test permission
    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath });
    const denied = await engine.callTool("temp_account_run", { scope_path: scopePath });
    assert.equal(denied.isError, true);
    assert.equal((denied.structuredContent?.["error"] as { code: string }).code, "ACTION_NOT_ALLOWED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ID-free audit automatically switches to client-provided env tokens when auth is needed", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeScope(dir);
    const backend = createStatefulBackend();
    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport: backend.transport, resolveHost: async () => ["93.184.216.34"] },
    });

    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      targetUrl: "https://staging.acme-test.example",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      env: { USER_A_TOKEN: "client_token_user_a_123456" },
      say: () => undefined,
    });

    assert.equal(result.conditionalAuth.startedUnauthenticated, true);
    assert.equal(result.conditionalAuth.strategy, "client_credentials");
    assert.equal(result.conditionalAuth.authenticatedTestingRan, true);
    assert.equal(result.conditionalAuth.tempAccountsUsed, 0);
    assert.equal(backend.getState().users, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ID-free audit provisions authorized temp accounts, detects cross-user IDOR, deletes everything, and verifies cleanup", async () => {
  const dir = makeTempDir();
  try {
    const tempPolicy = {
      max_accounts: 2,
      email_domain: "audit.acme-test.example",
      signup_url: "https://staging.acme-test.example/api/signup",
      logout_url: "https://staging.acme-test.example/api/logout",
      delete_url: "https://staging.acme-test.example/api/users/{id}",
      delete_method: "DELETE",
      profile_url: "https://staging.acme-test.example/api/me",
      test_data_create_url: "https://staging.acme-test.example/api/notes",
      test_data_delete_url: "https://staging.acme-test.example/api/notes/{id}",
    };
    const scopePath = writeScope(dir, {
      allowed_actions: ["read", "temp_account_test"],
      temp_accounts: tempPolicy,
    });
    const backend = createStatefulBackend({ leakCrossUser: true });
    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport: backend.transport, resolveHost: async () => ["93.184.216.34"] },
    });

    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      targetUrl: "https://staging.acme-test.example",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      tempAuthTransport: backend.transport,
      tempAuthResolveHost: async () => ["93.184.216.34"],
      env: {},
      say: () => undefined,
    });

    assert.equal(result.conditionalAuth.strategy, "temp_accounts");
    assert.equal(result.conditionalAuth.authenticatedTestingRan, true);
    assert.equal(result.conditionalAuth.tempAccountsUsed, 2);
    assert.equal(result.conditionalAuth.cleanup?.accountsCreated, 2);
    assert.equal(result.conditionalAuth.cleanup?.accountsDeleted, 2);
    assert.equal(result.conditionalAuth.cleanup?.testDataDeleted, 2);
    assert.equal(result.conditionalAuth.cleanup?.sessionsRevoked, 2);
    assert.equal(result.conditionalAuth.cleanup?.fullyClean, true);

    // Backend state must be completely clean (0 leftover users, sessions, or notes)
    assert.deepEqual(
      { users: backend.getState().users, sessions: backend.getState().sessions, notes: backend.getState().notes },
      { users: 0, sessions: 0, notes: 0 },
    );

    // Report must include the cross-user isolation leak finding detected with the temp accounts
    const reportJson = JSON.parse(readFileSync(result.reportPath, "utf8")) as { phasesRun: string[]; findings: Array<{ phase: string }> };
    assert.ok(reportJson.phasesRun.includes("isolation"));
    assert.ok(reportJson.findings.some((f) => f.phase === "isolation"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("temp account lifecycle reports incomplete cleanup honestly and blocks log/security deletion", async () => {
  const scope = parseScope(makeScopeObject({
    allowed_actions: ["read", "temp_account_test"],
    temp_accounts: {
      max_accounts: 1,
      email_domain: "audit.acme-test.example",
      signup_url: "https://staging.acme-test.example/api/signup",
      logout_url: "https://staging.acme-test.example/api/logout",
      delete_url: "https://staging.acme-test.example/api/users/{id}",
      profile_url: "https://staging.acme-test.example/api/me",
    },
  }));

  // 1. Must refuse delete_url targeting audit logs / security records
  await assert.rejects(
    () => runWithTempAccounts(
      {
        scope,
        policy: { ...scope.temp_accounts!, delete_url: "https://staging.acme-test.example/api/audit_logs/{id}" },
        transport: createStatefulBackend().transport,
        resolveHost: async () => ["93.184.216.34"],
      },
      async () => "ok",
    ),
    ActionNotAllowedError,
  );

  // 2. Cleanup runs in finally even when authenticated test throws, and reports unremoved items honestly
  const failingBackend = createStatefulBackend({ failDelete: true, keepSessionAfterDelete: true });
  const lifecycle = await runWithTempAccounts(
    {
      scope,
      policy: scope.temp_accounts!,
      transport: failingBackend.transport,
      resolveHost: async () => ["93.184.216.34"],
    },
    async () => {
      throw new Error("boom during authenticated check");
    },
  );
  assert.ok(lifecycle.error instanceof Error);
  assert.equal(lifecycle.cleanup.attempted, true);
  assert.equal(lifecycle.cleanup.accountsCreated, 1);
  assert.equal(lifecycle.cleanup.accountsDeleted, 0);
  assert.equal(lifecycle.cleanup.accountsUnremoved.length, 1);
  assert.ok(lifecycle.cleanup.sessionsUnrevoked.length >= 1);
  assert.equal(lifecycle.cleanup.fullyClean, false);
  assert.equal(lifecycle.cleanup.verificationChecks.some((c) => !c.verified), true);

  // 3. auth_lifecycle_assess detects 401/403 from anon results
  const assessed = detectAuthRequirement({
    targetOrigin: "https://staging.acme-test.example",
    anon: {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 1, cap: 10 },
      projects: [{
        ref: "abcdefghijklmnopqrst",
        url: "https://abcdefghijklmnopqrst.supabase.co",
        keyStatus: "accepted",
        results: [{
          kind: "table",
          name: "orders",
          verdict: "NOT_READABLE",
          outcome: "unauthorized",
          httpStatus: 401,
          returned: null,
          correlationIds: [],
        }],
      }],
      summary: { tested: 1, readable: 0, notReadable: 1, inconclusive: 0 },
      notTested: [],
    } as unknown as Parameters<typeof detectAuthRequirement>[0]["anon"] & object,
  });
  assert.equal(assessed.needsAuthentication, true);
  assert.equal(assessed.unauthenticatedStatuses.unauthorized, 1);

  // Regression: hosting/WAF anti-bot challenge 403 must be classified as blocked with UNKNOWN auth state (never "not needed").
  const wafOnly = detectAuthRequirement({
    targetOrigin: "https://any-book.vercel.app",
    webObservations: [
      {
        path: "/",
        headStatus: 403,
        optionsStatus: 403,
        headerNames: ["server", "x-vercel-challenge-token", "x-vercel-mitigated"],
      },
    ],
  });
  assert.equal(wafOnly.auditStatus, "blocked");
  assert.equal(wafOnly.authRequirement, "unknown");
  assert.equal(wafOnly.needsAuthentication, "unknown");
  assert.equal(wafOnly.wafChallengeDetected, true);
  assert.match(wafOnly.reasons.join(" "), /anti-bot challenge/i);
  assert.ok(wafOnly.nextSteps.some((s) => /allowlist/i.test(s)));
  assert.ok(wafOnly.nextSteps.some((s) => /staging/i.test(s)));
});
