import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runBigModeAudit } from "../../src/audit/command.js";
import { OutOfScopeError } from "../../src/errors.js";
import { analyzeFirebaseRulesSource, runFirebaseAudit } from "../../src/firebase/audit.js";
import { createGuard } from "../../src/guard.js";
import { analyzeIdentifierExposure, runSyntheticCrudIsolation } from "../../src/idor/analyze.js";
import { createLedger } from "../../src/ledger.js";
import { createBigModeMcpEngine } from "../../src/mcp/server.js";
import { createRecorder } from "../../src/recorder.js";
import { createRedactor } from "../../src/redact.js";
import type { Inventory } from "../../src/recon/inventory.js";
import { buildSimpleScopeDraft, parseScope } from "../../src/scope.js";
import { verifyScopeAuthorization } from "../../src/security/auth-context.js";
import { expandFirstPartyBackendScope } from "../../src/security/first-party-scope.js";

function makeTempDir(): string {
  return mkdtempSync(join(tmpdir(), "leak-audit-backend-idor-"));
}

function makeInventoryFixture(): Inventory {
  return {
    schema: 1,
    tool: "stranger-test 0.8.0",
    target: { url: "https://app.example/", host: "app.example" },
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    complete: true,
    requests: { attempted: 1, cap: 10, skipped: {} },
    page: { url: "https://app.example/", status: 200, contentType: "text/html", redirects: 0 },
    stack: [],
    backends: {
      supabase: [
        {
          ref: "abcdefghijklmnopqrst",
          url: "https://abcdefghijklmnopqrst.supabase.co",
          customDomainSuspected: false,
          publishableKeys: [{ format: "sb_publishable", class: "publishable", length: 42, where: "/app.js" }],
          pairing: ["claim"],
          refMismatch: false,
          scope: "out_of_scope",
        },
      ],
      firebase: [
        { projectId: "my-app-12345", storageBucket: "my-app-12345.firebasestorage.app", hasApiKey: true, where: "/_next/static/app.js", scope: "out_of_scope" },
        // Mismatched bucket must NOT be added to scope automatically.
        { projectId: "my-app-12345", storageBucket: "unrelated-bucket-999.appspot.com", hasApiKey: false, where: "/_next/static/other.js", scope: "out_of_scope" },
      ],
      apis: [],
    },
    thirdPartyKeys: [],
    secretClassKeys: [],
    otherJwtCount: 0,
    scripts: { fetched: [], notFetched: [], externalHosts: [] },
    sourceMaps: [],
    routes: {
      pages: [
        { path: "/orders/12345", via: ["link"] },
        { path: "/users/[userId]/profile", via: ["script"] },
      ],
      apiPaths: [
        { path: "/api/books/550e8400-e29b-41d4-a716-446655440000", mentions: 1 },
        { path: "/api/tenants/:tenantId/messages/:messageId", mentions: 2 },
      ],
      serverActions: [],
      graphql: [],
      robotsDisallow: [],
      sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 },
    },
    resources: [
      { kind: "firestore_collection", name: "custom_books", origins: ["bundle"], mentions: 1, ops: ["getDocs"], via: ["call"] },
      { kind: "firebase_storage_path", name: "uploads/private", origins: ["bundle"], mentions: 1, ops: ["getDownloadURL"], via: ["call"] },
      { kind: "table", name: "orders", origins: ["bundle"], mentions: 1, ops: ["select"], via: ["call"] },
    ],
    exposure: [],
    notTested: [],
  };
}

test("first-party scope expansion adds exact verified backends with provenance and isolates neighbors", () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const baseScope = buildSimpleScopeDraft({ targetUrl: "https://app.example/", authorized: true });
    const inv = makeInventoryFixture();

    const expanded = expandFirstPartyBackendScope(baseScope, inv, { scopePath });
    assert.equal(expanded.expanded, true);
    assert.deepEqual(expanded.scope.targets.firebase_projects, ["my-app-12345"]);
    assert.deepEqual(expanded.scope.targets.firebase_buckets, ["my-app-12345.firebasestorage.app"]);
    assert.deepEqual(expanded.scope.targets.supabase_projects, ["abcdefghijklmnopqrst"]);
    assert.equal(expanded.added.length, 3);
    assert.ok(expanded.allEvidence.every((e) => e.source.length > 0));

    // Exact isolation: unrelated bucket, neighboring project, and unmentioned Supabase ref stay OUT_OF_SCOPE.
    const guard = createGuard(expanded.scope, {
      transport: async () => new Response("{}", { status: 403 }),
      resolveHost: async () => ["142.250.185.74"],
    });
    assert.doesNotThrow(() =>
      guard.evaluate({ method: "GET", url: "https://firestore.googleapis.com/v1/projects/my-app-12345/databases/(default)/documents/custom_books?pageSize=1" }),
    );
    assert.doesNotThrow(() =>
      guard.evaluate({ method: "GET", url: "https://firebasestorage.googleapis.com/v0/b/my-app-12345.firebasestorage.app/o?maxResults=1" }),
    );
    assert.throws(
      () => guard.evaluate({ method: "GET", url: "https://firestore.googleapis.com/v1/projects/my-app-12345-prod/databases/(default)/documents/users?pageSize=1" }),
      OutOfScopeError,
    );
    assert.throws(
      () => guard.evaluate({ method: "GET", url: "https://firebasestorage.googleapis.com/v0/b/unrelated-bucket-999.appspot.com/o?maxResults=1" }),
      OutOfScopeError,
    );
    assert.throws(
      () => guard.evaluate({ method: "GET", url: "https://firebasestorage.googleapis.com/v0/b/my-app-12345-backup.appspot.com/o?maxResults=1" }),
      OutOfScopeError,
    );

    // Persisted scope file preserves valid schema and provenance.
    const reloaded = parseScope(JSON.parse(readFileSync(scopePath, "utf8")));
    assert.deepEqual(reloaded.first_party_evidence?.length, 3);

    // Disabled flag refuses automatic expansion.
    const optedOut = parseScope({
      ...JSON.parse(readFileSync(scopePath, "utf8")),
      authorization: { authorized: true, authorized_at: new Date().toISOString(), include_first_party_backends: false },
      targets: { hosts: ["app.example"], api_bases: [], supabase_projects: [], firebase_projects: [], firebase_buckets: [] },
      first_party_evidence: [],
    });
    const noExpand = expandFirstPartyBackendScope(optedOut, inv);
    assert.equal(noExpand.expanded, false);
    assert.equal(noExpand.scope.targets.firebase_projects.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("analyzeIdentifierExposure catalogs identifiers without scoring exposure alone as a vulnerability", () => {
  const report = analyzeIdentifierExposure(makeInventoryFixture(), [
    { location: "/api/profile", fields: ["user_id", "org_id", "displayName"] },
  ]);
  assert.ok(report.totalIdentifiers >= 8);
  assert.equal(report.predictableCount, 1); // /orders/12345
  assert.ok(report.identifiers.every((i) => i.status === "exposed_identifier"));
  assert.ok(report.byKind["sequential_id"] === 1);
  assert.ok(report.byKind["uuid_pattern"] === 1);
  assert.ok(report.byKind["firestore_path"] === 1);
  assert.ok(report.byKind["storage_object"] !== undefined);
  assert.ok(report.byKind["user_id"] !== undefined);
  assert.ok(report.byKind["org_id"] !== undefined);
  assert.match(report.note, /NOT vulnerabilities by themselves/i);
});

test("runSyntheticCrudIsolation detects cross-account read/modify/mass-assign/delete/storage and verifies cleanup", async () => {
  const records = new Map<string, { owner: string; data: Record<string, unknown> }>();
  let nextId = 1;

  // Vulnerable mock backend fixture: lacks ownership enforcement on GET/PATCH/DELETE.
  const vulnerableTransport: typeof fetch = async (rawUrl, init) => {
    const u = new URL(String(rawUrl));
    const method = (init?.method ?? "GET").toUpperCase();
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const actor = auth.includes("tok-a") ? "user-a" : auth.includes("tok-b") ? "user-b" : "";
    if (!actor) return new Response("unauth", { status: 401 });

    if (u.pathname === "/api/items" && method === "POST") {
      const id = `syn-${nextId++}`;
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      records.set(id, { owner: actor, data: body });
      return new Response(JSON.stringify({ id }), { status: 201, headers: { "content-type": "application/json" } });
    }
    if (u.pathname === "/storage/user-a/private.pdf" && method === "GET") {
      return new Response("synthetic-file", { status: 200 });
    }
    const m = /^\/api\/items\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const rec = records.get(m[1]!);
      if (!rec) return new Response("not found", { status: 404 });
      if (method === "GET") return new Response(JSON.stringify(rec.data), { status: 200 });
      if (method === "PATCH") {
        rec.data = { ...rec.data, ...(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>) };
        return new Response(JSON.stringify(rec.data), { status: 200 });
      }
      if (method === "DELETE") {
        records.delete(m[1]!);
        return new Response(null, { status: 204 });
      }
    }
    return new Response("not found", { status: 404 });
  };

  const vulnReport = await runSyntheticCrudIsolation({
    accountAToken: "tok-a",
    accountBToken: "tok-b",
    accountAId: "user-a",
    accountBId: "user-b",
    createUrl: "https://fixture.example/api/items",
    itemUrlTemplate: "https://fixture.example/api/items/{id}",
    accountAStorageUrl: "https://fixture.example/storage/user-a/private.pdf",
    transport: vulnerableTransport,
  });
  assert.equal(vulnReport.summary.unauthorizedReads, 2); // record + storage
  assert.equal(vulnReport.summary.unauthorizedModifications, 2); // modify + mass assignment
  assert.equal(vulnReport.summary.unauthorizedDeletions, 1);
  assert.equal(vulnReport.cleanupVerified, true);
  assert.equal(records.size, 0);

  // Properly secured mock backend fixture: rejects all cross-account operations with 403.
  const securedRecords = new Map<string, { owner: string; data: Record<string, unknown> }>();
  const securedTransport: typeof fetch = async (rawUrl, init) => {
    const u = new URL(String(rawUrl));
    const method = (init?.method ?? "GET").toUpperCase();
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const actor = auth.includes("tok-a") ? "user-a" : auth.includes("tok-b") ? "user-b" : "";
    if (u.pathname === "/api/items" && method === "POST") {
      const id = `sec-${nextId++}`;
      securedRecords.set(id, { owner: actor, data: {} });
      return new Response(JSON.stringify({ id }), { status: 201, headers: { "content-type": "application/json" } });
    }
    if (u.pathname === "/storage/user-a/private.pdf" && method === "GET") {
      return actor === "user-a" ? new Response("ok", { status: 200 }) : new Response("forbidden", { status: 403 });
    }
    const m = /^\/api\/items\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const rec = securedRecords.get(m[1]!);
      if (!rec) return new Response("not found", { status: 404 });
      if (rec.owner !== actor) return new Response("forbidden", { status: 403 });
      if (method === "DELETE") {
        securedRecords.delete(m[1]!);
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify(rec.data), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const secReport = await runSyntheticCrudIsolation({
    accountAToken: "tok-a",
    accountBToken: "tok-b",
    accountAId: "user-a",
    accountBId: "user-b",
    createUrl: "https://fixture.example/api/items",
    itemUrlTemplate: "https://fixture.example/api/items/{id}",
    accountAStorageUrl: "https://fixture.example/storage/user-a/private.pdf",
    transport: securedTransport,
  });
  assert.equal(secReport.summary.unauthorizedReads, 0);
  assert.equal(secReport.summary.unauthorizedModifications, 0);
  assert.equal(secReport.summary.unauthorizedDeletions, 0);
  assert.equal(secReport.summary.properlyRejected, 5);
  assert.equal(secReport.cleanupVerified, true);
  assert.equal(securedRecords.size, 0);
});

test("Firebase Security Rules analyzer flags weak rules and never claims inspection without .rules files", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const scope = parseScope({
      ...buildSimpleScopeDraft({ targetUrl: "https://app.example/", authorized: true }),
      targets: {
        hosts: ["app.example"],
        api_bases: [],
        supabase_projects: [],
        firebase_projects: ["my-app-12345"],
        firebase_buckets: ["my-app-12345.firebasestorage.app"],
      },
    });
    writeFileSync(scopePath, `${JSON.stringify(scope, null, 2)}\n`);

    const weakRules = [
      { name: "firestore.rules", content: "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match /{document=**} { allow read, write: if true; } } }" },
      { name: "storage.rules", content: "rules_version = '2'; service firebase.storage { match /b/{b}/o { match /{allPaths=**} { allow read, write: if request.auth != null; } } }" },
    ];
    const staticFindings = analyzeFirebaseRulesSource(weakRules);
    assert.ok(staticFindings.some((f) => f.code === "firebase_rules_public_write" && f.severity === "critical"));
    assert.ok(staticFindings.some((f) => f.code === "firebase_rules_wildcard_auth_only" && f.severity === "high"));

    const guard = createGuard(scope, {
      transport: async () => new Response(JSON.stringify({ error: { status: "PERMISSION_DENIED" } }), { status: 403 }),
      resolveHost: async () => ["142.250.185.74"],
    });
    const ledger = createLedger(scope, { dir: `${scopePath}.evidence` });

    const withoutRules = await runFirebaseAudit({
      scope,
      guard,
      recorder: createRecorder(guard, ledger),
      redactor: createRedactor(),
      projectId: "my-app-12345",
      collections: ["books"],
    });
    assert.equal(withoutRules.rulesInspected, false);
    assert.ok(withoutRules.notTested.some((n) => /NOT claimed inspected/i.test(n)));

    const withRules = await runFirebaseAudit({
      scope,
      guard,
      recorder: createRecorder(guard, ledger),
      redactor: createRedactor(),
      projectId: "my-app-12345",
      collections: ["books"],
      rulesFiles: weakRules,
    });
    assert.equal(withRules.rulesInspected, true);
    assert.ok(withRules.checked.some((c) => c.kind === "rules_static"));
    assert.ok(withRules.findings.length >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Big Mode auto-expands first-party Firebase scope and exposes idor_analyze via MCP", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const scopeDraft = buildSimpleScopeDraft({
      targetUrl: "https://shop.example/",
      authorized: true,
      maxRequests: 40,
      maxRequestsPerSecond: 5,
    });
    writeFileSync(scopePath, `${JSON.stringify(scopeDraft, null, 2)}\n`);

    const firebaseCalls: string[] = [];
    const transport: typeof fetch = async (rawUrl) => {
      const u = new URL(String(rawUrl));
      if (u.hostname === "shop.example" && u.pathname === "/") {
        return new Response(
          `<html><script src="/app.js"></script></html>`,
          { status: 200, headers: { "content-type": "text/html", "x-vercel-id": "iad1::abc" } },
        );
      }
      if (u.hostname === "shop.example" && u.pathname === "/app.js") {
        return new Response(
          `const cfg = { projectId: "shop-auto-1", storageBucket: "shop-auto-1.firebasestorage.app", apiKey: "AIzaSyDummyPublicBrowserKey1234567890" }; collection(db, "orders"); fetch("/api/orders/101");`,
          { status: 200, headers: { "content-type": "application/javascript" } },
        );
      }
      if (u.hostname === "firestore.googleapis.com") {
        firebaseCalls.push(u.pathname);
        return new Response(JSON.stringify({ error: { status: "PERMISSION_DENIED" } }), { status: 403 });
      }
      if (u.hostname === "firebasestorage.googleapis.com") {
        firebaseCalls.push(u.pathname);
        return new Response(JSON.stringify({ error: { message: "Permission denied" } }), { status: 403 });
      }
      return new Response("not found", { status: 404 });
    };

    const guardOptions = { transport, resolveHost: async () => ["76.76.21.21"] };
    const verified = verifyScopeAuthorization(scopePath, { guardOptions });
    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      guardOptions,
      targetUrl: "https://shop.example/",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      say: () => undefined,
    });

    assert.ok((result.firstPartyAdded?.length ?? 0) >= 1);
    assert.ok(result.firstPartyAdded!.some((a) => a.kind === "firebase_project" && a.id === "shop-auto-1"));
    assert.equal(result.firebaseAssessment.requiresPermission, false);
    assert.ok(firebaseCalls.some((p) => p.includes("/projects/shop-auto-1/") && p.endsWith("/documents/orders")));
    assert.equal(firebaseCalls.some((p) => p.endsWith("/documents/users")), false);
    assert.ok(firebaseCalls.some((p) => p.includes("shop-auto-1.firebasestorage.app")));
    assert.ok(result.artifacts["idor"] !== undefined);

    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath, guardOptions });
    const idorRes = await engine.callTool("idor_analyze", {
      scope_path: scopePath,
      inventory_path: result.artifacts["inventory"],
    });
    assert.equal(idorRes.isError, false);
    assert.ok(Number((idorRes.structuredContent?.["report"] as { totalIdentifiers: number }).totalIdentifiers) >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reverse B->A IDOR, forged-owner creation, failed auth, expired sessions, and collection-level auth-only rules", async () => {
  const records = new Map<string, { owner: string; data: Record<string, unknown> }>();
  let nextId = 1;

  // Secured backend supporting reverse B->A, rejecting forged ownerId/userId, and enforcing expired token 401.
  const transport: typeof fetch = async (rawUrl, init) => {
    const u = new URL(String(rawUrl));
    const method = (init?.method ?? "GET").toUpperCase();
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    if (auth.includes("expired") || auth.includes("invalid")) {
      return new Response(JSON.stringify({ error: "token_expired" }), { status: 401 });
    }
    const actor = auth.includes("tok-a") ? "user-a" : auth.includes("tok-b") ? "user-b" : "";
    if (!actor) return new Response("unauth", { status: 401 });

    if (u.pathname === "/api/items" && method === "POST") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if ((body["ownerId"] && body["ownerId"] !== actor) || (body["userId"] && body["userId"] !== actor)) {
        return new Response(JSON.stringify({ error: "forbidden_owner_override" }), { status: 403 });
      }
      const id = `rev-${nextId++}`;
      records.set(id, { owner: actor, data: body });
      return new Response(JSON.stringify({ id }), { status: 201, headers: { "content-type": "application/json" } });
    }
    if (u.pathname === "/storage/user-a/doc.pdf" && method === "GET") {
      return actor === "user-a" ? new Response("ok", { status: 200 }) : new Response("forbidden", { status: 403 });
    }
    if (u.pathname === "/storage/user-b/doc.pdf" && method === "GET") {
      return actor === "user-b" ? new Response("ok", { status: 200 }) : new Response("forbidden", { status: 403 });
    }
    const m = /^\/api\/items\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const rec = records.get(m[1]!);
      if (!rec) return new Response("not found", { status: 404 });
      if (rec.owner !== actor) return new Response("forbidden", { status: 403 });
      if (method === "DELETE") {
        records.delete(m[1]!);
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify(rec.data), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const fullReport = await runSyntheticCrudIsolation({
    accountAToken: "tok-a",
    accountBToken: "tok-b",
    accountAId: "user-a",
    accountBId: "user-b",
    createUrl: "https://fixture.example/api/items",
    itemUrlTemplate: "https://fixture.example/api/items/{id}",
    accountAStorageUrl: "https://fixture.example/storage/user-a/doc.pdf",
    accountBStorageUrl: "https://fixture.example/storage/user-b/doc.pdf",
    includeReverse: true,
    transport,
  });
  assert.equal(fullReport.summary.unauthorizedReads, 0);
  assert.equal(fullReport.summary.unauthorizedModifications, 0);
  assert.equal(fullReport.summary.unauthorizedDeletions, 0);
  assert.equal(fullReport.summary.properlyRejected, 10);
  assert.equal(fullReport.cleanupVerified, true);
  assert.equal(records.size, 0);

  // Failed authentication / expired token creates 0 records and reports clean zero-residual state.
  const expiredReport = await runSyntheticCrudIsolation({
    accountAToken: "expired-token-a",
    accountBToken: "invalid-token-b",
    accountAId: "user-a",
    accountBId: "user-b",
    createUrl: "https://fixture.example/api/items",
    itemUrlTemplate: "https://fixture.example/api/items/{id}",
    includeReverse: true,
    transport,
  });
  assert.equal(expiredReport.syntheticRecordsCreated.length, 0);
  assert.equal(expiredReport.summary.unauthorizedReads, 0);
  assert.equal(expiredReport.summary.unauthorizedModifications, 0);
  assert.equal(expiredReport.summary.unauthorizedDeletions, 0);
  assert.equal(expiredReport.cleanupVerified, true);

  // Non-wildcard collection-level write rule without ownership check.
  const colRuleFindings = analyzeFirebaseRulesSource([
    { name: "firestore.rules", content: "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match /books/{bookId} { allow read, write: if request.auth != null; } } }" },
  ]);
  assert.ok(colRuleFindings.some((f) => f.code === "firebase_rules_collection_auth_only" && f.severity === "high"));
});

test("black-box Firebase audit never guesses collections by default and auth wall emits exact two-account prompt", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = join(dir, "scope.json");
    const scope = parseScope({
      ...buildSimpleScopeDraft({ targetUrl: "https://app.example/", authorized: true }),
      targets: {
        hosts: ["app.example"],
        api_bases: [],
        supabase_projects: [],
        firebase_projects: ["bb-app-12345"],
        firebase_buckets: ["bb-app-12345.firebasestorage.app"],
      },
    });
    writeFileSync(scopePath, `${JSON.stringify(scope, null, 2)}\n`);

    const requestedUrls: string[] = [];
    const guard = createGuard(scope, {
      transport: async (rawUrl) => {
        requestedUrls.push(String(rawUrl));
        return new Response(JSON.stringify({ error: { message: "Not found" } }), { status: 404 });
      },
      resolveHost: async () => ["142.250.185.74"],
    });
    const ledger = createLedger(scope, { dir: `${scopePath}.evidence` });

    // Default black-box mode: NO speculative collection guesses, only discovered bucket checked.
    const bbReport = await runFirebaseAudit({
      scope,
      guard,
      recorder: createRecorder(guard, ledger),
      redactor: createRedactor(),
      projectId: "bb-app-12345",
      storageBucket: "bb-app-12345.firebasestorage.app",
    });
    assert.equal(requestedUrls.some((u) => u.includes("firestore.googleapis.com")), false);
    assert.equal(requestedUrls.filter((u) => u.includes("firebasestorage.googleapis.com")).length, 1);
    assert.ok(bbReport.notTested.some((n) => /skipped speculative collection guessing/i.test(n)));
    assert.ok(bbReport.notTested.some((n) => /HTTP 403 on selected paths does NOT prove complete backend protection/i.test(n)));
    assert.ok(bbReport.notTested.some((n) => /HTTP 404.*does NOT prove secure access control/i.test(n)));

    // Genuine app auth wall emits exact two-account request message.
    const { detectAuthRequirement } = await import("../../src/auth/conditional.js");
    const wall = detectAuthRequirement({
      targetOrigin: "https://app.example",
      webObservations: [{ path: "/api/profile", headStatus: 401, optionsStatus: 401 }],
    });
    assert.equal(wall.authRequirement, "required");
    assert.ok(wall.nextSteps.includes("Public testing is complete. Authenticated testing requires two accounts. Please provide Account A and Account B through the secure credential input."));

    // WAF challenge must NOT ask for Account A / Account B.
    const waf = detectAuthRequirement({
      targetOrigin: "https://app.example",
      webObservations: [{ path: "/", headStatus: 403, optionsStatus: null, headerNames: ["x-vercel-challenge-token"] }],
    });
    assert.equal(waf.authRequirement, "unknown");
    assert.equal(waf.nextSteps.some((s) => /Account A and Account B/i.test(s)), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
