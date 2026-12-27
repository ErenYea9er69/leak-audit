import assert from "node:assert/strict";
import test from "node:test";
import { buildAttackPlan } from "../../src/agent/planner.js";
import {
  analyzeOpenApiSpec,
  buildFirestoreProbe,
  classifyFirestoreResponse,
  classifyGraphqlIntrospection,
  classifyPublicBucketListing,
} from "../../src/adapters/backends.js";
import {
  analyzeJwtClaims,
  analyzeOAuthAuthorizeUrl,
  compareEnumerationResponses,
  evaluateLogoutInvalidation,
} from "../../src/auth/flows.js";
import {
  classifyCapturedRequests,
  crawlWithBrowser,
  extractKeysFromJsonText,
  extractQueryKeys,
} from "../../src/browser/crawler.js";
import { extractVendorEventsFromRequests } from "../../src/egress/capture.js";
import { buildAutoIsolationConfig } from "../../src/isolation/auto.js";
import { describeKeyCapability } from "../../src/secrets/capability.js";

test("Section A: browser request classifier & graceful Playwright fallback", async () => {
  const keys = extractKeysFromJsonText(JSON.stringify({ user: { email: "a@b.test", token: "secret" }, id: 1 }));
  assert.ok(keys.includes("email"));
  assert.ok(keys.includes("token"));
  assert.ok(!keys.includes("secret"), "must extract field names only, never values");
  assert.deepEqual(extractQueryKeys("https://app.example/api?user_id=12&page=1"), ["user_id", "page"]);

  const classified = classifyCapturedRequests([
    { url: "https://app.example/api/chat", method: "POST", resourceType: "fetch", queryKeys: [], bodyKeys: ["prompt"], hasAuthHeader: false, hasCookie: false },
    { url: "https://app.example/mcp/sse", method: "GET", resourceType: "fetch", queryKeys: [], bodyKeys: [], hasAuthHeader: false, hasCookie: false },
    { url: "https://app.example/graphql", method: "POST", resourceType: "fetch", queryKeys: [], bodyKeys: ["query"], hasAuthHeader: false, hasCookie: false },
    { url: "https://mybucket.s3.amazonaws.com/file.png", method: "GET", resourceType: "image", queryKeys: [], bodyKeys: [], hasAuthHeader: false, hasCookie: false },
    { url: "wss://app.example/ws", method: "GET", resourceType: "websocket", queryKeys: [], bodyKeys: [], hasAuthHeader: false, hasCookie: false },
  ]);
  assert.equal(classified.aiEndpoints.length, 1);
  assert.equal(classified.mcpEndpoints.length, 1);
  assert.equal(classified.graphqlEndpoints.length, 1);
  assert.equal(classified.storageUrls.length, 1);
  assert.equal(classified.wsUrls.length, 1);

  const missing = await crawlWithBrowser({
    startUrl: "https://app.example",
    loadPlaywright: async () => { throw new Error("not installed"); },
  });
  assert.equal(missing.available, false);
  assert.match(missing.reason ?? "", /Playwright/);
});

test("Section B: multi-backend adapters classify Firestore, GraphQL, OpenAPI, and S3 listings", () => {
  const probe = buildFirestoreProbe("demo-proj", "users");
  assert.match(probe.url, /pageSize=1/);

  const fbFinding = classifyFirestoreResponse(
    "demo-proj",
    "users",
    200,
    JSON.stringify({ documents: [{ fields: { email: { stringValue: "x@y.z" }, name: { stringValue: "A" } } }] }),
  );
  assert.equal(fbFinding?.severity, "critical");
  assert.ok(!fbFinding?.detail.includes("x@y.z"), "must not leak document values");

  const gqlFinding = classifyGraphqlIntrospection(
    "https://app.example/graphql",
    200,
    JSON.stringify({ data: { __schema: { mutationType: { name: "Mutation" }, types: [{ name: "User" }, { name: "__Schema" }] } } }),
  );
  assert.equal(gqlFinding?.code, "graphql_introspection_enabled");
  assert.equal(gqlFinding?.severity, "medium");

  const openapi = analyzeOpenApiSpec(
    "https://app.example/openapi.json",
    JSON.stringify({
      paths: {
        "/admin/users": { get: {} },
        "/health": { get: {} },
      },
    }),
  );
  assert.equal(openapi.operations.length, 2);
  assert.ok(openapi.findings.some((f) => f.code === "openapi_sensitive_route_no_security"));

  const s3 = classifyPublicBucketListing(
    "https://demo.s3.amazonaws.com/",
    "s3",
    200,
    "<ListBucketResult><Contents><Key>backups/dump.sql</Key></Contents></ListBucketResult>",
  );
  assert.equal(s3?.severity, "critical");
});

test("Section B: auto isolation builder derives horizontal, vertical, and bypass probes from captured GETs", () => {
  const auto = buildAutoIsolationConfig({
    appOrigin: "https://app.example",
    accountARequests: [
      { url: "https://app.example/api/orders/12345", method: "GET", resourceType: "fetch", queryKeys: [], bodyKeys: [], hasAuthHeader: true, hasCookie: false },
      { url: "https://app.example/api/admin/users", method: "GET", resourceType: "fetch", queryKeys: [], bodyKeys: [], hasAuthHeader: true, hasCookie: false },
      { url: "https://app.example/api/profile", method: "GET", resourceType: "fetch", queryKeys: [], bodyKeys: [], hasAuthHeader: true, hasCookie: false },
      { url: "https://app.example/api/orders", method: "POST", resourceType: "fetch", queryKeys: [], bodyKeys: ["total"], hasAuthHeader: true, hasCookie: false },
    ],
  });
  assert.equal(auto.horizontalCount, 1);
  assert.equal(auto.verticalCount, 1);
  assert.equal(auto.bypassCount, 1);
  assert.equal(auto.skippedNonGet, 1);
});

test("Section C: guard-wrapped attack planner chains discovered backends and endpoints safely", () => {
  const plan = buildAttackPlan({
    targetOrigin: "https://app.example",
    inventory: {
      target: { url: "https://app.example", host: "app.example" },
      secretClassKeys: [],
      backends: {
        supabase: [{
          ref: "abcdefghijklmnopqrst",
          customDomainSuspected: false,
          scope: "in_scope",
          publishableKeys: [{ format: "sb_publishable", class: "publishable", length: 24, where: "app.js" }],
          pairing: ["only-project"],
          refMismatch: false,
        }],
        firebase: [{
          projectId: "demo-fb",
          storageBucket: "demo-fb.appspot.com",
          hasApiKey: true,
          where: "app.js",
          scope: "out_of_scope",
        }],
        apis: [],
      },
      routes: {
        pages: [{ path: "/admin/users", via: ["link"] }],
        apiPaths: [{ path: "/api/chat", mentions: 1 }],
        serverActions: [],
        graphql: [{ path: "/graphql", status: "present", httpStatus: 200 }],
        robotsDisallow: [],
        sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 },
      },
    },
    extraEndpoints: { mcp: ["https://app.example/mcp"] },
  });
  const kinds = new Set(plan.actions.map((a) => a.kind));
  assert.ok(kinds.has("probe_supabase_anon"));
  assert.ok(kinds.has("probe_firebase_firestore"));
  assert.ok(kinds.has("probe_graphql_introspection"));
  assert.ok(kinds.has("probe_mcp_endpoint"));
  assert.ok(kinds.has("probe_ai_route_auth"));
  assert.ok(kinds.has("probe_admin_route"));
  assert.ok(plan.actions.every((a) => a.readOnly === true));
  assert.equal(plan.actions[0]!.kind, "probe_supabase_anon");
});

test("Section D: egress capture, auth lifecycle checks, and key capability descriptors", () => {
  const events = extractVendorEventsFromRequests("https://app.example", [
    { url: "https://api.mixpanel.com/track", method: "POST", resourceType: "fetch", queryKeys: [], bodyKeys: ["email", "session_id"], hasAuthHeader: false, hasCookie: false },
    { url: "https://app.example/api/me", method: "GET", resourceType: "fetch", queryKeys: ["id"], bodyKeys: [], hasAuthHeader: true, hasCookie: false },
  ]);
  assert.equal(events.length, 1);
  assert.equal(events[0]!.vendor, "mixpanel");
  assert.deepEqual(events[0]!.fields, ["email", "session_id"]);

  const b64 = (obj: object) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const badJwt = `${b64({ alg: "none", typ: "JWT" })}.${b64({ sub: "u1" })}.sig`;
  const jwtFindings = analyzeJwtClaims("cookie:session", badJwt);
  assert.ok(jwtFindings.some((f) => f.code === "jwt_alg_none" && f.severity === "critical"));
  assert.ok(jwtFindings.some((f) => f.code === "jwt_missing_exp"));

  assert.equal(evaluateLogoutInvalidation("/api/me", 200)?.severity, "high");
  assert.equal(evaluateLogoutInvalidation("/api/me", 401), null);

  const oauthFindings = analyzeOAuthAuthorizeUrl(
    "https://idp.example/authorize?redirect_uri=https://evil.example/cb",
    "https://app.example",
  );
  assert.ok(oauthFindings.some((f) => f.code === "oauth_missing_or_weak_state"));
  assert.ok(oauthFindings.some((f) => f.code === "oauth_cross_origin_redirect_uri"));

  assert.ok(compareEnumerationResponses("/api/login", { status: 200, bodyLength: 100 }, { status: 404, bodyLength: 100 }));
  assert.equal(describeKeyCapability("google_api_key_check_gemini_capability").blastRadius, "billing");
  assert.equal(describeKeyCapability("supabase_publishable_key").blastRadius, "public_by_design");
});
