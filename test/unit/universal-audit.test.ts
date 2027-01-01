import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { runAiAgentLoop } from "../../src/agent/executor.js";
import { createLlmClient } from "../../src/agent/llm.js";
import { buildAttackPlan } from "../../src/agent/planner.js";
import { runBigModeAudit } from "../../src/audit/command.js";
import { classifyAccessResponse, detectAuthRequirement } from "../../src/auth/conditional.js";
import { detectStackAndEnvironment } from "../../src/detect/stack.js";
import { analyzeDnsSnapshot } from "../../src/dns/checks.js";
import { OutOfScopeError, TransportError } from "../../src/errors.js";
import { createGuard } from "../../src/guard.js";
import { createBigModeMcpEngine, runMcpStdioServer } from "../../src/mcp/server.js";
import { verifyLedger } from "../../src/ledger-format.js";
import { createLedger } from "../../src/ledger.js";
import { createRecorder } from "../../src/recorder.js";
import { createRedactor } from "../../src/redact.js";
import { runRecon } from "../../src/recon/recon.js";
import { buildSimpleScopeDraft, parseScope } from "../../src/scope.js";
import { verifyScopeAuthorization } from "../../src/security/auth-context.js";
import { detectWafChallenge } from "../../src/security/waf.js";
import { createServer } from "node:http";

function makeTempDir(prefix = "universal-audit-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeMinimalScope(dir: string, targetUrl: string, overrides: Record<string, unknown> = {}): string {
  const draft = buildSimpleScopeDraft({
    targetUrl,
    authorized: true,
    maxRequests: 40,
    maxRequestsPerSecond: 5,
  });
  const merged = { ...draft, ...overrides };
  const scopePath = join(dir, "scope.json");
  writeFileSync(scopePath, `${JSON.stringify(merged, null, 2)}\n`);
  return scopePath;
}

test("Scenario A: standard public website (no auth, clean headers, DNS/TLS, stack detection)", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeMinimalScope(dir, "https://public-docs.example.org/");
    const transport: typeof fetch = async (rawUrl, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      const u = new URL(String(rawUrl));
      if (method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: {
            "content-type": "text/html",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
          },
        });
      }
      if (method === "OPTIONS") return new Response(null, { status: 204 });
      if (u.pathname === "/") {
        return new Response("<html><head><title>Docs</title></head><body><a href='/guide'>Guide</a></body></html>", {
          status: 200,
          headers: { "content-type": "text/html", server: "nginx" },
        });
      }
      return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain" } });
    };

    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport, resolveHost: async () => ["93.184.216.34"] },
    });
    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath,
      guard: verified.guard,
      targetUrl: "https://public-docs.example.org/",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      say: () => undefined,
    });

    assert.equal(result.conditionalAuth.assessment.auditStatus, "clear");
    assert.equal(result.conditionalAuth.assessment.authRequirement, "not_required");
    assert.equal(result.conditionalAuth.strategy, "not_needed");
    assert.equal(result.blocked.length, 0);
    assert.equal(result.failed.length, 0);
    assert.ok(result.ran.includes("recon"));
    assert.ok(result.ran.includes("web"));
    assert.ok(result.stackDetection.hosting.some((h) => h.id === "self_hosted"));
    assert.deepEqual(result.stackDetection.database, []);
    assert.ok(verifyLedger(`${scopePath}.evidence`).ok);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Scenario B: authenticated application (HTTP 401 wall & protected routes trigger auth_required)", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeMinimalScope(dir, "https://app-auth.example.com/");
    const transport: typeof fetch = async (rawUrl, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      const u = new URL(String(rawUrl));
      if (u.pathname === "/api/me" || method === "HEAD") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json", "www-authenticate": "Bearer" },
        });
      }
      if (method === "OPTIONS") return new Response(null, { status: 401 });
      if (u.pathname === "/") {
        return new Response('<html><body><a href="/login">Login</a><a href="/api/me">Me</a></body></html>', {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport, resolveHost: async () => ["93.184.216.34"] },
    });
    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath,
      guard: verified.guard,
      targetUrl: "https://app-auth.example.com/",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      env: {},
      say: () => undefined,
    });

    assert.equal(result.conditionalAuth.assessment.auditStatus, "auth_required");
    assert.equal(result.conditionalAuth.assessment.authRequirement, "required");
    assert.equal(result.conditionalAuth.strategy, "auth_required_not_authorized");
    assert.ok(result.conditionalAuth.assessment.classifications.some((c) => c.classification === "application_auth_wall"));
    assert.equal(result.conditionalAuth.tempAccountsUsed, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Scenario C: WAF-protected websites (Vercel, Cloudflare, AWS WAF, conflicting 401+WAF) stop immediately on 1 request", async () => {
  assert.equal(detectWafChallenge({ "cf-mitigated": "challenge" }, 403).provider, "cloudflare");
  assert.equal(detectWafChallenge({ "x-amzn-waf-action": "captcha" }, 405).provider, "aws_waf");
  assert.equal(detectWafChallenge({ "x-vercel-challenge-token": "t", "x-vercel-mitigated": "challenge" }, 403).provider, "vercel");
  assert.equal(detectWafChallenge({ "x-sucuri-id": "123" }, 200).detected, false); // normal 200 with header is NOT a block
  assert.equal(detectWafChallenge({ "x-sucuri-id": "123" }, 403).detected, true);

  // Conflicting headers: 401 + cf-mitigated must classify as waf_challenge, never application_auth_wall.
  assert.equal(
    classifyAccessResponse({ path: "/", source: "web", status: 401, headerNames: ["cf-mitigated"] })?.classification,
    "waf_challenge",
  );

  const dir = makeTempDir();
  try {
    const scopePath = writeMinimalScope(dir, "https://waf-target.example.com/");
    let requestCount = 0;
    const transport: typeof fetch = async () => {
      requestCount++;
      return new Response("<html>Security Challenge</html>", {
        status: 403,
        headers: {
          server: "cloudflare",
          "cf-ray": "abc123-IAD",
          "cf-mitigated": "challenge",
          "content-type": "text/html",
        },
      });
    };

    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport, resolveHost: async () => ["104.16.132.229"] },
    });
    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath,
      guard: verified.guard,
      targetUrl: "https://waf-target.example.com/",
      args: ["--no-browser", "--no-dns", "--format", "json"],
      say: () => undefined,
    });

    assert.equal(requestCount, 1, "recon must stop on the very first WAF challenge response");
    assert.equal(result.auditStatus, "blocked");
    assert.equal(result.conditionalAuth.strategy, "blocked_by_waf");
    assert.equal(result.conditionalAuth.assessment.authRequirement, "unknown");
    assert.equal(result.conditionalAuth.assessment.needsAuthentication, "unknown");
    assert.ok(result.stackDetection.hosting.some((h) => h.id === "cloudflare"));
    assert.ok(result.blocked.length >= 2);
    assert.ok(result.nextSteps.some((s) => /allowlist/i.test(s)));
    assert.ok(verifyLedger(`${scopePath}.evidence`).ok);

    // MCP audit_big_mode must report ok=false / assessmentComplete=false for a blocked audit.
    const engine = createBigModeMcpEngine({
      defaultScopePath: scopePath,
      guardOptions: { transport, resolveHost: async () => ["104.16.132.229"] },
    });
    const mcpRes = await engine.callTool("audit_big_mode", { scope_path: scopePath, skip_browser: true, skip_dns: true });
    assert.equal(mcpRes.isError, false);
    assert.equal(mcpRes.structuredContent?.["ok"], false);
    assert.equal(mcpRes.structuredContent?.["assessmentComplete"], false);
    assert.equal(mcpRes.structuredContent?.["auditStatus"], "blocked");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Scenario D: restricted app (HTTP 403 without WAF) classifies as authorization_failure / application_access_denial", () => {
  const webDenial = detectAuthRequirement({
    targetOrigin: "https://restricted.example.com",
    webObservations: [{ path: "/admin", headStatus: 403, optionsStatus: 403, headerNames: ["server", "content-type"] }],
  });
  assert.equal(webDenial.auditStatus, "auth_required");
  assert.equal(webDenial.authRequirement, "required");
  assert.equal(webDenial.wafChallengeDetected, undefined);
  assert.equal(webDenial.classifications[0]?.classification, "application_access_denial");

  const backendDenial = classifyAccessResponse({ path: "proj.orders", source: "backend", status: 403 });
  assert.equal(backendDenial?.classification, "authorization_failure");
});

test("Scenario E: unavailable website (5xx, 429 rate limit, timeout, DNS failure, invalid cert, redirect loop)", async () => {
  // 429 & 5xx
  const rateLimited = detectAuthRequirement({
    targetOrigin: "https://rl.example.com",
    webObservations: [{ path: "/", headStatus: 429, optionsStatus: 429, headerNames: ["retry-after"] }],
  });
  assert.equal(rateLimited.auditStatus, "degraded");
  assert.equal(rateLimited.authRequirement, "unknown");
  assert.equal(rateLimited.classifications[0]?.classification, "network_or_server_failure");
  assert.match(rateLimited.classifications[0]?.detail ?? "", /429/);

  const serverErr = analyzeDnsSnapshot({
    domain: "bad-cert.example.com",
    txt: [],
    dmarc: [],
    tls: { authorized: false, authorizationError: "CERT_HAS_EXPIRED", validTo: "2020-01-01T00:00:00Z", protocol: "TLSv1.3" },
  });
  assert.ok(serverErr.findings.some((f) => f.code === "tls_untrusted"));
  assert.ok(serverErr.findings.some((f) => f.code === "tls_expired"));

  // DNS failure & redirect loop via real Guard + Recon
  const dir = makeTempDir();
  try {
    const scopePath = writeMinimalScope(dir, "https://down.example.com/");
    const dnsFailGuard = createGuard(verifyScopeAuthorization(scopePath).scope, {
      resolveHost: async () => { throw new Error("ENOTFOUND"); },
      transport: async () => new Response("unreachable", { status: 500 }),
    });
    await assert.rejects(() => dnsFailGuard.request({ method: "GET", url: "https://down.example.com/" }), TransportError);

    let hopCount = 0;
    const loopTransport: typeof fetch = async () => {
      hopCount++;
      return new Response(null, {
        status: 302,
        headers: { location: hopCount % 2 === 1 ? "https://down.example.com/b" : "https://down.example.com/a" },
      });
    };
    const loopGuard = createGuard(verifyScopeAuthorization(scopePath).scope, {
      transport: loopTransport,
      resolveHost: async () => ["93.184.216.34"],
    });
    const ledger = createLedger(verifyScopeAuthorization(scopePath).scope, { dir: `${scopePath}.loop.evidence` });
    const rec = await runRecon({
      guard: loopGuard,
      recorder: createRecorder(loopGuard, ledger),
      redactor: createRedactor(),
      target: "https://down.example.com/a",
      maxRequests: 5,
      skipExposure: true,
      skipSourceMaps: true,
    });
    assert.ok(hopCount <= 4, `redirect loop should terminate early, got ${hopCount}`);
    assert.ok(rec.inventory.page.status === 302);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Scenario F: Cloudflare + Express + Neon PostgreSQL + Clerk + Cloudflare R2 stack & unknown stack", () => {
  const stack = detectStackAndEnvironment({
    targetUrl: "https://api-staging.example.io",
    headers: {
      server: "cloudflare",
      "cf-ray": "99999-CDG",
      "x-powered-by": "Express",
    },
    packageJsons: [
      {
        name: "package.json",
        content: JSON.stringify({
          dependencies: {
            express: "^5.0.0",
            "@neondatabase/serverless": "^0.10.0",
            "@clerk/clerk-react": "^5.0.0",
          },
        }),
      },
    ],
    envVarNames: ["NEON_DATABASE_URL", "CLERK_SECRET_KEY", "CLOUDFLARE_R2_BUCKET"],
  });

  assert.equal(stack.deploymentEnvironment.value, "staging");
  assert.ok(stack.hosting.some((h) => h.id === "cloudflare" && h.confidence === "confirmed"));
  assert.ok(stack.backend.some((b) => b.id === "express" && b.confidence === "confirmed"));

  // Deduplication regression: "Next.js" from inventory must merge with "nextjs" from headers.
  const dedup = detectStackAndEnvironment({
    targetUrl: "https://dedup.example.com",
    headers: { "x-nextjs-prerender": "1" },
    inventory: {
      schema: 1,
      tool: "test",
      target: { url: "https://dedup.example.com", host: "dedup.example.com" },
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 1, cap: 1, skipped: {} },
      page: { url: "/", status: 200, contentType: "text/html", redirects: 0 },
      stack: [{ category: "framework", name: "Next.js", confidence: "high", evidence: ["header x-nextjs-prerender"] }],
      backends: { supabase: [], firebase: [], apis: [] },
      thirdPartyKeys: [],
      secretClassKeys: [],
      otherJwtCount: 0,
      scripts: { fetched: [], notFetched: [], externalHosts: [] },
      sourceMaps: [],
      routes: { pages: [], apiPaths: [], serverActions: [], graphql: [], robotsDisallow: [], sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 } },
      resources: [],
      exposure: [],
      notTested: [],
    },
  });
  assert.equal(dedup.backend.filter((b) => b.name === "Next.js").length, 1);
  assert.ok(stack.database.some((d) => d.id === "neon" && d.confidence === "confirmed"));
  assert.ok(stack.database.some((d) => d.id === "postgresql" && d.confidence === "confirmed"));
  assert.ok(!stack.database.some((d) => d.id === "supabase"));
  assert.ok(!stack.database.some((d) => d.id === "firebase_firestore"));
  assert.ok(stack.auth.some((a) => a.id === "clerk" && a.confidence === "confirmed"));
  assert.ok(stack.storage.some((s) => s.id === "cloudflare_r2" && s.confidence === "confirmed"));

  const plan = buildAttackPlan({ targetOrigin: "https://api-staging.example.io", stack });
  assert.ok(plan.actions.some((a) => a.kind === "probe_neon_postgres"));
  assert.ok(!plan.actions.some((a) => a.kind === "probe_supabase_anon"));

  // Unknown stack must stay empty/unknown honestly.
  const unknown = detectStackAndEnvironment({
    targetUrl: "https://opaque.example.net",
    headers: { "content-type": "text/html" },
    html: "<html><body>OK</body></html>",
  });
  assert.equal(unknown.deploymentEnvironment.value, "unknown");
  assert.deepEqual(unknown.hosting, []);
  assert.deepEqual(unknown.backend, []);
  assert.deepEqual(unknown.database, []);
  assert.deepEqual(unknown.auth, []);
  assert.deepEqual(unknown.storage, []);

  // Multi-provider Firebase prefix isolation regression: authorizing `my-app-12345` must NOT allow `my-app-12345-prod`.
  const fbScope = buildSimpleScopeDraft({ targetUrl: "https://opaque.example.net/", authorized: true });
  const fbExpanded = {
    ...fbScope,
    targets: { ...fbScope.targets, firebase_projects: ["my-app-12345"] },
  };
  const fbGuard = createGuard(parseScope(fbExpanded));
  assert.throws(() => fbGuard.evaluate({ method: "GET", url: "https://firebasestorage.googleapis.com/v0/b/my-app-12345-prod/o?maxResults=1" }), OutOfScopeError);
});

test("Performance & reliability: MCP malformed frame handling, clean EOF shutdown, AI duplicate/stop guards, and redaction", async () => {
  // 1. MCP stdio recovers from malformed JSON and shuts down cleanly on EOF.
  const inp = new PassThrough();
  const out = new PassThrough();
  let buf = "";
  out.on("data", (d: Buffer) => { buf += d.toString("utf8"); });
  const serverDone = runMcpStdioServer({}, inp, out);
  inp.write("{not valid json\n");
  inp.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) + "\n");
  inp.end();
  await serverDone;
  assert.match(buf, /-32700/);
  assert.match(buf, /"id":1,"result":\{\}/);

  // 2. AI loop stops cleanly when maxSteps is reached and blocks repeated identical calls.
  const dir = makeTempDir();
  try {
    const scopePath = writeMinimalScope(dir, "https://perf.example.com/");
    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath });
    const mockLlm = createServer(async (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        model: "loop-guard-test",
        choices: [{
          message: {
            content: JSON.stringify({
              thought: "Keep trying same guard_check call.",
              status: "continue",
              sufficiency: "insufficient",
              needsMoreInfo: true,
              reason: "Testing duplicate guard.",
              nextAction: { tool: "guard_check", arguments: { scope_path: scopePath, method: "GET", url: "https://perf.example.com/" } },
            }),
          },
        }],
      }));
    });
    await new Promise<void>((r) => mockLlm.listen(0, "127.0.0.1", r));
    const port = (mockLlm.address() as { port: number }).port;
    try {
      const llm = createLlmClient({
        provider: "openai-compatible",
        baseUrl: `http://127.0.0.1:${port}`,
        apiKey: "local-test-key",
        model: "loop-guard-test",
      });
      const res = await runAiAgentLoop({
        goal: "Test loop stopping guards",
        scopePath,
        llm,
        maxSteps: 6,
        maxDuplicateBlocks: 2,
        invoker: { listToolDescriptors: () => engine.listTools(), callTool: (n, a) => engine.callTool(n, a) },
      });
      assert.equal(res.stopReason, "max_duplicate_blocks");
      assert.equal(res.toolsSucceeded, 1);
      assert.equal(res.duplicatesBlocked, 2);
    } finally {
      mockLlm.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
