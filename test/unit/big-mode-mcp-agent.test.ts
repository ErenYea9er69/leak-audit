import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { runAiAgentLoop } from "../../src/agent/executor.js";
import { createLlmClient, resolveLlmConfig } from "../../src/agent/llm.js";
import { runBigModeAudit } from "../../src/audit/command.js";
import {
  ActionNotAllowedError,
  AuthorizationMissingError,
  KillSwitchError,
  OutOfScopeError,
  ScopeNotFoundError,
  WindowExpiredError,
  WindowNotOpenError,
} from "../../src/errors.js";
import { createBigModeMcpEngine, runMcpStdioServer } from "../../src/mcp/server.js";
import { createSessionAuth, verifyScopeAuthorization } from "../../src/security/auth-context.js";

const CLI_PATH = resolve("dist/src/cli.js");

function makeTempDir(prefix = "leak-audit-test-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeScope(dir: string, overrides: Record<string, unknown> = {}): string {
  const now = Date.now();
  const scope = {
    version: 1,
    authorization: {
      owner_name: "Acme Test Owner",
      owner_email: "owner@acme-test.example",
      permission_ref: "SOW-TEST-2027-01",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 86_400_000).toISOString(),
    },
    environment: "staging",
    targets: {
      hosts: ["staging.acme-test.example"],
      api_bases: [],
      supabase_projects: [],
    },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 50, max_requests_per_second: 5 },
    emergency_contact: {
      name: "Acme Test Owner",
      email: "owner@acme-test.example",
    },
    ...overrides,
  };
  const scopePath = join(dir, "scope.json");
  writeFileSync(scopePath, `${JSON.stringify(scope, null, 2)}\n`);
  return scopePath;
}

function runCli(args: string[], env: NodeJS.ProcessEnv = process.env): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveDone) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d: Buffer) => { stderr += d.toString("utf8"); });
    child.on("close", (code) => resolveDone({ code, stdout, stderr }));
  });
}

test("quick mode and self-check bypass are completely removed", async () => {
  assert.equal(existsSync(resolve("src/anon/quick.ts")), false);
  assert.equal(existsSync(resolve("src/anon/quick-url.ts")), false);

  const quickRes = await runCli(["quick"]);
  assert.equal(quickRes.code, 2);
  assert.match(quickRes.stderr, /unknown command: quick/i);

  for (const cmd of ["audit", "recon", "web", "report"]) {
    const res = await runCli([cmd, "https://staging.acme-test.example"]);
    assert.notEqual(res.code, 0, `${cmd} must reject bare URLs without real scope.json`);
    assert.equal(res.code, 10, `${cmd} must return SCOPE_NOT_FOUND (10) instead of fabricating a self-scope`);
  }
});

test("auth and verification gates enforce scope, window, kill switch, actions, and MCP bearer token", () => {
  const dir = makeTempDir();
  try {
    assert.throws(() => verifyScopeAuthorization(join(dir, "missing.json")), ScopeNotFoundError);

    const expiredPath = writeScope(dir, {
      authorization: {
        owner_name: "Acme Test Owner",
        owner_email: "owner@acme-test.example",
        permission_ref: "SOW-TEST-2027-01",
        granted_on: new Date(Date.now() - 11 * 86_400_000).toISOString().slice(0, 10),
      },
      window: {
        start: new Date(Date.now() - 10 * 86_400_000).toISOString(),
        end: new Date(Date.now() - 86_400_000).toISOString(),
      },
    });
    assert.throws(() => verifyScopeAuthorization(expiredPath), WindowExpiredError);

    const invalidAuthDatePath = writeScope(dir, {
      window: {
        start: new Date(Date.now() - 10 * 86_400_000).toISOString(),
        end: new Date(Date.now() - 86_400_000).toISOString(),
      },
    });
    assert.throws(() => verifyScopeAuthorization(invalidAuthDatePath), AuthorizationMissingError);

    const futurePath = writeScope(dir, {
      window: {
        start: new Date(Date.now() + 86_400_000).toISOString(),
        end: new Date(Date.now() + 2 * 86_400_000).toISOString(),
      },
    });
    assert.throws(() => verifyScopeAuthorization(futurePath), WindowNotOpenError);

    const validPath = writeScope(dir);
    assert.throws(
      () => verifyScopeAuthorization(validPath, { targetUrl: "https://other.example" }),
      OutOfScopeError,
    );
    assert.throws(
      () => verifyScopeAuthorization(validPath, { requiredActions: ["canary_write"] }),
      ActionNotAllowedError,
    );

    const verified = verifyScopeAuthorization(validPath, { targetUrl: "https://staging.acme-test.example" });
    assert.equal(verified.summary.ownerName, "Acme Test Owner");
    assert.equal(verified.summary.windowOpen, true);

    writeFileSync(join(dir, "STOP"), "stop");
    assert.throws(() => verifyScopeAuthorization(validPath), KillSwitchError);

    assert.throws(() => createSessionAuth({ requireAuth: true, authTokenEnv: "MISSING_TOKEN", env: {} }), AuthorizationMissingError);
    const auth = createSessionAuth({ requireAuth: true, authTokenEnv: "MCP_TOK", env: { MCP_TOK: "s3cr3t-token-value" } });
    assert.equal(auth.authenticated, false);
    assert.throws(() => auth.verify("wrong-token"), AuthorizationMissingError);
    assert.equal(auth.authenticated, false);
    auth.verify("Bearer s3cr3t-token-value");
    assert.equal(auth.authenticated, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP server exposes Big Mode tools over stdio (NDJSON & Content-Length) with auth, real execution, and error handling", async () => {
  const dir = makeTempDir();
  try {
    // Prepare real repo fixture files for real analysis tools
    const envFile = join(dir, ".env.sample");
    writeFileSync(envFile, `OPENROUTER_API_KEY=sk-or-v1-${"ab12cd34".repeat(4)}\n`);
    const pkgFile = join(dir, "package.json");
    writeFileSync(pkgFile, JSON.stringify({ name: "demo-app", scripts: { postinstall: "node -e \"process.exit(0)\"" } }));
    const lockFile = join(dir, "package-lock.json");
    writeFileSync(lockFile, JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "demo-app" }, "node_modules/next": { version: "15.1.0" } } }));
    const advFile = join(dir, "advisories.json");
    writeFileSync(advFile, JSON.stringify([{ id: "GHSA-test-9999", ecosystem: "npm", package: "next", vulnerableBelow: "15.2.3", severity: "critical", kev: true, summary: "Critical framework flaw", fixedIn: "15.2.3" }]));
    const scopePath = join(dir, "scope.json");

    // 1. Test stdio transport via Content-Length framing in-process
    const inp = new PassThrough();
    const out = new PassThrough();
    let outBuf = "";
    out.on("data", (d: Buffer) => { outBuf += d.toString("utf8"); });
    const serverPromise = runMcpStdioServer(
      { requireAuth: true, authTokenEnv: "TEST_MCP_TOKEN", env: { TEST_MCP_TOKEN: "top-secret-tok" } },
      inp,
      out,
    );
    const sendFramed = (obj: unknown): void => {
      const body = JSON.stringify(obj);
      inp.write(`Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`);
    };
    sendFramed({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", _meta: { authorization: "Bearer wrong" } } });
    sendFramed({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26", _meta: { authorization: "Bearer top-secret-tok" } } });
    sendFramed({ jsonrpc: "2.0", id: 3, method: "tools/list" });
    inp.end();
    await serverPromise;

    assert.match(outBuf, /Content-Length:/);
    assert.match(outBuf, /-32001/);
    assert.match(outBuf, /stranger-test-big-mode/);
    assert.match(outBuf, /audit_big_mode/);
    assert.doesNotMatch(outBuf, /"name":"quick"/);

    // 2. Test spawned CLI MCP server over NDJSON with full real workflow
    const child = spawn(process.execPath, [CLI_PATH, "mcp", "--require-auth"], {
      env: { ...process.env, STRANGER_TEST_MCP_TOKEN: "live-stdio-token" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const responses = new Map<number, { result?: Record<string, unknown>; error?: Record<string, unknown> }>();
    let lineBuf = "";
    let waiters: Array<() => void> = [];
    child.stdout.on("data", (d: Buffer) => {
      lineBuf += d.toString("utf8");
      for (;;) {
        const nl = lineBuf.indexOf("\n");
        if (nl < 0) break;
        const line = lineBuf.slice(0, nl).trim();
        lineBuf = lineBuf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as { id?: number; method?: string; result?: Record<string, unknown>; error?: Record<string, unknown> };
        if (typeof msg.id === "number") {
          responses.set(msg.id, msg);
          const pending = waiters;
          waiters = [];
          pending.forEach((fn) => fn());
        }
      }
    });
    const rpc = async (id: number, method: string, params?: Record<string, unknown>) => {
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
      while (!responses.has(id)) {
        await new Promise<void>((r) => waiters.push(r));
      }
      return responses.get(id)!;
    };

    try {
      const initRes = await rpc(1, "initialize", { protocolVersion: "2025-03-26" });
      assert.equal((initRes.result?.["serverInfo"] as { name: string }).name, "stranger-test-big-mode");

      // Unauthenticated call must fail BEFORE schema validation
      const unauthCall = await rpc(2, "tools/call", { name: "scope_verify", arguments: { bad: 1 } });
      assert.equal(unauthCall.result?.["isError"], true);
      assert.equal(((unauthCall.result?.["structuredContent"] as { error: { code: string } }).error).code, "AUTHORIZATION_MISSING");

      // Authenticate and create real scope
      const initScope = await rpc(3, "tools/call", {
        name: "scope_init",
        _meta: { authorization: "Bearer live-stdio-token" },
        arguments: {
          target_url: "https://staging.acme-test.example",
          owner_name: "Acme Owner",
          owner_email: "owner@acme-test.example",
          permission_ref: "SOW-REAL-2027",
          environment: "staging",
          out_path: scopePath,
        },
      });
      assert.equal(initScope.result?.["isError"], false);

      // Verify and bind scope
      const verifyRes = await rpc(4, "tools/call", { name: "scope_verify", arguments: { scope_path: scopePath, bind_session: true } });
      assert.equal(verifyRes.result?.["isError"], false);

      // Invalid arguments return typed retryable USAGE error
      const badArgs = await rpc(5, "tools/call", { name: "guard_check", arguments: { method: "GET", url: "https://staging.acme-test.example", extra: true } });
      assert.equal(badArgs.result?.["isError"], true);
      const badErr = (badArgs.result?.["structuredContent"] as { error: { code: string; retryable: boolean } }).error;
      assert.equal(badErr.code, "USAGE");
      assert.equal(badErr.retryable, true);

      // Real secrets scan (no raw key leaked!)
      const secRes = await rpc(6, "tools/call", { name: "secrets_scan", arguments: { repo_paths: [envFile] } });
      assert.equal(secRes.result?.["isError"], false);
      const secText = JSON.stringify(secRes.result?.["structuredContent"]);
      assert.doesNotMatch(secText, /sk-or-v1-ab12cd34/);
      assert.match(secText, /openrouter_api_key/);
      const secPath = (secRes.result?.["structuredContent"] as { outPath: string }).outPath;

      // Real deps scan
      const depRes = await rpc(7, "tools/call", {
        name: "deps_supply_chain",
        arguments: { package_jsons: [pkgFile], lockfiles: [lockFile], advisories_path: advFile },
      });
      assert.equal(depRes.result?.["isError"], false);
      const depPath = (depRes.result?.["structuredContent"] as { outPath: string }).outPath;

      // Build unified report
      const reportPath = join(dir, "unified.report.json");
      const repRes = await rpc(8, "tools/call", {
        name: "report_build",
        arguments: { secrets: secPath, deps: depPath, format: "json", out_path: reportPath },
      });
      assert.equal(repRes.result?.["isError"], false);
      const reportData = JSON.parse(readFileSync(reportPath, "utf8")) as { counts: { total: number; bySeverity: { critical: number } }; phasesRun: string[] };
      assert.ok(reportData.counts.total >= 2);
      assert.equal(reportData.counts.bySeverity.critical, 2);
      assert.ok(reportData.phasesRun.includes("secrets"));
      assert.ok(reportData.phasesRun.includes("deps"));

      // Export SARIF
      const sarifRes = await rpc(9, "tools/call", { name: "sarif_export", arguments: { report_path: reportPath, fail_on: "critical" } });
      assert.equal(sarifRes.result?.["isError"], false);
      assert.equal((sarifRes.result?.["structuredContent"] as { gateFailed: boolean }).gateFailed, true);

      // Guard policy check (allow GET in scope, deny POST on read-only scope)
      const allowRes = await rpc(10, "tools/call", { name: "guard_check", arguments: { method: "GET", url: "https://staging.acme-test.example/" } });
      assert.equal(allowRes.result?.["isError"], false);
      const denyRes = await rpc(11, "tools/call", { name: "guard_check", arguments: { method: "POST", url: "https://staging.acme-test.example/" } });
      assert.equal(denyRes.result?.["isError"], true);
      assert.equal(((denyRes.result?.["structuredContent"] as { error: { code: string } }).error).code, "ACTION_NOT_ALLOWED");
    } finally {
      child.stdin.end();
      await new Promise<void>((r) => child.on("close", () => r()));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Big Mode end-to-end audit runs through real guard, recorder, ledger, and verifies hash chain", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeScope(dir);
    const repoEnv = join(dir, ".env.prod");
    writeFileSync(repoEnv, `GROQ_API_KEY=gsk_${"z9y8x7w6".repeat(3)}\n`);
    const fakeTransport: typeof fetch = async (url, init) => {
      const u = new URL(String(url));
      const method = init?.method ?? "GET";
      if (method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: { "content-type": "text/html", "set-cookie": "session_id=abc123; Path=/" },
        });
      }
      if (method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: { "access-control-allow-origin": "https://stranger-test.invalid", "access-control-allow-credentials": "true" },
        });
      }
      if (u.pathname === "/") {
        return new Response("<html><head><title>App</title></head><body><a href='/pricing'>Pricing</a></body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain" } });
    };

    const verified = verifyScopeAuthorization(scopePath, {
      guardOptions: { transport: fakeTransport, resolveHost: async () => ["93.184.216.34"] },
    });
    const result = await runBigModeAudit({
      scope: verified.scope,
      scopePath: verified.scopePath,
      guard: verified.guard,
      targetUrl: "https://staging.acme-test.example",
      args: ["--no-browser", "--no-dns", "--secrets-repo", repoEnv, "--format", "json"],
      say: () => undefined,
    });

    assert.equal(result.exitCode, 0);
    assert.ok(result.ran.includes("recon"));
    assert.ok(result.ran.includes("web"));
    assert.ok(result.ran.includes("auth"));
    assert.ok(result.ran.includes("secrets"));
    assert.ok((result.reportSummary?.counts.total ?? 0) >= 3);

    // Verify ledger hash chain via MCP evidence_verify tool
    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath });
    const verifyRes = await engine.callTool("evidence_verify", { scope_path: scopePath });
    assert.equal(verifyRes.isError, false);
    assert.equal(verifyRes.structuredContent?.["ok"], true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AI execution loop handles retry-with-adjusted-params, duplicate blocking, unknown tool refusal, and stopping conditions", async () => {
  const dir = makeTempDir();
  try {
    const scopePath = writeScope(dir);
    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath });
    let turn = 0;
    const seenPrompts: string[] = [];

    const mockServer = createServer(async (req, res) => {
      let body = "";
      for await (const chunk of req) body += chunk.toString("utf8");
      const parsed = JSON.parse(body) as { messages: Array<{ role: string; content: string }> };
      seenPrompts.push(parsed.messages.map((m) => m.content).join("\n"));
      turn++;

      let decision: Record<string, unknown>;
      if (turn === 1) {
        // Deliberately try an invalid param (retryable USAGE error)
        decision = {
          thought: "Testing guard check with bad parameter first.",
          status: "continue",
          sufficiency: "insufficient",
          needsMoreInfo: true,
          reason: "Verify scope rules before concluding.",
          nextAction: { tool: "guard_check", arguments: { scope_path: scopePath, method: "GET", url: "https://staging.acme-test.example/", bogus_param: 1 }, isRetryWithAdjustedParams: false },
        };
      } else if (turn === 2) {
        // Retry with adjusted parameters (removes bogus_param)
        decision = {
          thought: "Previous call failed with USAGE because bogus_param is not allowed. Retry without it.",
          status: "continue",
          sufficiency: "insufficient",
          needsMoreInfo: true,
          reason: "Fix invalid schema argument and retry.",
          nextAction: { tool: "guard_check", arguments: { scope_path: scopePath, method: "GET", url: "https://staging.acme-test.example/" }, isRetryWithAdjustedParams: true },
        };
      } else if (turn === 3) {
        // Attempt duplicate identical call (must be blocked by executor!)
        decision = {
          thought: "Try calling guard_check again with same args.",
          status: "continue",
          sufficiency: "partial",
          needsMoreInfo: true,
          reason: "Checking duplicate protection.",
          nextAction: { tool: "guard_check", arguments: { scope_path: scopePath, method: "GET", url: "https://staging.acme-test.example/" }, isRetryWithAdjustedParams: false },
        };
      } else if (turn === 4) {
        // Attempt forbidden recursive self-call (must be blocked!)
        decision = {
          thought: "Try calling ai_agent_run recursively.",
          status: "continue",
          sufficiency: "partial",
          needsMoreInfo: true,
          reason: "Testing allowlist boundary.",
          nextAction: { tool: "ai_agent_run", arguments: { goal: "recurse" }, isRetryWithAdjustedParams: false },
        };
      } else {
        decision = {
          thought: "All checks completed and blocked duplicate/recursive calls confirmed.",
          status: "stop",
          sufficiency: "sufficient",
          needsMoreInfo: false,
          reason: "guard_check succeeded with adjusted parameters after USAGE error.",
          finalSummary: "Verified guard policy for GET https://staging.acme-test.example/ after correcting parameters.",
        };
      }

      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        model: "local-protocol-test",
        choices: [{ message: { content: JSON.stringify(decision) } }],
        usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 },
      }));
    });

    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r));
    const addr = mockServer.address() as { port: number };
    try {
      const llm = createLlmClient({
        provider: "openai-compatible",
        baseUrl: `http://127.0.0.1:${addr.port}`,
        apiKey: "test-local-key",
        model: "local-protocol-test",
      });
      const result = await runAiAgentLoop({
        goal: "Verify guard allows GET to staging.acme-test.example",
        scopePath,
        llm,
        maxSteps: 8,
        invoker: {
          listToolDescriptors: () => engine.listTools(),
          callTool: (name, args) => engine.callTool(name, args),
        },
      });
      assert.equal(result.status, "completed");
      assert.equal(result.stopReason, "goal_satisfied");
      assert.equal(result.toolsSucceeded, 1);
      assert.equal(result.toolsFailed, 2); // bogus_param + recursive unknown tool
      assert.equal(result.duplicatesBlocked, 1);
      assert.match(seenPrompts[1]!, /USAGE/);
      assert.match(seenPrompts[3]!, /DUPLICATE_CALL_BLOCKED/);
      assert.match(seenPrompts[4]!, /UNKNOWN_TOOL/);
    } finally {
      mockServer.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AI execution loop runs end-to-end against live Groq LLM API with real files and MCP tools", async (t) => {
  if (!process.env["GROQ_API_KEY"]) {
    t.skip("GROQ_API_KEY not set");
    return;
  }
  const dir = makeTempDir();
  try {
    const scopePath = writeScope(dir);
    const envFile = join(dir, ".env.sample");
    writeFileSync(envFile, `OPENROUTER_API_KEY=sk-or-v1-${"de56fa78".repeat(4)}\n`);
    const engine = createBigModeMcpEngine({ defaultScopePath: scopePath });
    const llm = createLlmClient(resolveLlmConfig());
    const seenEvents: string[] = [];

    const result = await runAiAgentLoop({
      goal: `Verify the scope at ${scopePath}, scan ${envFile} for exposed secrets with secrets_scan, build a unified JSON report with report_build using the secrets output path, and then stop with a concise summary listing the finding kind (never any raw key).`,
      scopePath,
      llm,
      maxSteps: 6,
      invoker: {
        listToolDescriptors: () => engine.listTools(),
        callTool: (name, args) => engine.callTool(name, args),
      },
      onEvent: (e) => { seenEvents.push(`${e.step}:${e.type}`); },
    });

    assert.equal(result.status, "completed", `expected completed, got ${result.status} (${result.stopReason}): ${result.errors.join("; ")}`);
    assert.ok(result.toolsSucceeded >= 2, `expected at least 2 tool calls, got ${result.toolsSucceeded}`);
    assert.match(result.finalSummary, /openrouter/i);
    assert.doesNotMatch(result.finalSummary, /sk-or-v1-de56fa78/);
    assert.ok(seenEvents.some((e) => e.endsWith(":auth_verified")));
    assert.ok(seenEvents.some((e) => e.endsWith(":completed")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
