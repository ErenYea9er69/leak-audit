import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  UsageError,
  analyzeBundleTokenStorage,
  analyzeCacheHeaders,
  analyzeServerJwtAndAuth,
  analyzeSetCookieHeaders,
  createGuard,
  createLedger,
  createRecorder,
  createRedactor,
  parseScope,
  runAuth,
  summarizeAuth,
} from "../src/index.js";
import { authCommand } from "../src/auth/command.js";
import { routeTransport } from "./helpers/pgrst-standin.js";

const HOST = "app.auth-test.example";
const BASE = `https://${HOST}`;

function makeScope() {
  const now = Date.now();
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Auth Test Owner",
      owner_email: "owner@auth-test.example",
      permission_ref: "TEST-AUTH-2026",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: { hosts: [HOST], api_bases: [], supabase_projects: [] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 100, max_requests_per_second: 5 },
    emergency_contact: { name: "Ops Contact", email: "ops@auth-test.example", phone: "+21620123456" },
  });
}

describe("Phase 10 auth & session (cookies, cache, JWT, middleware-only, rate-limit)", () => {
  let server: Server;
  let baseUrl: string;
  let tmpDir: string;
  let rlCount = 0;

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-auth-"));
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/account") {
        res.writeHead(200, {
          "content-type": "application/json",
          "set-cookie": "session_id=SECRET_COOKIE_VAL_12345; Path=/; SameSite=None",
          "cache-control": "public, max-age=300",
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (url.pathname === "/api/login-check") {
        rlCount++;
        if (rlCount >= 3) {
          res.writeHead(429, { "content-type": "application/json", "retry-after": "60" });
          res.end(JSON.stringify({ error: "too_many_requests" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (url.pathname === "/api/no-rl") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  after(async () => {
    await new Promise<void>((ok) => server.close(() => ok()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("analyzes cookie flags without storing cookie values, and flags unsafe cache headers", () => {
    const ck = analyzeSetCookieHeaders(`${BASE}/account`, ["sb-access-token=RAW_SECRET_999; Path=/"]);
    assert.equal(ck.cookies[0]!.httpOnly, false);
    assert.equal(ck.cookies[0]!.secure, false);
    assert.equal(ck.findings.length, 3);
    assert.ok(!JSON.stringify(ck).includes("RAW_SECRET_999"));

    assert.equal(analyzeCacheHeaders(`${BASE}/account`, { "cache-control": "private, no-store" }).length, 0);
    assert.equal(analyzeCacheHeaders(`${BASE}/account`, { "cache-control": "public, max-age=60" })[0]!.severity, "high");
  });

  it("detects Web Storage tokens, JWT decode-without-verify, weak options, user_metadata, and middleware-only handlers", () => {
    const bundleFindings = analyzeBundleTokenStorage([
      { name: "app.js", content: `localStorage.setItem("sb-auth-token", tok);` },
    ]);
    assert.equal(bundleFindings.length, 1);

    const serverFindings = analyzeServerJwtAndAuth([
      { name: "src/lib/jwt.ts", content: `export function read(t: string) { return jwt.decode(t); }` },
      { name: "src/lib/weak.ts", content: `jwtVerify(t, key, { algorithms: ["none"] });` },
      { name: "src/lib/meta.ts", content: `if (user.user_metadata.role === "admin") return true;` },
      { name: "app/api/users/route.ts", content: `export async function GET() { return supabase.from("users").select("*"); }` },
      { name: "app/api/safe/route.ts", content: `export async function GET() { const u = await supabase.auth.getUser(); if (!u) return null; return supabase.from("users").select("*"); }` },
    ]);
    const codes = new Set(serverFindings.map((f) => f.code));
    assert.ok(codes.has("jwt_decode_without_verify"));
    assert.ok(codes.has("jwt_weak_verification_option"));
    assert.ok(codes.has("trusts_user_metadata_claim"));
    assert.ok(codes.has("handler_missing_auth_check"));
    assert.ok(!serverFindings.some((f) => f.file === "app/api/safe/route.ts"));
  });

  it("runs live cookie, cache, and bounded rate-limit probes through guard and ledger", async () => {
    const scope = makeScope();
    const transport = routeTransport({ [HOST]: baseUrl });
    const guard = createGuard(scope, { transport, sleep: async () => undefined });
    const redactor = createRedactor();
    const ledger = createLedger(scope, { dir: join(tmpDir, "ledger-auth"), redactor });
    const recorder = createRecorder(guard, ledger);

    const report = await runAuth({
      guard,
      recorder,
      redactor,
      ledger,
      inspectUrls: [`${BASE}/account`],
      rateLimitUrls: [`${BASE}/api/login-check`, `${BASE}/api/no-rl`],
      rateLimitAttempts: 4,
    });

    assert.equal(ledger.verify().ok, true);
    assert.equal(report.rateLimits.find((r) => r.url.endsWith("/login-check"))?.saw429, true);
    assert.equal(report.rateLimits.find((r) => r.url.endsWith("/no-rl"))?.saw429, false);
    assert.ok(report.findings.some((f) => f.code === "no_rate_limit_observed"));
    assert.ok(report.findings.some((f) => f.code === "cookie_missing_httponly"));
    assert.ok(report.findings.some((f) => f.code === "missing_private_cache_control"));
    assert.ok(!JSON.stringify(report).includes("SECRET_COOKIE_VAL_12345"));
    assert.match(summarizeAuth(report), /auth/);
  });

  it("runs auth CLI command and refuses bad flags", async () => {
    const srvFile = join(tmpDir, "route.ts");
    const outFile = join(tmpDir, "out.auth.json");
    writeFileSync(srvFile, `export async function GET() { return jwt.decode("x"); }\n`);
    const code = await authCommand(join(tmpDir, "scope.json"), ["--server", srvFile, "--out", outFile], [], () => undefined);
    assert.equal(code, 0);
    const written = JSON.parse(readFileSync(outFile, "utf8")) as { summary: { totalFindings: number } };
    assert.ok(written.summary.totalFindings >= 1);
    await assert.rejects(authCommand(join(tmpDir, "scope.json"), ["--bogus"], [], () => undefined), UsageError);
  });
});
