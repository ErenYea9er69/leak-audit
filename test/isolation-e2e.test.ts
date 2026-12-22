import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  InvalidRequestError,
  UsageError,
  createGuard,
  createLedger,
  createRecorder,
  createRedactor,
  loadIsolationConfig,
  parseIsolationConfig,
  runIsolation,
  summarizeIsolation,
  writeIsolationReportFile,
  type Inventory,
} from "../src/index.js";
import { isolateCommand } from "../src/isolation/command.js";
import { parseScope } from "../src/scope.js";
import { mintJwt, routeTransport } from "./helpers/pgrst-standin.js";

// End-to-end Phase 5 verification using REAL rows from test/real/data/titanic.csv (verified against SHA256SUMS),
// REAL HS256-signed JWTs, a REAL local HTTP server verifying JWT signatures and enforcing per-route access rules,
// the real Phase 1 guard, and the real Phase 2 append-only ledger.

const SECRET = "phase5-test-hmac-secret-do-not-use-in-prod-987654";
const REF = "strangertestisoflask";
const SUPABASE_HOST = `${REF}.supabase.co`;
const SUPABASE_URL = `https://${SUPABASE_HOST}`;
const APP_HOST = "app.iso-real.example";
const APP_URL = `https://${APP_HOST}`;

const ANON_KEY = mintJwt(SECRET, { role: "anon", ref: REF, iss: "supabase" });
const USER_A_JWT = mintJwt(SECRET, { role: "authenticated", sub: "user-a-001", org_id: "org-alpha", app_role: "member", ref: REF, iss: "supabase" });
const USER_B_JWT = mintJwt(SECRET, { role: "authenticated", sub: "user-b-002", org_id: "org-alpha", app_role: "member", ref: REF, iss: "supabase" });
const ADMIN_JWT = mintJwt(SECRET, { role: "authenticated", sub: "admin-001", org_id: "org-alpha", app_role: "admin", ref: REF, iss: "supabase" });
const TENANT_2_JWT = mintJwt(SECRET, { role: "authenticated", sub: "user-c-003", org_id: "org-beta", app_role: "member", ref: REF, iss: "supabase" });
const EXPIRED_JWT = mintJwt(SECRET, { role: "authenticated", sub: "user-expired", exp: Math.floor(Date.now() / 1000) - 3600, ref: REF, iss: "supabase" });
const SERVICE_ROLE_JWT = mintJwt(SECRET, { role: "service_role", ref: REF, iss: "supabase" });

interface PassengerRow {
  passenger_id: string;
  owner_id: string;
  org_id: string;
  name: string;
  sex: string;
  age: string;
  ticket: string;
}

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
      else inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

function loadRealPassengers(): PassengerRow[] {
  const dataDir = new URL("../../test/real/data/", import.meta.url);
  const sums = readFileSync(new URL("SHA256SUMS", dataDir), "utf8");
  const csvBuf = readFileSync(new URL("titanic.csv", dataDir));
  const actualHash = createHash("sha256").update(csvBuf).digest("hex");
  const expectedLine = sums.split(/\r?\n/).find((l) => l.endsWith("titanic.csv"));
  assert.ok(expectedLine?.startsWith(actualHash), "titanic.csv SHA-256 mismatch");

  const lines = csvBuf.toString("utf8").trim().split(/\r?\n/);
  const rows: PassengerRow[] = [];
  for (let i = 1; i <= 6; i++) {
    const cols = parseCsvLine(lines[i]!);
    const owner = i <= 2 ? "user-a-001" : i <= 4 ? "user-b-002" : "user-c-003";
    const org = i <= 4 ? "org-alpha" : "org-beta";
    rows.push({
      passenger_id: cols[0]!,
      owner_id: owner,
      org_id: org,
      name: cols[3]!,
      sex: cols[4]!,
      age: cols[5]!,
      ticket: cols[8]!,
    });
  }
  return rows;
}

function decodeVerified(authHeader: string | undefined): { ok: true; claims: Record<string, unknown> } | { ok: false; code: string } {
  const token = authHeader?.replace(/^Bearer /i, "") ?? "";
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, code: "PGRST301" };
  const [h, p] = parts as [string, string, string];
  const expected = mintJwt(SECRET, JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>);
  if (token !== expected) return { ok: false, code: "PGRST301" };
  const claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>;
  if (typeof claims["exp"] === "number" && claims["exp"] <= Math.floor(Date.now() / 1000)) return { ok: false, code: "PGRST303" };
  return { ok: true, claims };
}

function scopeForTest(maxRequests = 200) {
  const now = Date.now();
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Iso Test Owner",
      owner_email: "owner@iso-real.example",
      permission_ref: "TEST-ISO-2026",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: {
      hosts: [APP_HOST],
      api_bases: [],
      supabase_projects: [REF],
    },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: maxRequests, max_requests_per_second: 5 },
    emergency_contact: { name: "Ops Contact", email: "ops@iso-real.example", phone: "+21620123456" },
  });
}

describe("Phase 5 two-account isolation (real data, real JWTs, real HTTP)", () => {
  let server: Server;
  let baseUrl: string;
  let rows: PassengerRow[];
  let tmpDir: string;

  before(async () => {
    rows = loadRealPassengers();
    tmpDir = mkdtempSync(join(tmpdir(), "st-iso-"));
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const apikey = String(req.headers["apikey"] ?? "");
      const authHeader = typeof req.headers["authorization"] === "string" ? req.headers["authorization"] : undefined;
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(body));
      };

      // App endpoints (non-PostgREST)
      if (url.pathname.startsWith("/api/")) {
        const v = decodeVerified(authHeader);
        if (!v.ok) return send(401, { error: "unauthorized" });
        if (url.pathname === "/api/admin/export") {
          if (v.claims["app_role"] !== "admin") return send(403, { error: "forbidden" });
          return send(200, { records: rows.length });
        }
        if (url.pathname === "/api/internal/hidden-report") {
          // Vulnerable direct-API bypass: accepts any authenticated user without UI gate
          return send(200, rows.slice(0, 1));
        }
        if (url.pathname === "/api/admin/leaked") {
          // Vulnerable vertical escalation: forgets app_role check
          return send(200, { leaked_passenger: rows[0]!.name, ticket: rows[0]!.ticket });
        }
        return send(404, { error: "not_found" });
      }

      // PostgREST-style routes
      if (apikey !== ANON_KEY) return send(401, { message: "Invalid API key" });
      const v = decodeVerified(authHeader);
      if (!v.ok) return send(401, { code: v.code, message: "JWT rejected" });
      const sub = String(v.claims["sub"] ?? "");
      const org = String(v.claims["org_id"] ?? "");
      const isAdmin = v.claims["app_role"] === "admin";

      if (url.pathname.startsWith("/rest/v1/st_probe_")) {
        return send(404, { code: "PGRST205", message: "Could not find the table in the schema cache" });
      }

      const eqVal = (param: string): string | undefined => {
        const raw = url.searchParams.get(param);
        return raw?.startsWith("eq.") ? raw.slice(3) : undefined;
      };
      const limit = Number(url.searchParams.get("limit") ?? "1");

      if (url.pathname === "/rest/v1/idor_open") {
        // Vulnerable horizontal IDOR: filters only by requested passenger_id, ignores auth.uid()
        const pid = eqVal("passenger_id");
        const matched = pid !== undefined ? rows.filter((r) => r.passenger_id === pid) : rows;
        return send(200, matched.slice(0, limit));
      }
      if (url.pathname === "/rest/v1/idor_safe") {
        // Properly protected by RLS: only owner's rows
        const pid = eqVal("passenger_id");
        const matched = rows.filter((r) => r.owner_id === sub && (pid === undefined || r.passenger_id === pid));
        return send(200, matched.slice(0, limit));
      }
      if (url.pathname === "/rest/v1/tenant_open") {
        // Vulnerable tenant isolation: forgets org_id = current_org
        const orgFilter = eqVal("org_id");
        const matched = orgFilter !== undefined ? rows.filter((r) => r.org_id === orgFilter) : rows;
        return send(200, matched.slice(0, limit));
      }
      if (url.pathname === "/rest/v1/tenant_safe") {
        // Properly tenant-isolated by RLS
        const orgFilter = eqVal("org_id");
        const matched = rows.filter((r) => r.org_id === org && (orgFilter === undefined || r.org_id === orgFilter));
        return send(200, matched.slice(0, limit));
      }
      if (url.pathname === "/rest/v1/rpc/admin_stats") {
        if (!isAdmin) return send(403, { code: "42501", message: "permission denied for function admin_stats" });
        return send(200, { total_rows: rows.length });
      }
      return send(404, { code: "PGRST205", message: "not found" });
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  after(async () => {
    await new Promise<void>((ok) => server.close(() => ok()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("refuses secret-class keys at config load (service_role and sb_secret_)", () => {
    assert.throws(
      () => parseIsolationConfig({ version: 1, supabaseUrl: SUPABASE_URL, roles: { user_a: { token: SERVICE_ROLE_JWT } } }),
      InvalidRequestError,
    );
    assert.throws(
      () => parseIsolationConfig({ version: 1, supabaseUrl: SUPABASE_URL, roles: { user_a: { token: "sb_secret_abcdef1234567890" } } }),
      InvalidRequestError,
    );
    assert.throws(
      () => parseIsolationConfig({ version: 1, supabaseUrl: SUPABASE_URL, anonKey: SERVICE_ROLE_JWT, roles: {} }),
      InvalidRequestError,
    );
  });

  it("loads role tokens from environment variables without putting raw tokens in the JSON file", () => {
    const cfgPath = join(tmpDir, "iso.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        version: 1,
        supabaseUrl: SUPABASE_URL,
        anonKeyEnv: "TEST_ISO_ANON",
        roles: { user_a: { tokenEnv: "TEST_ISO_A" }, user_b: { tokenEnv: "TEST_ISO_B" } },
      }),
    );
    const loaded = loadIsolationConfig(cfgPath, { TEST_ISO_ANON: ANON_KEY, TEST_ISO_A: USER_A_JWT, TEST_ISO_B: USER_B_JWT });
    assert.equal(loaded.roles.user_a?.envVar, "TEST_ISO_A");
    assert.equal(loaded.roles.user_a?.token, USER_A_JWT);
    assert.equal(loaded.roles.user_b?.token, USER_B_JWT);
    assert.equal(loaded.roles.admin_test_org, undefined);
  });

  it("detects LEAKED vs BLOCKED accurately across horizontal IDOR, vertical, tenant boundary, and direct-API bypass", async () => {
    const userBRecord = rows.find((r) => r.owner_id === "user-b-002")!;
    const scope = scopeForTest();
    const transport = routeTransport({ [SUPABASE_HOST]: baseUrl, [APP_HOST]: baseUrl });
    const guard = createGuard(scope, { transport, sleep: async () => undefined });
    const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
    const ledger = createLedger(scope, { dir: join(tmpDir, "ledger-1"), redactor });
    const recorder = createRecorder(guard, ledger);

    const config = parseIsolationConfig({
      version: 1,
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      roles: {
        anon: { apiKey: ANON_KEY },
        user_a: { token: USER_A_JWT },
        user_b: { token: USER_B_JWT },
        admin_test_org: { token: ADMIN_JWT },
        tenant_2: { token: TENANT_2_JWT },
      },
      horizontal: [
        { name: "idor_open", table: "idor_open", idColumn: "passenger_id", ownerId: userBRecord.passenger_id },
        { name: "idor_safe", table: "idor_safe", idColumn: "passenger_id", ownerId: userBRecord.passenger_id },
      ],
      tenant: [
        { name: "tenant_open", table: "tenant_open", tenantColumn: "org_id", tenantId: "org-beta" },
        { name: "tenant_safe", table: "tenant_safe", tenantColumn: "org_id", tenantId: "org-beta" },
      ],
      vertical: [
        { name: "admin_rpc", rpc: "admin_stats", attackerRoles: ["user_a", "anon"] },
        { name: "admin_export_api", url: `${APP_URL}/api/admin/export`, attackerRoles: ["user_a"] },
        { name: "admin_leaked_api", url: `${APP_URL}/api/admin/leaked`, attackerRoles: ["user_a"] },
      ],
      bypass: [
        { name: "hidden_report", url: `${APP_URL}/api/internal/hidden-report`, attackerRoles: ["user_a"] },
      ],
    });

    const inventory = {
      schema: 1,
      tool: "stranger-test",
      target: { url: `${APP_URL}/`, host: APP_HOST },
      routes: {
        pages: [],
        apiPaths: [{ path: "/api/admin/leaked", mentions: 1 }],
        serverActions: [{ idPrefix: "deadbeef" }],
        graphql: [],
        robotsDisallow: [],
        sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 },
      },
    } as unknown as Inventory;

    const report = await runIsolation({ guard, recorder, redactor, config, inventory, ledger });
    assert.equal(report.complete, true);
    assert.equal(ledger.verify().ok, true);

    const find = (name: string, attacker = "user_a") =>
      report.results.find((r) => r.name === name && r.attackerRole === attacker);

    // Horizontal IDOR
    assert.equal(find("idor_open")?.verdict, "LEAKED");
    assert.equal(find("idor_open")?.matchedOwnerRecord, true);
    assert.equal(find("idor_open")?.baseline?.ok, true);
    assert.equal(find("idor_safe")?.verdict, "BLOCKED");
    assert.equal(find("idor_safe")?.baseline?.ok, true);

    // Tenant boundary
    assert.equal(find("tenant_open")?.verdict, "LEAKED");
    assert.equal(find("tenant_open")?.baseline?.ok, true);
    assert.equal(find("tenant_safe")?.verdict, "BLOCKED");
    assert.equal(find("tenant_safe")?.baseline?.ok, true);

    // Vertical privilege
    assert.equal(find("admin_rpc", "user_a")?.verdict, "BLOCKED");
    assert.equal(find("admin_rpc", "user_a")?.code, "42501");
    assert.equal(find("admin_rpc", "anon")?.verdict, "BLOCKED");
    assert.equal(find("admin_export_api")?.verdict, "BLOCKED");
    assert.equal(find("admin_leaked_api")?.verdict, "LEAKED");

    // Direct-API bypass (config + inventory discovery)
    assert.equal(find("hidden_report")?.verdict, "LEAKED");
    assert.equal(find("inventory:/api/admin/leaked")?.verdict, "LEAKED");
    assert.equal(find("inventory:/api/admin/leaked")?.source, "inventory");

    // Summary & redaction leak guarantees
    const serialized = JSON.stringify(report);
    for (const secret of [ANON_KEY, USER_A_JWT, USER_B_JWT, ADMIN_JWT, TENANT_2_JWT]) {
      assert.ok(!serialized.includes(secret), "raw credential leaked into report");
    }
    assert.ok(!serialized.includes(userBRecord.name), "raw passenger name leaked into report");
    assert.ok(!serialized.includes(rows[0]!.name), "raw passenger name leaked into report");
    assert.ok(find("idor_open")?.reproduction?.curl.includes("$USER_A_TOKEN"));
    assert.ok(find("idor_open")?.reproduction?.curl.includes("$ANON_KEY"));

    const reportFile = join(tmpDir, "out.isolation.json");
    writeIsolationReportFile(reportFile, report);
    assert.equal(JSON.parse(readFileSync(reportFile, "utf8")).summary.leaked, report.summary.leaked);
    assert.match(summarizeIsolation(report), /ISOLATION BROKEN/);
  });

  it("never calls an expired token probe BLOCKED — marks role rejected and probes INCONCLUSIVE", async () => {
    const userBRecord = rows.find((r) => r.owner_id === "user-b-002")!;
    const scope = scopeForTest();
    const transport = routeTransport({ [SUPABASE_HOST]: baseUrl, [APP_HOST]: baseUrl });
    const guard = createGuard(scope, { transport, sleep: async () => undefined });
    const redactor = createRedactor();
    const ledger = createLedger(scope, { dir: join(tmpDir, "ledger-2"), redactor });
    const recorder = createRecorder(guard, ledger);

    const config = parseIsolationConfig({
      version: 1,
      supabaseUrl: SUPABASE_URL,
      anonKey: ANON_KEY,
      roles: {
        user_a: { token: EXPIRED_JWT },
        user_b: { token: USER_B_JWT },
      },
      horizontal: [
        { name: "idor_safe", table: "idor_safe", idColumn: "passenger_id", ownerId: userBRecord.passenger_id },
      ],
    });

    const report = await runIsolation({ guard, recorder, redactor, config, ledger });
    assert.equal(report.roles.find((r) => r.role === "user_a")?.status, "rejected");
    assert.equal(report.results.find((r) => r.name === "idor_safe")?.verdict, "INCONCLUSIVE");
    assert.equal(report.results.find((r) => r.name === "idor_safe")?.outcome, "key_rejected");
    assert.equal(report.summary.blocked, 0);
  });

  it("refuses invalid CLI usage cleanly without touching the network", async () => {
    const scope = scopeForTest();
    const guard = createGuard(scope, { transport: (async () => assert.fail("network used")) as typeof fetch, sleep: async () => undefined });
    await assert.rejects(isolateCommand(scope, "/nonexistent/scope.json", guard, []), UsageError);
    await assert.rejects(isolateCommand(scope, "/nonexistent/scope.json", guard, ["iso.json", "--bogus"]), UsageError);
  });
});
