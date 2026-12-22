import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  ScopeInvalidError,
  UsageError,
  createGuard,
  createLedger,
  createRecorder,
  createRedactor,
  parseIsolationConfig,
  parseScope,
  runMassAssignment,
  summarizeMassAssignment,
  type AnonReport,
} from "../src/index.js";
import { massAssignmentCommand } from "../src/mass-assignment/command.js";
import { mintJwt, routeTransport } from "./helpers/pgrst-standin.js";

const SECRET = "phase6-test-hmac-secret-do-not-use-in-prod-123456";
const REF = "strangertestmasstblx";
const HOST = `${REF}.supabase.co`;
const ANON_KEY = mintJwt(SECRET, { role: "anon", ref: REF, iss: "supabase" });
const USER_A_JWT = mintJwt(SECRET, { role: "authenticated", sub: "user-a-101", app_role: "member", ref: REF, iss: "supabase" });
const ADMIN_JWT = mintJwt(SECRET, { role: "authenticated", sub: "admin-101", app_role: "admin", ref: REF, iss: "supabase" });

interface CanaryRow {
  id: string;
  owner_id: string;
  note: string;
  role: string;
  is_admin: boolean;
  credits: number;
  subscription_status: string;
}

function loadTitanicNote(): string {
  const dataDir = new URL("../../test/real/data/", import.meta.url);
  const sums = readFileSync(new URL("SHA256SUMS", dataDir), "utf8");
  const csvBuf = readFileSync(new URL("titanic.csv", dataDir));
  const actualHash = createHash("sha256").update(csvBuf).digest("hex");
  const expectedLine = sums.split(/\r?\n/).find((l) => l.endsWith("titanic.csv"));
  assert.ok(expectedLine?.startsWith(actualHash), "titanic.csv SHA-256 mismatch");
  return csvBuf.toString("utf8").trim().split(/\r?\n/)[1]!.split(",")[3]!.replace(/^"|"$/g, "");
}

function makeScope(opts: { maxRequests?: number; canaryWrite?: boolean; canaryTables?: string[] } = {}) {
  const now = Date.now();
  const canaryWrite = opts.canaryWrite ?? true;
  const canaryTables = opts.canaryTables ?? ["canary_vuln", "canary_safe", "canary_norestore"];
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Mass Assign Owner",
      owner_email: "owner@ma-real.example",
      permission_ref: "TEST-MA-2026",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: { hosts: [], api_bases: [], supabase_projects: [REF] },
    allowed_actions: canaryWrite ? ["read", "canary_write"] : ["read"],
    canary_tables: canaryWrite ? canaryTables : [],
    limits: { max_requests: opts.maxRequests ?? 200, max_requests_per_second: 5 },
    emergency_contact: { name: "Ops Contact", email: "ops@ma-real.example", phone: "+21620123456" },
  });
}

function verifyToken(authHeader: string | undefined): Record<string, unknown> | null {
  const token = authHeader?.replace(/^Bearer /i, "") ?? "";
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
    return token === mintJwt(SECRET, claims) ? claims : null;
  } catch {
    return null;
  }
}

describe("Phase 6 property-level & mass assignment (real data, real JWTs, real HTTP)", () => {
  let server: Server;
  let baseUrl: string;
  let tmpDir: string;
  let initialNote: string;
  let tables: Record<string, CanaryRow>;

  before(async () => {
    initialNote = loadTitanicNote();
    tmpDir = mkdtempSync(join(tmpdir(), "st-ma-"));
    tables = {
      canary_vuln: { id: "row-vuln-001", owner_id: "user-a-101", note: initialNote, role: "member", is_admin: false, credits: 10, subscription_status: "free" },
      canary_safe: { id: "row-safe-001", owner_id: "user-a-101", note: initialNote, role: "member", is_admin: false, credits: 10, subscription_status: "free" },
      canary_norestore: { id: "row-nr-001", owner_id: "user-a-101", note: initialNote, role: "member", is_admin: false, credits: 10, subscription_status: "free" },
    };

    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const apikey = String(req.headers["apikey"] ?? "");
      const claims = verifyToken(typeof req.headers["authorization"] === "string" ? req.headers["authorization"] : undefined);
      const send = (status: number, body?: unknown) => {
        res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
        res.end(body === undefined ? "" : JSON.stringify(body));
      };
      if (apikey !== ANON_KEY || claims === null) return send(401, { code: "PGRST301", message: "unauthorized" });

      const m = /^\/rest\/v1\/(canary_[a-z0-9_]+)$/.exec(url.pathname);
      if (m === null) return send(404, { code: "PGRST205", message: "not found" });
      const table = m[1]!;
      const row = tables[table];
      if (row === undefined) return send(404, { code: "PGRST205", message: "not found" });
      const isAdmin = claims["app_role"] === "admin";
      const eqId = url.searchParams.get("id")?.replace(/^eq\./, "");

      if (req.method === "GET") {
        if (eqId !== row.id) return send(200, []);
        return send(200, [{ ...row }]);
      }
      if (req.method === "PATCH") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          if (eqId !== row.id) return send(204);
          let payload: Record<string, unknown>;
          try { payload = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>; }
          catch { return send(400, { code: "PGRST102", message: "invalid json" }); }

          if (table === "canary_vuln") {
            // Vulnerable: accepts every injected property blindly.
            Object.assign(row, payload);
            return send(204);
          }
          if (table === "canary_safe") {
            // Protected: DTO allowlist permits only `note`.
            if (typeof payload["note"] === "string") row.note = payload["note"];
            return send(204);
          }
          if (table === "canary_norestore") {
            if (!isAdmin) {
              Object.assign(row, payload);
              return send(204);
            }
            // Simulate restore failing even for admin.
            return send(403, { code: "42501", message: "permission denied" });
          }
          return send(404);
        });
        return;
      }
      return send(405, { message: "method not allowed" });
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  after(async () => {
    await new Promise<void>((ok) => server.close(() => ok()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("rejects non-canary table names in isolation config", () => {
    assert.throws(
      () =>
        parseIsolationConfig({
          version: 1,
          supabaseUrl: `https://${HOST}`,
          anonKey: ANON_KEY,
          roles: { user_a: { token: USER_A_JWT }, admin_test_org: { token: ADMIN_JWT } },
          mass_assignment: [
            {
              name: "bad_table",
              projectRef: REF,
              table: "profiles",
              idColumn: "id",
              recordId: "row-1",
              ownerColumn: "owner_id",
              ownerId: "user-a-101",
              injected: { role: "admin" },
            },
          ],
        }),
      ScopeInvalidError,
    );
  });

  it("detects VULNERABLE + restores canary row, detects PROTECTED, and flags failed cleanup honestly", async () => {
    const scope = makeScope();
    const transport = routeTransport({ [HOST]: baseUrl });
    const guard = createGuard(scope, { transport, sleep: async () => undefined });
    const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
    const ledger = createLedger(scope, { dir: join(tmpDir, "ledger-ma-1"), redactor });
    const recorder = createRecorder(guard, ledger);

    const config = parseIsolationConfig({
      version: 1,
      supabaseUrl: `https://${HOST}`,
      anonKey: ANON_KEY,
      roles: { user_a: { token: USER_A_JWT }, admin_test_org: { token: ADMIN_JWT } },
      mass_assignment: [
        {
          name: "vuln_probe",
          projectRef: REF,
          table: "canary_vuln",
          idColumn: "id",
          recordId: "row-vuln-001",
          ownerColumn: "owner_id",
          ownerId: "user-a-101",
          injected: { role: "superadmin_probe", is_admin: true, credits: 9999, subscription_status: "enterprise_probe" },
        },
        {
          name: "safe_probe",
          projectRef: REF,
          table: "canary_safe",
          idColumn: "id",
          recordId: "row-safe-001",
          ownerColumn: "owner_id",
          ownerId: "user-a-101",
          injected: { role: "superadmin_probe", is_admin: true, credits: 9999 },
        },
        {
          name: "id_overwrite_blocked",
          projectRef: REF,
          table: "canary_safe",
          idColumn: "id",
          recordId: "row-safe-001",
          ownerColumn: "owner_id",
          ownerId: "user-a-101",
          injected: { id: "row-other-999" },
        },
        {
          name: "norestore_probe",
          projectRef: REF,
          table: "canary_norestore",
          idColumn: "id",
          recordId: "row-nr-001",
          ownerColumn: "owner_id",
          ownerId: "user-a-101",
          injected: { role: "superadmin_probe" },
        },
      ],
    });

    const anonReport = {
      schema: 1,
      tool: "stranger-test",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      complete: true,
      requests: { attempted: 1, cap: 10 },
      summary: { tested: 1, readable: 1, notReadable: 0, inconclusive: 0, readableSensitive: 1, highestLevel: "high" },
      projects: [
        {
          ref: REF,
          host: HOST,
          keyControl: null,
          results: [
            {
              kind: "table",
              name: "profiles",
              schema: "public",
              target: REF,
              verdict: "READABLE",
              outcome: "rows",
              httpStatus: 200,
              returned: 1,
              columns: ["email", "password_hash", "display_name"],
              correlationIds: ["anon.t1.profiles"],
            },
          ],
        },
      ],
      notTested: [],
    } as AnonReport;

    const realBundle = readFileSync(new URL("../../test/real/vite-build/dist/assets/index-CWDGZ6G-.js", import.meta.url), "utf8");
    const report = await runMassAssignment({
      guard,
      recorder,
      redactor,
      scope,
      config,
      ledger,
      anonReport,
      uiBundles: [{ name: "index-CWDGZ6G-.js", content: realBundle }],
    });

    assert.equal(ledger.verify().ok, true);
    const byName = (n: string) => report.results.find((r) => r.name === n)!;

    // Vulnerable probe detected all 4 fields and restored the row cleanly.
    const vuln = byName("vuln_probe");
    assert.equal(vuln.verdict, "VULNERABLE");
    assert.equal(vuln.cleanup, "restored");
    assert.ok(vuln.fields.every((f) => f.verdict === "PERSISTED"));
    assert.equal(tables["canary_vuln"]!.role, "member");
    assert.equal(tables["canary_vuln"]!.is_admin, false);
    assert.equal(tables["canary_vuln"]!.credits, 10);
    assert.equal(tables["canary_vuln"]!.subscription_status, "free");

    // Protected probe confirmed NOT_PERSISTED and unchanged.
    const safe = byName("safe_probe");
    assert.equal(safe.verdict, "PROTECTED");
    assert.equal(safe.cleanup, "unchanged");
    assert.ok(safe.fields.every((f) => f.verdict === "NOT_PERSISTED"));

    // Overwriting idColumn is refused before any request is sent.
    const idBlocked = byName("id_overwrite_blocked");
    assert.equal(idBlocked.verdict, "INCONCLUSIVE");
    assert.equal(idBlocked.correlationIds.length, 0);

    // Failed restore is reported honestly as VULNERABLE with cleanup=failed + caveat.
    const nr = byName("norestore_probe");
    assert.equal(nr.verdict, "VULNERABLE");
    assert.equal(nr.cleanup, "failed");
    assert.ok(nr.caveat !== undefined);

    // Over-exposure check flagged sensitive fields and checked against the real Vite bundle.
    assert.ok(report.exposure.some((e) => e.field === "password_hash" && e.bundleReference === "not_found"));
    assert.ok(report.exposure.some((e) => e.field === "email"));

    // Zero raw tokens, IDs, or injected long values survive in the serialized report.
    const text = JSON.stringify(report);
    for (const secret of [ANON_KEY, USER_A_JWT, ADMIN_JWT, "row-vuln-001", "row-safe-001", "user-a-101", "superadmin_probe", "enterprise_probe"]) {
      assert.ok(!text.includes(secret), `leaked value in report: ${secret}`);
    }
    assert.match(summarizeMassAssignment(report), /Phase 6 mass assignment/);
  });

  it("refuses to write when scope lacks canary_write or fewer than 6 requests remain", async () => {
    const roScope = makeScope({ canaryWrite: false });
    const transport = routeTransport({ [HOST]: baseUrl });
    const roGuard = createGuard(roScope, { transport, sleep: async () => undefined });
    const redactor = createRedactor();
    const roLedger = createLedger(roScope, { dir: join(tmpDir, "ledger-ma-ro"), redactor });
    const config = parseIsolationConfig({
      version: 1,
      supabaseUrl: `https://${HOST}`,
      anonKey: ANON_KEY,
      roles: { user_a: { token: USER_A_JWT }, admin_test_org: { token: ADMIN_JWT } },
      mass_assignment: [
        {
          name: "ro_probe",
          projectRef: REF,
          table: "canary_vuln",
          idColumn: "id",
          recordId: "row-vuln-001",
          ownerColumn: "owner_id",
          ownerId: "user-a-101",
          injected: { role: "superadmin_probe" },
        },
      ],
    });
    const roReport = await runMassAssignment({ guard: roGuard, recorder: createRecorder(roGuard, roLedger), redactor, scope: roScope, config });
    assert.equal(roReport.results[0]!.verdict, "INCONCLUSIVE");
    assert.equal(roReport.requests.attempted, 0);

    const lowScope = makeScope({ maxRequests: 5 });
    const lowGuard = createGuard(lowScope, { transport, sleep: async () => undefined });
    const lowLedger = createLedger(lowScope, { dir: join(tmpDir, "ledger-ma-low"), redactor });
    const lowReport = await runMassAssignment({ guard: lowGuard, recorder: createRecorder(lowGuard, lowLedger), redactor, scope: lowScope, config });
    assert.equal(lowReport.results[0]!.verdict, "INCONCLUSIVE");
    assert.equal(lowReport.requests.attempted, 0);
  });

  it("rejects invalid CLI arguments without touching the network", async () => {
    const scope = makeScope();
    const guard = createGuard(scope, { transport: (async () => assert.fail("network used")) as typeof fetch, sleep: async () => undefined });
    await assert.rejects(massAssignmentCommand(scope, "/nonexistent/scope.json", guard, []), UsageError);
    await assert.rejects(massAssignmentCommand(scope, "/nonexistent/scope.json", guard, ["iso.json", "--bogus"]), UsageError);
  });
});
