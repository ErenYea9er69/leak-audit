import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  UsageError,
  analyzeSignedUrl,
  createGuard,
  createLedger,
  createRecorder,
  createRedactor,
  parseScope,
  reviewStoragePolicies,
  runStorage,
  summarizeStorage,
} from "../src/index.js";
import { storageCommand } from "../src/storage/command.js";
import { mintJwt, routeTransport } from "./helpers/pgrst-standin.js";

const SECRET = "phase8-test-hmac-secret-do-not-use-in-prod-555555";
const REF = "strangerteststoragea";
const HOST = `${REF}.supabase.co`;
const ANON_KEY = mintJwt(SECRET, { role: "anon", ref: REF, iss: "supabase" });

function makeScope() {
  const now = Date.now();
  return parseScope({
    version: 1,
    authorization: {
      owner_name: "Storage Test Owner",
      owner_email: "owner@storage.example",
      permission_ref: "TEST-STG-2026",
      granted_on: new Date(now - 86_400_000).toISOString().slice(0, 10),
    },
    window: {
      start: new Date(now - 3_600_000).toISOString(),
      end: new Date(now + 3_600_000).toISOString(),
    },
    environment: "staging",
    targets: { hosts: [], api_bases: [], supabase_projects: [REF] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 100, max_requests_per_second: 5 },
    emergency_contact: { name: "Ops Contact", email: "ops@storage.example", phone: "+21620123456" },
  });
}

describe("Phase 8 storage & realtime (real Qualia migration, real HTTP, real JWTs)", () => {
  let server: Server;
  let baseUrl: string;
  let tmpDir: string;
  let qualiaSql: string;

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-stg-"));
    qualiaSql = readFileSync(
      new URL("../../test/real/qualia/supabase/migrations/20260116183310_1bb23cc6-5f03-47f1-891a-e75db278a5e7.sql", import.meta.url),
      "utf8",
    );
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/storage/v1/object/authenticated/private-docs/invoice-1.pdf") {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ statusCode: "403", error: "Unauthorized" }));
        return;
      }
      if (url.pathname === "/storage/v1/object/public/private-docs/invoice-1.pdf") {
        res.writeHead(200, { "content-type": "application/pdf" });
        res.end("%PDF-1.4 sample");
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "not found" }));
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  after(async () => {
    await new Promise<void>((ok) => server.close(() => ok()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("reviews storage.buckets and storage.objects from the real Qualia migration", () => {
    const res = reviewStoragePolicies([{ name: "qualia.sql", content: qualiaSql }]);
    assert.equal(res.buckets.length, 1);
    assert.equal(res.buckets[0]!.bucket, "screenshots");
    assert.equal(res.buckets[0]!.isPublic, true);

    const codes = new Set(res.findings.map((f) => f.code));
    assert.ok(codes.has("storage_public_bucket"));
    assert.ok(codes.has("storage_broad_select"));
    assert.ok(codes.has("storage_to_public"));
  });

  it("detects excessive signed-URL TTL and guessable paths without leaking the token", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const longTok = mintJwt(SECRET, { iat: nowSec, exp: nowSec + 86_400 * 30, url: "private/invoice-1.pdf" });
    const shortTok = mintJwt(SECRET, { iat: nowSec, exp: nowSec + 300, url: "private/550e8400-e29b-41d4-a716-446655440000.pdf" });

    const longRes = analyzeSignedUrl(`https://${HOST}/storage/v1/object/sign/docs/invoice-1.pdf?token=${longTok}`);
    assert.equal(longRes.excessiveTtl, true);
    assert.equal(longRes.guessablePath, true);
    assert.equal(longRes.verdict, "EXPOSED");

    const shortRes = analyzeSignedUrl(`https://${HOST}/storage/v1/object/sign/docs/550e8400-e29b-41d4-a716-446655440000.pdf?token=${shortTok}`);
    assert.equal(shortRes.excessiveTtl, false);
    assert.equal(shortRes.guessablePath, false);
    assert.equal(shortRes.verdict, "PROTECTED");
  });

  it("probes private/public object URLs through the guard and ledger and never leaks signed tokens", async () => {
    const scope = makeScope();
    const transport = routeTransport({ [HOST]: baseUrl });
    const guard = createGuard(scope, { transport, sleep: async () => undefined });
    const redactor = createRedactor();
    const ledger = createLedger(scope, { dir: join(tmpDir, "ledger-stg"), redactor });
    const recorder = createRecorder(guard, ledger);

    const nowSec = Math.floor(Date.now() / 1000);
    const longTok = mintJwt(SECRET, { iat: nowSec, exp: nowSec + 86_400 * 7 });
    const report = await runStorage({
      guard,
      recorder,
      redactor,
      ledger,
      projectRef: REF,
      anonKey: ANON_KEY,
      sqlFiles: [{ name: "qualia.sql", content: qualiaSql }],
      buckets: [{ bucket: "private-docs", privatePath: "invoice-1.pdf" }],
      signedUrls: [`https://${HOST}/storage/v1/object/sign/docs/invoice-1.pdf?token=${longTok}`],
    });

    assert.equal(ledger.verify().ok, true);
    assert.equal(report.summary.protectedObjects, 1);
    assert.equal(report.summary.exposedObjects, 1);
    assert.equal(report.summary.excessiveSignedUrls, 1);
    const text = JSON.stringify(report);
    assert.ok(!text.includes(longTok));
    assert.ok(!text.includes(ANON_KEY));
    assert.match(summarizeStorage(report), /storage/);
  });

  it("runs storage CLI command and rejects bad flags", async () => {
    const sqlPath = join(tmpDir, "qualia.sql");
    const outPath = join(tmpDir, "out.storage.json");
    writeFileSync(sqlPath, qualiaSql);
    const code = await storageCommand(join(tmpDir, "scope.json"), ["--sql", sqlPath, "--out", outPath], [], () => undefined);
    assert.equal(code, 0);
    const written = JSON.parse(readFileSync(outPath, "utf8")) as { summary: { publicBuckets: number } };
    assert.equal(written.summary.publicBuckets, 1);
    await assert.rejects(storageCommand(join(tmpDir, "scope.json"), ["--bogus"], [], () => undefined), UsageError);
  });
});
