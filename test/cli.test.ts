import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createLedger, loadScope } from "../src/index.js";
import { engagementId } from "../src/scope.js";
import { resp } from "./evidence-helpers.js";
import { scopeObject } from "./helpers.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

function liveScope(over: Record<string, unknown> = {}): Record<string, unknown> {
  const day = 86_400_000;
  return scopeObject({
    window: { start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() },
    authorization: {
      owner_name: "Acme Studio Ltd",
      owner_email: "owner@acme-studio.example",
      permission_ref: "SOW-2026-014",
      granted_on: new Date(Date.now() - 2 * day).toISOString().slice(0, 10),
    },
    ...over,
  });
}

function runCli(scope: Record<string, unknown> | null, ...args: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
  try {
    const file = join(dir, "scope.json");
    if (scope) writeFileSync(file, JSON.stringify(scope));
    return spawnSync(process.execPath, [CLI, ...args.map((a) => (a === "$SCOPE" ? file : a))], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("validate exits 0 with a valid scope", () => {
  const r = runCli(liveScope(), "validate", "$SCOPE");
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^scope OK/);
});

test("validate exits 12 when authorization is missing", () => {
  const s = liveScope();
  delete s["authorization"];
  const r = runCli(s, "validate", "$SCOPE");
  assert.equal(r.status, 12);
  assert.match(r.stderr, /AUTHORIZATION_MISSING/);
});

test("validate exits 14 when the window has closed", () => {
  const past = { start: "2020-01-01T00:00:00Z", end: "2020-01-10T00:00:00Z" };
  const r = runCli(liveScope({ window: past, authorization: { owner_name: "A", owner_email: "a@b.example", permission_ref: "SOW-1", granted_on: "2019-12-31" } }), "validate", "$SCOPE");
  assert.equal(r.status, 14);
});

test("validate exits 10 for a missing file and 2 for bad usage", () => {
  assert.equal(runCli(null, "validate", "$SCOPE").status, 10);
  assert.equal(runCli(null, "validate").status, 2);
  assert.equal(runCli(null, "bogus", "x").status, 2);
});

test("check allows an in-scope request and denies the rest with the guard's exit code", () => {
  const ref = "abcdefghijklmnopqrst";
  assert.equal(runCli(liveScope(), "check", "$SCOPE", "GET", `https://${ref}.supabase.co/rest/v1/profiles?limit=2`).status, 0);
  assert.equal(runCli(liveScope(), "check", "$SCOPE", "GET", "https://evil.example.net/").status, 20);
  assert.equal(runCli(liveScope(), "check", "$SCOPE", "GET", "https://api.stripe.com/v1/charges").status, 21);
  assert.equal(runCli(liveScope(), "check", "$SCOPE", "DELETE", `https://${ref}.supabase.co/rest/v1/profiles?id=eq.1`).status, 22);
  assert.equal(runCli(liveScope(), "check", "$SCOPE", "GET", `https://${ref}.supabase.co/rest/v1/profiles?limit=50`).status, 23);
});

function runCliIn(files: Record<string, string | Buffer>, ...args: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
  try {
    for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
    return spawnSync(process.execPath, [CLI, ...args.map((a) => (a === "$SCOPE" ? join(dir, "scope.json") : a))], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("validate exits 25 when a STOP file sits next to the scope", () => {
  const r = runCliIn({ "scope.json": JSON.stringify(liveScope()), STOP: "" }, "validate", "$SCOPE");
  assert.equal(r.status, 25);
  assert.match(r.stderr, /KILL_SWITCH/);
  assert.doesNotMatch(r.stdout, /scope OK/);
});

test("a scope file saved with a UTF-8 BOM loads", () => {
  const body = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(liveScope()))]);
  const r = runCliIn({ "scope.json": body }, "validate", "$SCOPE");
  assert.equal(r.status, 0, r.stderr);
});

test("a scope file with a repeated key is refused with exit 11 and names the key", () => {
  const text = JSON.stringify(liveScope()).replace('"allowed_actions":["read","canary_write"]', '"allowed_actions":["read"],"allowed_actions":["read","canary_write"]');
  const r = runCliIn({ "scope.json": text }, "validate", "$SCOPE");
  assert.equal(r.status, 11);
  assert.match(r.stderr, /allowed_actions/);
});

test("check does not create a usage file: it sends nothing and spends nothing", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
  try {
    writeFileSync(join(dir, "scope.json"), JSON.stringify(liveScope()));
    const r = spawnSync(process.execPath, [CLI, "check", join(dir, "scope.json"), "GET", "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=1"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(existsSync(join(dir, "scope.json.usage.json")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a closed pipe on stdout exits quietly instead of printing a stack trace", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
  try {
    writeFileSync(join(dir, "scope.json"), JSON.stringify(liveScope()));
    const file = join(dir, "scope.json").replace(/'/g, "'\\''");
    const r = spawnSync("sh", ["-c", `'${process.execPath}' '${CLI}' validate '${file}' | head -1 >/dev/null`], { encoding: "utf8" });
    assert.doesNotMatch(r.stderr, /EPIPE|Unhandled/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// verify and purge work on the evidence next to the scope file, and must work after the window has closed.
const CLOSED = {
  window: { start: "2020-01-01T00:00:00Z", end: "2020-01-10T00:00:00Z" },
  authorization: { owner_name: "Acme Studio Ltd", owner_email: "owner@acme-studio.example", permission_ref: "SOW-2020-001", granted_on: "2019-12-31" },
};

function withEvidence(n: number, fn: (ctx: { file: string; dir: string }) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-ev-"));
  try {
    const file = join(dir, "scope.json");
    writeFileSync(file, JSON.stringify(scopeObject(CLOSED)));
    const ledger = createLedger(loadScope(file));
    for (let i = 1; i <= n; i++) ledger.record(resp({ requestId: i }));
    fn({ file, dir });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const cli = (...args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

test("verify reports a healthy ledger with its head hash, long after the window closed", () => {
  withEvidence(2, ({ file }) => {
    const r = cli("verify", file);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.match(r.stdout, /^ledger OK/);
    assert.match(r.stdout, /entries\s+3 \(2 responses, 0 failures\)/);
    assert.match(r.stdout, /head\s+seq 2 sha256 [0-9a-f]{64}/);
  });
});

test("verify exits 42 when a capture file was changed, when the ledger belongs to another engagement, or when traffic is missing", () => {
  withEvidence(1, ({ file, dir }) => {
    const captures = join(`${file}.evidence`, "captures");
    appendFileSync(join(captures, readdirSync(captures)[0]!), " ");
    const r = cli("verify", file);
    assert.equal(r.status, 42);
    assert.match(r.stdout, /^ledger NOT OK/);
    assert.match(r.stdout, /problem\s+capture .* does not match/);
  });
  withEvidence(1, ({ file }) => {
    const other = scopeObject({ ...CLOSED, authorization: { ...CLOSED.authorization, permission_ref: "SOW-OTHER" } });
    writeFileSync(file, JSON.stringify(other));
    const r = cli("verify", file);
    assert.equal(r.status, 42);
    assert.match(r.stdout, /different engagement/);
  });
  withEvidence(1, ({ file }) => {
    // The budget says 5 requests went out; the ledger holds 1 response. Four were never recorded.
    writeFileSync(`${file}.usage.json`, JSON.stringify({ v: 1, engagement: engagementId(loadScope(file)), sent: 5, next_slot_at: 0 }));
    const r = cli("verify", file);
    assert.equal(r.status, 42);
    assert.match(r.stdout, /budget counted 5 requests but the ledger accounts for only 1/);
  });
});

test("verify with no ledger is a usage error, and creates nothing", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-ev-"));
  try {
    const file = join(dir, "scope.json");
    writeFileSync(file, JSON.stringify(scopeObject(CLOSED)));
    assert.equal(cli("verify", file).status, 2);
    assert.equal(cli("verify", file, "extra").status, 2);
    assert.deepEqual(readdirSync(dir), ["scope.json"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("purge deletes the captures, keeps the ledger, and verify still passes afterwards", () => {
  withEvidence(3, ({ file, dir }) => {
    const report = join(dir, "report.pdf");
    writeFileSync(report, "delivered report");
    const r = cli("purge", file, report);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /purged 3 capture file\(s\)/);
    assert.match(r.stdout, /report\s+sha256 [0-9a-f]{64}/);
    assert.deepEqual(readdirSync(join(`${file}.evidence`, "captures")), []);
    const v = cli("verify", file);
    assert.equal(v.status, 0, v.stdout);
    assert.match(v.stdout, /entries\s+6 /); // init, 3 requests, purge_begin, purge_end
  });
});

test("purge refuses without a delivered report, and leaves the captures where they are", () => {
  withEvidence(2, ({ file, dir }) => {
    assert.equal(cli("purge", file, join(dir, "missing.pdf")).status, 43);
    assert.equal(cli("purge", file).status, 2);
    assert.equal(readdirSync(join(`${file}.evidence`, "captures")).length, 2);
    writeFileSync(join(dir, "empty.pdf"), "");
    assert.equal(cli("purge", file, join(dir, "empty.pdf")).status, 43);
    assert.equal(readdirSync(join(`${file}.evidence`, "captures")).length, 2);
  });
});
