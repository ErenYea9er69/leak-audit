import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  LedgerCorruptError,
  LedgerWriteError,
  PurgeError,
  RedactionError,
  UsageError,
  createLedger,
  createRedactor,
  loadScope,
  parseScope,
  verifyLedger,
  type GuardResponse,
  type Redactor,
} from "../src/index.js";
import { sha256 } from "../src/ledger-format.js";
import { HELPERS, IDX, allBytes, openLedger, resp, snapshot, tmp } from "./evidence-helpers.js";
import { makeGuard, scopeObject } from "./helpers.js";

const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ledgerText = (dir: string): string => readFileSync(join(dir, "ledger.jsonl"), "utf8");
// A fragment left by a crash is not JSON; it shows up as { type: "torn" } so the tests can see where it sits.
const lines = (dir: string): Record<string, unknown>[] =>
  ledgerText(dir).split("\n").filter((l) => l !== "").map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return { type: "torn" }; } });

test("one response becomes one ledger line with status, body hash, timestamp and correlation id", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const r = resp({ body: JSON.stringify([{ id: 1 }, { id: 2 }]), status: 200, requestId: 7 });
    const e = l.record(r, { correlationId: "check-4.anon-read:1" });
    assert.equal(e.type, "request");
    assert.equal(e.status, 200);
    assert.equal(e.bodySha256, sha256(r.body));
    assert.equal(e.bodyBytes, Buffer.byteLength(r.body));
    assert.equal(e.correlationId, "check-4.anon-read:1");
    assert.equal(e.requestId, 7);
    assert.equal(e.rows, 2);
    assert.equal(e.sentAt, new Date(r.sentAt).toISOString());
    assert.match(e.ts, /^\d{4}-\d\d-\d\dT[\d:.]+Z$/);
    assert.equal(e.url, r.url);
    const all = lines(dir);
    assert.deepEqual(all.map((x) => x["type"]), ["init", "request"]);
    assert.equal(all.length, 2, "one line per response, plus the init line");
    assert.equal(all[1]!["prev"], sha256(ledgerText(dir).split("\n")[0]!));
    const capture = JSON.parse(readFileSync(join(dir, "captures", e.capture.file), "utf8")) as { response: { body: { rows: number } } };
    assert.equal(capture.response.body.rows, 2);
    assert.equal(sha256(readFileSync(join(dir, "captures", e.capture.file))), e.capture.sha256);
    assert.equal(l.verify().ok, true);
    assert.deepEqual(l.head(), { seq: 1, sha256: sha256(ledgerText(dir).split("\n")[1]!) });
  } finally { done(); }
});

test("a correlation id is generated when none is given and refused when it could carry personal data", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    assert.match(l.record(resp()).correlationId, /^[0-9a-f-]{36}$/);
    const before = snapshot(dir);
    for (const bad of ["alice@example.com", "+21620123456", "has space", "", "x".repeat(65), "-leading", "a/b"]) {
      assert.throws(() => l.record(resp(), { correlationId: bad }), (e) => e instanceof UsageError, bad);
    }
    assert.equal(snapshot(dir), before);
  } finally { done(); }
});

test("a secret in a URL query, a header or a body is on no file anywhere under the evidence directory", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const secrets = [
      "SECRETKEY1234567890", JWT, "victim%40example.com", "victim@example.com", "HDRSECRET123", "COOKIE-SECRET-777",
      "hunter2hunter2", "Victim Person", "216 20 123 456", "TEXTSECRET9999", "550e8400-e29b-41d4-a716-446655440000", "98765432",
    ];
    const rows = Array.from({ length: 1000 }, (_, i) => ({
      id: i, email: i === 0 ? "victim@example.com" : `u${i}@example.com`, password: "hunter2hunter2", full_name: "Victim Person",
      title: "call +216 20 123 456", ref: "550e8400-e29b-41d4-a716-446655440000",
    }));
    l.record(resp({
      url: `https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles/98765432?limit=2&apikey=SECRETKEY1234567890&access_token=${JWT}&email=eq.victim%40example.com`,
      headers: {
        "content-type": "application/json", location: "https://x.example/cb?token=HDRSECRET123", "set-cookie": "sb-access-token=COOKIE-SECRET-777",
      },
      body: JSON.stringify(rows),
    }));
    l.record(resp({ headers: { "content-type": "text/html" }, body: "<a href='https://h.example/x?apikey=TEXTSECRET9999'>mail victim@example.com</a>" }));
    const disk = allBytes(dir);
    for (const s of secrets) assert.ok(!disk.includes(s), `found on disk: ${s}`);
    assert.ok(!disk.includes("u999@example.com") && !disk.includes("u500@"), "rows other than the sample are not stored");
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("fields that are not part of a GuardResponse are never stored", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record({ ...resp(), authorizationHeader: "Bearer LEAKME1234567890abcdef", extra: { a: "LEAKME-too" } } as unknown as GuardResponse);
    assert.ok(!allBytes(dir).includes("LEAKME"));
  } finally { done(); }
});

test("if redaction fails or throws, nothing is written: not a line, not a capture, not one byte", () => {
  const { dir, done } = tmp();
  try {
    const good = openLedger(dir);
    good.record(resp());
    const before = snapshot(dir);
    const base = createRedactor();

    const throwing: Redactor = { ...base, url: () => { throw new Error("boom alice@example.com apikey=LEAK123456"); } };
    const e1 = (() => { try { openLedger(dir, { redactor: throwing }).record(resp()); } catch (e) { return e as Error; } })();
    assert.ok(e1 instanceof RedactionError && e1.exitCode === 40);
    assert.ok(!e1.message.includes("alice") && !e1.message.includes("LEAK"), `the error message carries the input: ${e1.message}`);

    // A redactor that does nothing cannot get past the built-in check that every stored string is already masked.
    const identity: Redactor = { text: (s) => s, url: (s) => s, json: (v) => v, headers: (h) => ({ headers: { ...h }, dropped: [] }) };
    assert.throws(() => openLedger(dir, { redactor: identity }).record(resp({ url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/p?limit=1&apikey=LEAK123456" })), RedactionError);
    assert.throws(() => openLedger(dir, { redactor: identity, freeText: "keep" }).record(resp({ body: '[{"title":"mail bob@example.com"}]' })), RedactionError);


    let deep = "1";
    for (let i = 0; i < 100; i++) deep = `{"a":${deep}}`;
    assert.throws(() => good.record(resp({ body: deep })), RedactionError);

    for (const bad of [{ status: 99 }, { method: "get" }, { url: "not a url" }, { url: "ftp://h.example/x" }, { body: 5 }, { headers: { a: 1 } }, { sentAt: -1 }]) {
      assert.throws(() => good.record(resp(bad as Partial<GuardResponse>)), RedactionError, JSON.stringify(bad));
    }
    assert.throws(() => good.record(resp({ body: "x".repeat(5 * 1024 * 1024 + 1) })), RedactionError);
    assert.throws(() => good.record(null as unknown as GuardResponse), RedactionError);

    assert.equal(snapshot(dir), before, "a failed record changed the evidence directory");
    assert.equal(good.verify().ok, true);
    // Size alone is not a failure: a 300 000 row response is a count and one sample.
    assert.equal(good.record(resp({ body: `[${"1,".repeat(300_000)}1]` })).rows, 300_001);
  } finally { done(); }
});

function tamper(dir: string, how: (text: string) => string): void {
  writeFileSync(join(dir, "ledger.jsonl"), how(ledgerText(dir)));
}

test("append-only holds: an edit, a deletion, a reorder or a forged line is detected, and the ledger then refuses new writes", () => {
  const attacks: Record<string, (t: string) => string> = {
    "edit a status": (t) => t.replace('"status":200', '"status":403'),
    "edit a url": (t) => t.replace("profiles", "orders  "),
    "delete a middle line": (t) => { const l = t.split("\n"); l.splice(2, 1); return l.join("\n"); },
    "delete the first line": (t) => t.split("\n").slice(1).join("\n"),
    "swap two lines": (t) => { const l = t.split("\n"); [l[2], l[3]] = [l[3]!, l[2]!]; return l.join("\n"); },
    "duplicate a line": (t) => { const l = t.split("\n"); l.splice(2, 0, l[2]!); return l.join("\n"); },
    "forge a line at the end": (t) => `${t}${JSON.stringify({ ...JSON.parse(t.split("\n")[1]!), seq: 5, status: 500 })}\n`,
    "forge a line with a correct seq and a wrong prev": (t) => {
      const last = JSON.parse(t.trimEnd().split("\n").pop()!) as Record<string, unknown>;
      return `${t}${JSON.stringify({ ...last, seq: (last["seq"] as number) + 1, prev: "0".repeat(64) })}\n`;
    },
    "replace a line with unreadable text": (t) => { const l = t.split("\n"); l[2] = "garbage"; return l.join("\n"); },
    "blank line": (t) => t.replace("\n", "\n\n"),
    "an unreadable line and a fake recovery marker": (t) => {
      const last = JSON.parse(t.trimEnd().split("\n").pop()!) as Record<string, unknown>;
      const fake = { v: 1, type: "recovered", seq: (last["seq"] as number) + 1, ts: last["ts"], prev: sha256(t.trimEnd().split("\n").pop()!), tornBytes: 3, tornSha256: "0".repeat(64) };
      return `${t}abc\n${JSON.stringify(fake)}\n`;
    },
  };
  for (const [name, attack] of Object.entries(attacks)) {
    const { dir, done } = tmp();
    try {
      const l = openLedger(dir);
      for (let i = 0; i < 3; i++) l.record(resp({ requestId: i + 1 }));
      assert.equal(l.verify().ok, true);
      tamper(dir, attack);
      assert.equal(verifyLedger(dir).ok, false, `${name}: not detected`);
      writeFileSync(join(dir, "r.pdf"), "report");
      const before = snapshot(dir);
      assert.throws(() => l.record(resp()), (e) => e instanceof LedgerCorruptError && e.exitCode === 42, name);
      assert.throws(() => l.purge({ reportPath: join(dir, "r.pdf") }), LedgerCorruptError, name);
      assert.throws(() => openLedger(dir), LedgerCorruptError, name);
      assert.equal(snapshot(dir), before, `${name}: a refused write still changed something`);
    } finally { done(); }
  }
});

test("append-only holds: the ledger object has no way to update, rewrite, truncate or delete", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    assert.deepEqual(Object.keys(l).sort(), ["dir", "head", "path", "purge", "record", "recordFailure", "verify"]);
    assert.ok(Object.isFrozen(l));
    assert.throws(() => { (l as unknown as Record<string, unknown>)["record"] = () => undefined; }, TypeError);
    assert.throws(() => { (l as unknown as Record<string, unknown>)["rewrite"] = () => undefined; }, TypeError);
    assert.ok(!Object.keys(l).some((k) => /update|delete|remove|rewrite|truncate|edit|set|clear|reset/i.test(k)));
  } finally { done(); }
});

test("append-only holds: even a positional write cannot overwrite earlier lines (the ledger is opened for appending)", { skip: process.platform !== "linux" }, () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir, { write: (fd, data) => writeSync(fd, data, 0, data.length, 0) }); // asks for position 0 every time
    l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    assert.equal(l.verify().ok, true);
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["init", "request", "request"]);
  } finally { done(); }
});

test("files and directories are private to the owner", { skip: process.platform === "win32" }, () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(join(dir, "ev"));
    const e = l.record(resp());
    assert.equal(statSync(join(dir, "ev")).mode & 0o777, 0o700);
    assert.equal(statSync(join(dir, "ev", "captures")).mode & 0o777, 0o700);
    assert.equal(statSync(join(dir, "ev", "ledger.jsonl")).mode & 0o777, 0o600);
    assert.equal(statSync(join(dir, "ev", "captures", e.capture.file)).mode & 0o777, 0o600);
  } finally { done(); }
});

// ---- crashes: a real process, killed halfway through a write ---------------------------------------------------

interface Exit { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }
function run(script: string, env: Record<string, string>): Promise<Exit> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

// Writes half of the Nth write to disk and then dies with SIGKILL: no finally blocks, no cleanup, lock file left behind.
const CRASH = `
  import { createLedger, parseScope } from ${JSON.stringify(IDX)};
  import { scopeObject } from ${JSON.stringify(HELPERS)};
  import { writeSync } from "node:fs";
  let n = 0;
  const at = Number(process.env.CRASH_AT);
  const l = createLedger(parseScope(scopeObject()), { dir: process.env.DIR, write: (fd, data) => {
    n++;
    if (n === at) { writeSync(fd, data.subarray(0, Math.floor(data.length / 2))); process.kill(process.pid, "SIGKILL"); }
    return writeSync(fd, data);
  } });
  l.record({ requestId: 9, sentAt: 1766145600000, method: "GET", url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=2", status: 200, headers: {}, body: "[{\\"id\\":1}]", truncated: false });
`;

test("a crash in the middle of appending a line leaves a valid ledger that recovers without rewriting anything", async () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    const before = readFileSync(join(dir, "ledger.jsonl"));

    const exit = await run(CRASH, { DIR: dir, CRASH_AT: "2" }); // write 1 is the capture file, write 2 is the ledger line
    assert.equal(exit.signal, "SIGKILL", exit.stderr);
    const torn = readFileSync(join(dir, "ledger.jsonl"));
    assert.ok(torn.length > before.length, "a fragment was written");
    assert.ok(torn.subarray(0, before.length).equals(before), "earlier lines are untouched");
    assert.ok(existsSync(join(dir, "ledger.lock")), "the killed process left its lock behind");

    const crashed = verifyLedger(dir);
    assert.equal(crashed.ok, true, JSON.stringify(crashed));
    assert.equal(crashed.tornTail, true);
    assert.equal(crashed.entries, 3); // init + 2 requests; the fragment is not an entry

    const started = Date.now();
    const next = openLedger(dir).record(resp({ requestId: 3 }));
    assert.ok(Date.now() - started < 3000, "a dead process's lock is cleared at once, not after a timeout");
    assert.ok(!existsSync(join(dir, "ledger.lock")));

    const after = verifyLedger(dir);
    assert.equal(after.ok, true, JSON.stringify(after));
    assert.equal(after.tornTail, false);
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["init", "request", "request", "torn", "recovered", "request"]);
    const fragment = torn.subarray(before.length);
    const marker = lines(dir)[4]!;
    assert.equal(marker["tornBytes"], fragment.length);
    assert.equal(marker["tornSha256"], sha256(fragment));
    const kept = readFileSync(join(dir, "ledger.jsonl"));
    assert.ok(kept.subarray(0, torn.length).equals(torn), "the fragment is kept, not deleted");
    assert.equal(next.seq, 4);
  } finally { done(); }
});

test("a crash in the middle of a capture file leaves the ledger untouched and the half file for purge to sweep", async () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp({ requestId: 1 }));
    const before = readFileSync(join(dir, "ledger.jsonl"));
    const exit = await run(CRASH, { DIR: dir, CRASH_AT: "1" });
    assert.equal(exit.signal, "SIGKILL", exit.stderr);
    assert.ok(readFileSync(join(dir, "ledger.jsonl")).equals(before));
    assert.equal(readdirSync(join(dir, "captures")).length, 2);
    assert.equal(verifyLedger(dir).ok, true);
    l.record(resp({ requestId: 2 }));
    writeFileSync(join(dir, "report.txt"), "delivered");
    const purged = l.purge({ reportPath: join(dir, "report.txt") });
    assert.equal(purged.orphans.length, 1, "the half-written capture is reported as an orphan");
    assert.equal(readdirSync(join(dir, "captures")).length, 0);
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("a crash during the very first write still leaves a ledger that can be opened", async () => {
  const { dir, done } = tmp();
  try {
    const exit = await run(CRASH, { DIR: dir, CRASH_AT: "1" }); // the init line is write 1
    assert.equal(exit.signal, "SIGKILL", exit.stderr);
    assert.equal(verifyLedger(dir).problems.length, 1); // nothing committed yet: "empty"
    const l = openLedger(dir);
    l.record(resp());
    const v = l.verify();
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["torn", "recovered", "init", "request"]);
  } finally { done(); }
});

test("a half-written line followed by a newline (crash after the fragment) is also recovered", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp());
    appendFileSync(join(dir, "ledger.jsonl"), '{"v":1,"type":"requ\n');
    assert.equal(verifyLedger(dir).ok, true);
    l.record(resp());
    assert.equal(verifyLedger(dir).ok, true);
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["init", "request", "torn", "recovered", "request"]);
  } finally { done(); }
});

test("several processes recording at once produce one unbroken chain", async () => {
  const { dir, done } = tmp();
  try {
    const script = `
      import { createLedger, parseScope } from ${JSON.stringify(IDX)};
      import { scopeObject } from ${JSON.stringify(HELPERS)};
      const l = createLedger(parseScope(scopeObject()), { dir: process.env.DIR });
      for (let i = 0; i < 10; i++) l.record({ requestId: i, sentAt: 1766145600000, method: "GET", url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=2", status: 200, headers: {}, body: "[]", truncated: false });
    `;
    const exits = await Promise.all([1, 2, 3, 4].map(() => run(script, { DIR: dir })));
    for (const x of exits) assert.equal(x.code, 0, x.stderr);
    const v = verifyLedger(dir);
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.equal(v.entries, 41); // init once, 40 requests
    assert.equal(readdirSync(join(dir, "captures")).length, 40);
    assert.ok(!existsSync(join(dir, "ledger.lock")));
  } finally { done(); }
});

// ---- where the ledger lives and what it will accept ---------------------------------------------------------------

test("a ledger belongs to one engagement", () => {
  const { dir, done } = tmp();
  try {
    openLedger(dir);
    const other = parseScope(scopeObject({ window: { start: "2026-12-19T00:00:00Z", end: "2027-01-10T00:00:00Z" } }));
    assert.throws(() => createLedger(other, { dir }), (e) => e instanceof LedgerCorruptError && /different engagement/.test(e.message));
  } finally { done(); }
});

test("the directory defaults to <scope file>.evidence for a loaded scope, and is required otherwise", () => {
  const { dir, done } = tmp();
  try {
    const file = join(dir, "scope.json");
    writeFileSync(file, JSON.stringify(scopeObject()));
    const l = createLedger(loadScope(file));
    assert.equal(l.dir, `${file}.evidence`);
    assert.ok(existsSync(join(`${file}.evidence`, "ledger.jsonl")));
    assert.throws(() => createLedger(parseScope(scopeObject())), UsageError);
    assert.throws(() => createLedger(scopeObject() as never, { dir }), (e) => (e as { code: string }).code === "SCOPE_INVALID");
  } finally { done(); }
});

test("the ledger takes what guard.request() returns, and never sends anything itself", async () => {
  const { dir, done } = tmp();
  try {
    const { guard, env } = makeGuard();
    const res = await guard.request({ url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=2&apikey=sb_publishable_AbCdEf123456" });
    assert.equal(env.calls.length, 1);
    const l = openLedger(dir);
    const e = l.record(res, { correlationId: "t1" });
    l.verify();
    l.head();
    writeFileSync(join(dir, "report.txt"), "delivered");
    l.purge({ reportPath: join(dir, "report.txt") });
    assert.equal(env.calls.length, 1, "record, verify, head and purge sent nothing");
    assert.equal(e.requestId, res.requestId);
    assert.ok(!allBytes(dir).includes("AbCdEf123456"));
    assert.equal(guard.stats().sent, 1);
  } finally { done(); }
});

test("people named in the scope file are masked in free text without being told to", () => {
  const { dir, done } = tmp();
  try {
    const scope = scopeObject() as { authorization: { owner_name: string }; emergency_contact: { name: string } };
    const l = createLedger(parseScope(scopeObject()), { dir, freeText: "keep" });
    l.record(resp({ headers: { "content-type": "text/plain" }, body: `ticket from ${scope.emergency_contact.name} about ${scope.authorization.owner_name}` }));
    const disk = allBytes(dir);
    assert.ok(!disk.includes(scope.emergency_contact.name) && !disk.includes(scope.authorization.owner_name));
    assert.ok(disk.includes("[name]"));
  } finally { done(); }
});

test("a request with no response is recorded too, so the ledger matches the guard's request count", async () => {
  const { dir, done } = tmp();
  try {
    const { guard, env } = makeGuard();
    const l = openLedger(dir);
    const ok = await guard.request({ url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=1" });
    l.record(ok);
    const sentAfterOne = guard.stats().sent;
    let denial: unknown;
    try { await guard.request({ url: "https://evil.example/rest/v1/profiles?apikey=SECRETKEY1234567890" }); } catch (e) { denial = e; }
    assert.ok(denial !== undefined, "the guard refused an out-of-scope host");
    const f = l.recordFailure({ method: "get", url: "https://evil.example/rest/v1/profiles?apikey=SECRETKEY1234567890&email=eq.a%40b.com" }, denial, { correlationId: "deny-1" });
    assert.equal(f.type, "failure");
    assert.equal(f.method, "GET");
    assert.equal(f.url, "https://evil.example/rest/v1/profiles?apikey=[secret]&email=eq.[email]");
    assert.match(f.code, /^[A-Z_]+$/);
    assert.equal(f.code, (denial as { code: string }).code);
    assert.equal(l.recordFailure({ url: "https://h.example/x" }, new Error("socket hang up")).code, "UNKNOWN");
    assert.equal(l.recordFailure({ url: "https://h.example/x" }, null).method, "?");
    assert.equal(l.verify().ok, true);
    assert.ok(!allBytes(dir).includes("SECRETKEY1234567890"));
    assert.equal(env.calls.length, sentAfterOne, "recording a failure sends nothing");
    // A request refused for its URL (not https, unparseable, too long) is still a request: it is recorded, without its text.
    for (const url of ["not a url SECRETKEY1234567890", "ftp://h.example/x", `https://h.example/${"a".repeat(9000)}`]) {
      const u = l.recordFailure({ url }, denial, { correlationId: "deny-url" });
      assert.equal(u.url, "[unparseable url]", url.slice(0, 20));
    }
    assert.ok(!allBytes(dir).includes("SECRETKEY1234567890"));
    assert.equal(l.verify().ok, true);
    const before = snapshot(dir);
    assert.throws(() => l.recordFailure({ url: "https://h.example/x" }, null, { correlationId: "a@b.com" }), UsageError);
    assert.equal(snapshot(dir), before);
  } finally { done(); }
});

test("a response dated absurdly far ahead is refused cleanly instead of writing a line the reader cannot parse", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const before = snapshot(dir);
    assert.throws(() => l.record(resp({ sentAt: 8.64e15 })), RedactionError);
    assert.equal(snapshot(dir), before);
  } finally { done(); }
});

test("a symlink planted at ledger.jsonl or captures/ is refused, and nothing is written through it", () => {
  for (const target of ["ledger", "captures"] as const) {
    const { dir, done } = tmp();
    try {
      const l = openLedger(join(dir, "ev"));
      l.record(resp());
      const elsewhere = join(dir, "elsewhere");
      mkdirSync(elsewhere);
      if (target === "ledger") {
        writeFileSync(join(elsewhere, "victim.txt"), "keep me\n");
        renameSync(join(dir, "ev", "ledger.jsonl"), join(elsewhere, "moved.jsonl"));
        symlinkSync(join(elsewhere, "victim.txt"), join(dir, "ev", "ledger.jsonl"));
      } else {
        rmSync(join(dir, "ev", "captures"), { recursive: true });
        symlinkSync(elsewhere, join(dir, "ev", "captures"));
      }
      assert.throws(() => l.record(resp()), (e) => e instanceof LedgerWriteError && /not a plain/.test(e.message), target);
      assert.deepEqual(readdirSync(elsewhere).sort(), target === "ledger" ? ["moved.jsonl", "victim.txt"] : []);
      if (target === "ledger") assert.equal(readFileSync(join(elsewhere, "victim.txt"), "utf8"), "keep me\n");
    } finally { done(); }
  }
});

test("lock: a live owner is not robbed of its lock, a long-forgotten one is, and a dead one goes at once", { timeout: 30_000 }, () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const lock = join(dir, "ledger.lock");
    const age = (minutes: number): void => { const t = new Date(Date.now() - minutes * 60_000); utimesSync(lock, t, t); };

    writeFileSync(lock, String(process.ppid)); // the test runner's parent: alive, not us
    age(3);
    const started = Date.now();
    assert.throws(() => l.record(resp()), (e) => e instanceof LedgerWriteError && /locked/.test(e.message));
    assert.ok(Date.now() - started >= 4000, "it waited instead of stealing the lock");
    assert.ok(existsSync(lock), "and left the owner's lock alone");

    age(11);
    l.record(resp({ requestId: 2 })); // a live pid, but 11 minutes: treated as a reused pid
    assert.ok(!existsSync(lock));

    writeFileSync(lock, "2147483646"); // no such process
    const t0 = Date.now();
    l.record(resp({ requestId: 3 }));
    assert.ok(Date.now() - t0 < 2000);

    writeFileSync(lock, ""); // no owner written yet, fresh: wait; old: break
    age(2);
    l.record(resp({ requestId: 4 }));
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("by default a 200 response stores no free text at all, and a 403 keeps a masked server message", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp({ body: JSON.stringify([{ id: 1, display: "Sarah Connor from Tunis", memo: "owes Ahmed 300 dinars" }]) }));
    l.record(resp({ status: 403, headers: { "content-type": "text/html" }, body: "<html>Access denied for alice@example.com</html>" }));
    l.record(resp({ status: 200, headers: { "content-type": "text/csv" }, body: "name\nSarah Connor\n" }));
    const disk = allBytes(dir);
    for (const leak of ["Sarah", "Tunis", "Ahmed", "dinars"]) assert.ok(!disk.includes(leak), `${leak} is on disk`);
    assert.ok(disk.includes("Access denied for [email]"), "the error page text is kept, masked");
    assert.ok(disk.includes("[text:23]"));
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test('freeText: "keep" stores strings after masking, for an operator who accepts that', () => {
  const { dir, done } = tmp();
  try {
    openLedger(dir, { freeText: "keep" }).record(resp({ body: JSON.stringify([{ id: 1, display: "plain words" }]) }));
    assert.ok(allBytes(dir).includes("plain words"));
  } finally { done(); }
});

test("in the default mode free text is never stored, so even a redactor that masks nothing has nothing to leak in a sample", () => {
  const { dir, done } = tmp();
  try {
    const identity: Redactor = { text: (s) => s, url: (s) => s, json: (v) => v, headers: (h) => ({ headers: { ...h }, dropped: [] }) };
    const line = openLedger(dir, { redactor: identity }).record(resp({ body: '[{"title":"mail bob@example.com"}]' }));
    assert.equal(line.type, "request");
    assert.ok(!allBytes(dir).includes("bob@example.com"));
  } finally { done(); }
});
