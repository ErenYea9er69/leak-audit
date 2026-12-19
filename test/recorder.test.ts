import assert from "node:assert/strict";
import { appendFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  BudgetExceededError,
  InvalidRequestError,
  LedgerCorruptError,
  LedgerWriteError,
  OutOfScopeError,
  RedactionError,
  createGuard,
  createRecorder,
  parseScope,
} from "../src/index.js";
import { readLedgerState } from "../src/ledger-format.js";
import { allBytes, openLedger, tmp } from "./evidence-helpers.js";
import { PROJECT, fakeEnv, scopeObject } from "./helpers.js";

const READ = `${PROJECT}/rest/v1/profiles?limit=2`;

function setup(over: Record<string, unknown> = {}, transport?: typeof fetch) {
  const env = fakeEnv();
  const guard = createGuard(parseScope(scopeObject(over)), env.options(transport === undefined ? {} : { transport }));
  const t = tmp();
  const ledger = openLedger(t.dir);
  const lines = () => readLedgerState(ledger.path).entries.map((e) => e.line);
  return { env, guard, ledger, recorder: createRecorder(guard, ledger), lines, ...t };
}

test("a request that succeeds is sent once and has a request line", async () => {
  const s = setup();
  try {
    const { response, line } = await s.recorder.request({ url: READ }, { correlationId: "anon-read.profiles" });
    assert.equal(response.status, 200);
    assert.equal(line.type, "request");
    assert.equal(line.correlationId, "anon-read.profiles");
    assert.equal(line.requestId, response.requestId);
    assert.equal(s.env.calls.length, 1);
    assert.equal(s.ledger.verify().ok, true);
  } finally { s.done(); }
});

test("every refusal leaves a failure line with the guard's code, and nothing is sent", async () => {
  const s = setup();
  try {
    const denials: [string, string, new (...a: never[]) => Error][] = [
      ["https://evil.example/rest/v1/profiles?limit=1&apikey=SECRETKEY1234567890", "OUT_OF_SCOPE", OutOfScopeError],
      ["not a url SECRETKEY1234567890", "INVALID_REQUEST", InvalidRequestError],
      ["ftp://app.acme-studio.example/x", "INVALID_REQUEST", InvalidRequestError],
    ];
    for (const [url, code, cls] of denials) {
      await assert.rejects(s.recorder.request({ url }, { correlationId: "deny" }), (e) => e instanceof cls, url);
      const last = s.lines().at(-1);
      assert.ok(last?.type === "failure" && last.code === code, `${url}: ${JSON.stringify(last)}`);
    }
    assert.equal(s.env.calls.length, 0);
    assert.ok(!allBytes(s.dir).includes("SECRETKEY1234567890"));
    assert.equal(s.ledger.verify().ok, true);
  } finally { s.done(); }
});

test("a budget stop is recorded, and requests plus failures never fall below the guard's count", async () => {
  const s = setup({ limits: { max_requests: 2, max_requests_per_second: 5 } });
  try {
    await s.recorder.request({ url: READ });
    await s.recorder.request({ url: READ });
    await assert.rejects(s.recorder.request({ url: READ }), BudgetExceededError);
    const types = s.lines().map((l) => l.type);
    assert.deepEqual(types, ["init", "request", "request", "failure"]);
    const accounted = types.filter((t) => t === "request" || t === "failure").length;
    assert.ok(accounted >= s.guard.stats().sent);
  } finally { s.done(); }
});

test("a transport failure is recorded as a failure line, not lost", async () => {
  const s = setup({}, (async () => { throw new Error("socket hang up"); }) as typeof fetch);
  try {
    await assert.rejects(s.recorder.request({ url: READ }), (e) => (e as { code?: string }).code === "TRANSPORT");
    const last = s.lines().at(-1);
    assert.ok(last?.type === "failure" && last.code === "TRANSPORT");
    assert.equal(s.guard.stats().sent, 1, "the budget counted it, and so does the ledger");
  } finally { s.done(); }
});

test("a response that cannot be redacted is not returned, and a failure line says it was dropped", async () => {
  let deep = "1";
  for (let i = 0; i < 100; i++) deep = `[${deep}]`;
  const s = setup({}, (async () => new Response(`[${deep}]`, { status: 200, headers: { "content-type": "application/json" } })) as typeof fetch);
  try {
    await assert.rejects(s.recorder.request({ url: READ }), RedactionError);
    assert.equal(s.guard.stats().sent, 1);
    const last = s.lines().at(-1);
    assert.ok(last?.type === "failure" && last.code === "REDACTION_FAILED", JSON.stringify(last));
    assert.deepEqual(readdirSync(join(s.dir, "captures")), [], "no capture file for the dropped response");
    assert.equal(s.ledger.verify().ok, true);
  } finally { s.done(); }
});

test("when the ledger itself is broken nothing comes back: a success is withheld, a refusal says it could not be recorded", async () => {
  const s = setup();
  try {
    await s.recorder.request({ url: READ });
    appendFileSync(s.ledger.path, "garbage one\ngarbage two\n"); // two unreadable lines in a row: not a crash fragment
    const sentBefore = s.env.calls.length;
    await assert.rejects(s.recorder.request({ url: READ }), LedgerCorruptError);
    assert.equal(s.env.calls.length, sentBefore + 1, "the request went out, but its response is not handed to the check");
    await assert.rejects(
      s.recorder.request({ url: "https://evil.example/x" }),
      (e) => e instanceof LedgerWriteError && /could not be recorded/.test(e.message) && (e.details as { requestFailure: string }).requestFailure === "OUT_OF_SCOPE",
    );
  } finally { s.done(); }
});

test("the recorder sends nothing itself and takes only types from guard.ts", async () => {
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../../src/recorder.ts", import.meta.url), "utf8");
  assert.match(src, /import type \{ Guard, GuardRequest, GuardResponse \} from "\.\/guard\.js";/);
  assert.doesNotMatch(src, /\bfetch\b|node:(?:https?|net|tls|dns)/);
});
