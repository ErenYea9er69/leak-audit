import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { BudgetExceededError, createGuard, fileBudget, loadScope, memoryBudget, parseScope } from "../src/index.js";
import { PROJECT, fakeEnv, scopeObject } from "./helpers.js";

const OK = `${PROJECT}/rest/v1/profiles?limit=1`;
const BUDGET_JS = fileURLToPath(new URL("../src/budget.js", import.meta.url));

function tmp(): { dir: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "st-budget-"));
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

test("two guards built from the same scope share one budget", async () => {
  const scope = parseScope(scopeObject({ limits: { max_requests: 5, max_requests_per_second: 5 } }));
  const env = fakeEnv();
  let sent = 0;
  for (let i = 0; i < 4; i++) {
    const g = createGuard(scope, env.options());
    for (let j = 0; j < 5; j++) {
      try { await g.request({ url: OK }); sent++; } catch (e) { assert.ok(e instanceof BudgetExceededError); }
    }
  }
  assert.equal(sent, 5);
  assert.equal(env.calls.length, 5);
});

test("the budget survives a restart: a new store on the same file continues the count", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    const mk = () => fileBudget({ path, engagement: "e1", max: 3, intervalMs: 0 });
    assert.equal(mk().reserve(0).requestId, 1);
    assert.equal(mk().reserve(0).requestId, 2);
    const third = mk();
    assert.equal(third.reserve(0).requestId, 3);
    assert.throws(() => mk().reserve(0), (e) => e instanceof BudgetExceededError && e.exitCode === 24);
    assert.equal(third.used(), 3);
  } finally { done(); }
});

test("pacing is shared too: a second store cannot send inside the first one's interval", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    const a = fileBudget({ path, engagement: "e", max: 10, intervalMs: 500 });
    const b = fileBudget({ path, engagement: "e", max: 10, intervalMs: 500 });
    assert.equal(a.reserve(1000).slotAt, 1000);
    assert.equal(b.reserve(1000).slotAt, 1500);
    assert.equal(a.reserve(1000).slotAt, 2000);
    assert.equal(b.reserve(5000).slotAt, 5000);
  } finally { done(); }
});

test("a new authorization or window is a new engagement with a fresh budget", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    const old = fileBudget({ path, engagement: "old", max: 1, intervalMs: 0 });
    old.reserve(0);
    assert.throws(() => old.reserve(0), BudgetExceededError);
    const next = fileBudget({ path, engagement: "new", max: 1, intervalMs: 0 });
    assert.equal(next.used(), 0);
    assert.equal(next.reserve(0).requestId, 1);
  } finally { done(); }
});

test("a corrupt or unwritable usage file fails closed instead of handing out a fresh budget", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    for (const junk of ["", "not json", '{"v":1}', '{"v":1,"engagement":"e","sent":-1,"next_slot_at":0}', '{"v":2,"engagement":"e","sent":0,"next_slot_at":0}']) {
      writeFileSync(path, junk);
      assert.throws(() => fileBudget({ path, engagement: "e", max: 5, intervalMs: 0 }).reserve(0), BudgetExceededError, junk);
    }
    assert.throws(() => fileBudget({ path: join(dir, "missing-dir", "u.json"), engagement: "e", max: 5, intervalMs: 0 }).reserve(0), BudgetExceededError);
  } finally { done(); }
});

test("a lock left by a crashed run is cleared and the lock is released after use", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    const lock = `${path}.lock`;
    writeFileSync(lock, "");
    const old = new Date(Date.now() - 60_000);
    utimesSync(lock, old, old);
    assert.equal(fileBudget({ path, engagement: "e", max: 5, intervalMs: 0 }).reserve(0).requestId, 1);
    assert.equal(existsSync(lock), false, "lock is released after use");
  } finally { done(); }
});

test("many processes racing on one file never send more than the budget", async () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    const script = `
      import { fileBudget } from ${JSON.stringify(BUDGET_JS)};
      const b = fileBudget({ path: ${JSON.stringify(path)}, engagement: "race", max: 40, intervalMs: 0 });
      let ok = 0;
      for (let i = 0; i < 30; i++) { try { b.reserve(0); ok++; } catch {} }
      process.stdout.write(String(ok));
    `;
    const run = () => new Promise<number>((resolve, reject) => {
      const p = spawn(process.execPath, ["--input-type=module", "-e", script]);
      let out = "";
      let err = "";
      p.stdout.on("data", (d) => (out += d));
      p.stderr.on("data", (d) => (err += d));
      p.on("close", (code) => (code === 0 ? resolve(Number(out)) : reject(new Error(err))));
    });
    const results = await Promise.all(Array.from({ length: 6 }, run)); // 180 attempts against a budget of 40
    assert.equal(results.reduce((a, b) => a + b, 0), 40);
    assert.equal((JSON.parse(readFileSync(path, "utf8")) as { sent: number }).sent, 40);
  } finally { done(); }
});

test("a scope loaded from a file keeps its count next to the file, across guards", async () => {
  const { dir, done } = tmp();
  try {
    const file = join(dir, "scope.json");
    const obj = scopeObject({ limits: { max_requests: 2, max_requests_per_second: 5 } });
    writeFileSync(file, JSON.stringify(obj));
    const env = fakeEnv();
    await createGuard(loadScope(file), env.options()).request({ url: OK });
    await createGuard(loadScope(file), env.options()).request({ url: OK }); // new guard, new scope object, same file
    const third = createGuard(loadScope(file), env.options());
    await assert.rejects(third.request({ url: OK }), BudgetExceededError);
    assert.equal(env.calls.length, 2);
    assert.deepEqual(third.stats(), { sent: 2, remaining: 0, killed: false });
    assert.ok(existsSync(`${file}.usage.json`));

    // Editing targets or raising the budget inside the same engagement keeps the count.
    writeFileSync(file, JSON.stringify(scopeObject({ limits: { max_requests: 3, max_requests_per_second: 5 }, targets: { supabase_projects: ["abcdefghijklmnopqrst"] } })));
    const raised = createGuard(loadScope(file), env.options());
    assert.equal(raised.stats().sent, 2);
    await raised.request({ url: OK });
    await assert.rejects(raised.request({ url: OK }), BudgetExceededError);
  } finally { done(); }
});

test("a scope loaded from a file also finds the STOP file next to it, with no option passed", async () => {
  const { dir, done } = tmp();
  try {
    const file = join(dir, "scope.json");
    writeFileSync(file, JSON.stringify(scopeObject()));
    const env = fakeEnv();
    const g = createGuard(loadScope(file), env.options());
    await g.request({ url: OK });
    writeFileSync(join(dir, "STOP"), "");
    await assert.rejects(g.request({ url: OK }), (e) => (e as { exitCode: number }).exitCode === 25);
    assert.throws(() => createGuard(loadScope(file), env.options()), (e) => (e as { exitCode: number }).exitCode === 25);
  } finally { done(); }
});

test("memoryBudget is atomic and paces", () => {
  const b = memoryBudget({ max: 2, intervalMs: 100 });
  assert.deepEqual(b.reserve(10), { requestId: 1, slotAt: 10 });
  assert.deepEqual(b.reserve(10), { requestId: 2, slotAt: 110 });
  assert.throws(() => b.reserve(10), BudgetExceededError);
  assert.equal(b.used(), 2);
});

test("a stale lock and a dead breaker's marker are cleared by six racing processes without a double hold", async () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    // The crash scene: the previous run died holding the lock, and another died while breaking it.
    writeFileSync(`${path}.lock`, "2147483646");
    writeFileSync(`${path}.lock.break`, "2147483645");
    const script = `
      import { fileBudget } from ${JSON.stringify(BUDGET_JS)};
      const b = fileBudget({ path: ${JSON.stringify(path)}, engagement: "stale", max: 500, intervalMs: 0 });
      const ids = [];
      for (let i = 0; i < 25; i++) ids.push(b.reserve(0).requestId);
      process.stdout.write(ids.join(","));
    `;
    const run = () => new Promise<number[]>((resolve, reject) => {
      const p = spawn(process.execPath, ["--input-type=module", "-e", script]);
      let out = "";
      let err = "";
      p.stdout.on("data", (d) => (out += d));
      p.stderr.on("data", (d) => (err += d));
      p.on("close", (code) => (code === 0 ? resolve(out.split(",").map(Number)) : reject(new Error(err))));
    });
    const all = (await Promise.all(Array.from({ length: 6 }, run))).flat();
    assert.equal(all.length, 150);
    assert.equal(new Set(all).size, 150, "every request id was handed out exactly once: no two processes held the lock together");
    assert.equal((JSON.parse(readFileSync(path, "utf8")) as { sent: number }).sent, 150);
    assert.ok(!existsSync(`${path}.lock`) && !existsSync(`${path}.lock.break`));
  } finally { done(); }
});

test("a live holder is never robbed by a breaker, and the breaker's marker is not left behind", () => {
  const { dir, done } = tmp();
  try {
    const path = join(dir, "u.json");
    writeFileSync(`${path}.lock`, String(process.ppid)); // alive, not us, fresh
    const started = Date.now();
    assert.throws(() => fileBudget({ path, engagement: "e", max: 5, intervalMs: 0 }).reserve(0), BudgetExceededError);
    assert.ok(Date.now() - started >= 4000, "it waited instead of stealing");
    assert.equal(readFileSync(`${path}.lock`, "utf8"), String(process.ppid), "and the owner's lock is untouched");
    assert.ok(!existsSync(`${path}.lock.break`), "no breaker marker left behind");
  } finally { done(); }
});
