import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  ActionNotAllowedError,
  BudgetExceededError,
  InvalidRequestError,
  KillSwitchError,
  LimitViolationError,
  OutOfScopeError,
  PlatformBlockedError,
  WindowExpiredError,
  createGuard,
  parseScope,
} from "../src/index.js";
import { PROJECT, REF, fakeEnv, makeGuard, scopeObject } from "./helpers.js";

const OK_READ = `${PROJECT}/rest/v1/profiles?select=id&limit=3`;

test("positive control: an in-scope read goes through once, redirects are not followed", async () => {
  const { guard, env } = makeGuard();
  const res = await guard.request({ url: OK_READ, headers: { apikey: "anon-key" } });
  assert.equal(res.status, 200);
  assert.equal(res.requestId, 1);
  assert.equal(env.calls.length, 1);
  assert.equal(env.calls[0]!.init.redirect, "manual");
  assert.match(String((env.calls[0]!.init.headers as Record<string, string>)["user-agent"]), /^stranger-test\/.+jane@acme-studio\.example/);
});

test("out-of-scope hosts are refused and never reach the transport", async () => {
  const { guard, env } = makeGuard();
  const bad = [
    "https://evil.example.net/",
    "https://app.acme-studio.example.evil.com/",
    "https://notapp.acme-studio.example/",
    "https://preview.acme-studio.example/",            // wildcard does not match its own apex
    "https://api.acme-studio.example/v2/users",         // outside the api_base path
    "https://api.acme-studio.example/v1/../admin",      // dot segments resolve outside the base
    "https://app.acme-studio.example./",                // trailing-dot host
  ];
  for (const url of bad) {
    await assert.rejects(guard.request({ url }), (e) => e instanceof OutOfScopeError && e.exitCode === 20, url);
  }
  await assert.rejects(
    guard.request({ url: "https://other.supabase.co/rest/v1/profiles?limit=1" }),
    (e) => e instanceof PlatformBlockedError && e.exitCode === 21,
  );
  assert.equal(env.calls.length, 0);
});

test("in-scope hosts, wildcard subdomains and api_base paths are allowed", () => {
  const { guard } = makeGuard();
  for (const url of [
    "https://app.acme-studio.example/",
    "https://x.preview.acme-studio.example/a",
    "https://api.acme-studio.example/v1",
    "https://api.acme-studio.example/v1/users?limit=2",
  ]) {
    assert.doesNotThrow(() => guard.evaluate({ url }), url);
  }
});

test("malformed or sneaky URLs are refused", async () => {
  const { guard, env } = makeGuard();
  for (const url of [
    "http://app.acme-studio.example/",
    "https://app.acme-studio.example@evil.example.net/",
    "https://app.acme-studio.example:8443/",
    "https://app.acme-studio.example/a%2Fb",
    "ftp://app.acme-studio.example/",
    "not a url",
  ]) {
    await assert.rejects(guard.request({ url }), (e) => e instanceof InvalidRequestError && e.exitCode === 26, url);
  }
  assert.equal(env.calls.length, 0);
});

test("platform infrastructure is blocked even when the host is otherwise irrelevant or in scope", async () => {
  const { guard, env } = makeGuard();
  const blocked = [
    "https://api.stripe.com/v1/charges",
    "https://api.supabase.com/v1/projects",
    "https://supabase.com/dashboard",
    "https://app.lovable.dev/projects",
    "https://bolt.new/",
    `${PROJECT}/auth/v1/signup`,
    `${PROJECT}/auth/v1/token?grant_type=password`,
    `${PROJECT}/AUTH/V1/admin/users`,
    `${PROJECT}/auth/./v1/signup`,
    `${PROJECT}//auth//v1/signup`,
    "https://api.acme-studio.example/v1/auth/v1/x".replace("/v1/auth/v1/x", "/auth/v1/x"),
  ];
  for (const url of blocked) {
    await assert.rejects(guard.request({ url }), (e) => e instanceof PlatformBlockedError && e.exitCode === 21, url);
  }
  assert.equal(env.calls.length, 0);
});

test("writes are refused unless they hit a declared canary table", async () => {
  const { guard, env } = makeGuard();
  const notCanary = [
    ["POST", `${PROJECT}/rest/v1/profiles`],
    ["DELETE", `${PROJECT}/rest/v1/profiles?id=eq.1`],
    ["PATCH", `${PROJECT}/rest/v1/profiles?id=eq.1`],
    ["POST", `${PROJECT}/rest/v1/rpc/delete_everything`],
    ["POST", `${PROJECT}/rest/v1/canary_notes_real`],
    ["POST", `${PROJECT}/rest/v1/canary_notes/extra`],
    ["POST", "https://app.acme-studio.example/api/orders"],
    ["POST", "https://api.acme-studio.example/v1/orders"],
    ["PUT", `${PROJECT}/storage/v1/object/avatars/a.png`],
  ] as const;
  for (const [method, url] of notCanary) {
    await assert.rejects(guard.request({ method, url, body: "{}" }), (e) => e instanceof ActionNotAllowedError && e.exitCode === 22, `${method} ${url}`);
  }
  assert.equal(env.calls.length, 0);

  // positive control: the declared canary table accepts writes
  const res = await guard.request({ method: "POST", url: `${PROJECT}/rest/v1/canary_notes`, body: '{"note":"x"}' });
  assert.equal(res.status, 200);
  await guard.request({ method: "patch", url: `${PROJECT}/rest/v1/canary_notes?id=eq.1`, body: "{}" });
  assert.deepEqual(env.calls.map((c) => c.method), ["POST", "PATCH"]);
});

test("a read-only scope refuses even canary writes; odd methods and read bodies are refused", async () => {
  const ro = makeGuard({ allowed_actions: ["read"] });
  await assert.rejects(ro.guard.request({ method: "POST", url: `${PROJECT}/rest/v1/canary_notes`, body: "{}" }), ActionNotAllowedError);
  assert.equal(ro.env.calls.length, 0);

  const { guard, env } = makeGuard();
  await assert.rejects(guard.request({ method: "TRACE", url: OK_READ }), ActionNotAllowedError);
  await assert.rejects(guard.request({ method: "PROPFIND", url: OK_READ }), ActionNotAllowedError);
  await assert.rejects(guard.request({ method: "GET", url: OK_READ, body: "{}" }), ActionNotAllowedError);
  await assert.rejects(guard.request({ method: "GET\n", url: OK_READ }), InvalidRequestError);
  assert.equal(env.calls.length, 0);
});

test("method-override and range headers are refused", async () => {
  const { guard, env } = makeGuard();
  for (const h of ["X-HTTP-Method-Override", "x-method-override", "Range", "Host"]) {
    await assert.rejects(guard.request({ url: OK_READ, headers: { [h]: "DELETE" } }), InvalidRequestError, h);
  }
  assert.equal(env.calls.length, 0);
});

test("limit must be present on table reads and never exceed 3", async () => {
  const { guard, env } = makeGuard();
  const bad = [
    `${PROJECT}/rest/v1/profiles`,
    `${PROJECT}/rest/v1/profiles?select=*`,
    `${PROJECT}/rest/v1/profiles?limit=4`,
    `${PROJECT}/rest/v1/profiles?limit=1000`,
    `${PROJECT}/rest/v1/profiles?limit=-1`,
    `${PROJECT}/rest/v1/profiles?limit=abc`,
    `${PROJECT}/rest/v1/profiles?limit=1&limit=1000`,
    `${PROJECT}/rest/v1/profiles?select=*,orders(*)&limit=1&orders.limit=500`,
    "https://api.acme-studio.example/v1/users?limit=50",
  ];
  for (const url of bad) {
    await assert.rejects(guard.request({ url }), (e) => e instanceof LimitViolationError && e.exitCode === 23, url);
  }
  assert.equal(env.calls.length, 0);
  for (const url of [`${PROJECT}/rest/v1/profiles?limit=3`, `${PROJECT}/rest/v1/profiles?limit=0`, `${PROJECT}/rest/v1/`]) {
    assert.doesNotThrow(() => guard.evaluate({ url }), url);
  }
  assert.throws(() => guard.evaluate({ method: "HEAD", url: `${PROJECT}/rest/v1/profiles` }), LimitViolationError);
  assert.doesNotThrow(() => guard.evaluate({ method: "HEAD", url: `${PROJECT}/rest/v1/profiles?limit=3` }));
});

test("request budget is a hard stop", async () => {
  const { guard, env } = makeGuard({ limits: { max_requests: 2, max_requests_per_second: 5 } });
  await guard.request({ url: OK_READ });
  await guard.request({ url: OK_READ });
  await assert.rejects(guard.request({ url: OK_READ }), (e) => e instanceof BudgetExceededError && e.exitCode === 24);
  assert.equal(env.calls.length, 2);
  assert.deepEqual(guard.stats(), { sent: 2, remaining: 0, killed: false });
});

test("denied requests do not use up the budget", async () => {
  const { guard, env } = makeGuard({ limits: { max_requests: 1, max_requests_per_second: 5 } });
  await assert.rejects(guard.request({ url: "https://evil.example.net/" }), OutOfScopeError);
  await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles` }), LimitViolationError);
  await guard.request({ url: OK_READ });
  assert.equal(env.calls.length, 1);
});

test("concurrent callers cannot exceed the budget", async () => {
  const { guard, env } = makeGuard({ limits: { max_requests: 3, max_requests_per_second: 5 } });
  const results = await Promise.allSettled(Array.from({ length: 8 }, () => guard.request({ url: OK_READ })));
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 3);
  assert.equal(results.filter((r) => r.status === "rejected").length, 5);
  assert.equal(env.calls.length, 3);
});

test("rate cap spaces requests apart", async () => {
  const { guard, env } = makeGuard({ limits: { max_requests: 10, max_requests_per_second: 2 } });
  for (let i = 0; i < 4; i++) await guard.request({ url: OK_READ });
  assert.deepEqual(env.sleeps, [500, 500, 500]);
  const gaps = env.calls.slice(1).map((c, i) => c.at - env.calls[i]!.at);
  assert.ok(gaps.every((g) => g >= 500), `gaps were ${gaps.join(",")}`);
});

test("window expiring mid-run stops the next request", async () => {
  const { guard, env } = makeGuard();
  await guard.request({ url: OK_READ });
  env.advance(30 * 86_400_000);
  await assert.rejects(guard.request({ url: OK_READ }), (e) => e instanceof WindowExpiredError);
  assert.equal(env.calls.length, 1);
});

test("kill switch: in-process call stops everything and cannot be undone", async () => {
  const { guard, env } = makeGuard();
  await guard.request({ url: OK_READ });
  guard.kill("operator pressed stop");
  await assert.rejects(guard.request({ url: OK_READ }), (e) => e instanceof KillSwitchError && e.exitCode === 25);
  assert.throws(() => guard.evaluate({ url: OK_READ }), KillSwitchError);
  assert.equal(env.calls.length, 1);
  assert.equal(guard.stats().killed, true);
});

test("kill switch: a STOP file halts the guard and stays latched after the file is removed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-kill-"));
  const killFile = join(dir, "STOP");
  try {
    const { guard, env } = makeGuard({}, { killFile });
    await guard.request({ url: OK_READ });
    writeFileSync(killFile, "");
    await assert.rejects(guard.request({ url: OK_READ }), KillSwitchError);
    rmSync(killFile);
    await assert.rejects(guard.request({ url: OK_READ }), KillSwitchError);
    assert.equal(env.calls.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("kill switch already engaged at start refuses to build the guard", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-kill-"));
  const killFile = join(dir, "STOP");
  try {
    writeFileSync(killFile, "");
    const env = fakeEnv();
    assert.throws(() => createGuard(parseScope(scopeObject()), env.options({ killFile })), KillSwitchError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("responses are capped so the guard never holds a bulk download", async () => {
  const env = fakeEnv();
  const big = "x".repeat(6 * 1024 * 1024);
  const guard = createGuard(parseScope(scopeObject()), {
    ...env.options(),
    transport: (async () => new Response(big, { status: 200 })) as typeof fetch,
  });
  const res = await guard.request({ url: OK_READ });
  assert.equal(res.truncated, true);
  assert.equal(res.body.length, 5 * 1024 * 1024);
  assert.ok(REF.length === 20);
});

test("a table read needs limit<=3 wherever the PostgREST path sits: behind a proxy prefix too", async () => {
  const { guard, env } = makeGuard();
  const unbounded = [
    "https://api.acme-studio.example/v1/rest/v1/users",
    "https://api.acme-studio.example/v1/rest/v1/users?select=*",
    "https://app.acme-studio.example/api/supabase/rest/v1/users",
    "https://app.acme-studio.example/%72est/v1/users",
    "https://app.acme-studio.example/x/REST/v1/users?select=id",
  ];
  for (const url of unbounded) {
    await assert.rejects(guard.request({ url }), (e) => e instanceof LimitViolationError && e.exitCode === 23, url);
  }
  assert.equal(env.calls.length, 0);
  await assert.rejects(guard.request({ url: "https://app.acme-studio.example/api/supabase/rest/v1/users?limit=50" }), LimitViolationError);
  await assert.rejects(guard.request({ url: "https://app.acme-studio.example/api/supabase/rest/v1/users?limit=2&select=*,orders(*)" }), LimitViolationError);
  // positive control: the same paths with a bound go through
  await guard.request({ url: "https://app.acme-studio.example/api/supabase/rest/v1/users?limit=2" });
  await guard.request({ url: "https://api.acme-studio.example/v1/rest/v1/users?limit=3&select=id,orders(id)&orders.limit=2" });
  // a path that merely looks similar is not a table read
  await guard.request({ url: "https://app.acme-studio.example/api/forest/v1/users" });
  await guard.request({ url: "https://app.acme-studio.example/rest/v2/users" });
  assert.equal(env.calls.length, 4);
});

test("PATCH and DELETE on a canary table need a row filter; select, order and limit do not count as one", async () => {
  const { guard, env } = makeGuard();
  const table = `${PROJECT}/rest/v1/canary_notes`;
  for (const method of ["PATCH", "DELETE", "patch"]) {
    for (const query of ["", "?select=*", "?limit=1", "?order=id.asc&offset=0&select=id", "?on_conflict=id&columns=a", "?apikey=k"]) {
      await assert.rejects(
        guard.request({ method, url: table + query, body: method.toUpperCase() === "DELETE" ? undefined : "{}" }),
        (e) => e instanceof ActionNotAllowedError && /row filter/.test(e.message),
        `${method} ${query}`,
      );
    }
  }
  assert.equal(env.calls.length, 0);
  // positive control: any column filter is enough; POST and PUT are not filtered writes
  await guard.request({ method: "PATCH", url: `${table}?id=eq.1`, body: "{}" });
  await guard.request({ method: "DELETE", url: `${table}?or=(id.eq.1,id.eq.2)` });
  await guard.request({ method: "POST", url: table, body: "[]" });
  assert.deepEqual(env.calls.map((c) => c.method), ["PATCH", "DELETE", "POST"]);
});

test("more platform hosts are never touched: other Supabase domains, identity providers, payment processors", async () => {
  const { guard, env } = makeGuard({ targets: { hosts: ["app.acme-studio.example"], api_bases: [], supabase_projects: [REF] } });
  for (const url of [
    "https://abcdefghijklmnopqrst.supabase.io/rest/v1/x?limit=1", "https://supabase.green/", "https://acme.okta.com/api/v1/users", "https://acme.clerk.accounts.dev/v1/client",
    "https://api.clerk.com/v1/users", "https://api.paddle.com/", "https://api.lemonsqueezy.com/v1/orders", "https://checkout.adyen.com/", "https://api.razorpay.com/v1/payments",
  ]) {
    await assert.rejects(guard.request({ url }), PlatformBlockedError, url);
  }
  assert.equal(env.calls.length, 0);
});

test("kill switch and window expiration triggered during pacing sleep stop the request (G-31)", async () => {
  const env1 = fakeEnv();
  const scope1 = parseScope(scopeObject({ limits: { max_requests: 5, max_requests_per_second: 1 } }));
  let g1!: ReturnType<typeof createGuard>;
  g1 = createGuard(scope1, {
    transport: env1.options().transport,
    now: env1.now,
    sleep: async () => { g1.kill("mid-sleep-stop"); },
  });
  await g1.request({ url: OK_READ });
  await assert.rejects(g1.request({ url: OK_READ }), (e) => e instanceof KillSwitchError && e.exitCode === 25);
  assert.equal(env1.calls.length, 1);

  const env2 = fakeEnv();
  const scope2 = parseScope(scopeObject({ limits: { max_requests: 5, max_requests_per_second: 1 } }));
  let currentNow = env2.now();
  const g2 = createGuard(scope2, {
    transport: env2.options().transport,
    now: () => currentNow,
    sleep: async () => { currentNow = Date.parse(scope2.window.end) + 1000; },
  });
  await g2.request({ url: OK_READ });
  await assert.rejects(g2.request({ url: OK_READ }), (e) => e instanceof WindowExpiredError && e.exitCode === 14);
  assert.equal(env2.calls.length, 1);
});
