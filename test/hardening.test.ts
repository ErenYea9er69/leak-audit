import assert from "node:assert/strict";
import { test } from "node:test";
import {
  InvalidRequestError,
  LimitViolationError,
  OutOfScopeError,
  PlatformBlockedError,
  TransportError,
  createGuard,
  embedPaths,
  parseScope,
} from "../src/index.js";
import { PROJECT, fakeEnv, makeGuard, scopeObject } from "./helpers.js";

const CANARY = `${PROJECT}/rest/v1/canary_notes`;

test("limit cannot be skipped by spelling the path differently", async () => {
  const { guard, env } = makeGuard();
  for (const path of ["/%72est/v1/profiles", "/REST/v1/profiles", "/rest/%76%31/profiles", "/Rest/V1/Profiles"]) {
    await assert.rejects(guard.request({ url: PROJECT + path }), (e) => e instanceof LimitViolationError, path);
  }
  for (const path of ["/rest/v1//profiles", "/rest//v1/profiles", "/rest/v1/profiles;x=1", "/rest/v1/a%25252f"]) {
    await assert.rejects(guard.request({ url: PROJECT + path }), (e) => e instanceof InvalidRequestError && e.exitCode === 26, path);
  }
  assert.equal(env.calls.length, 0);
  assert.doesNotThrow(() => guard.evaluate({ url: `${PROJECT}/%72est/v1/profiles?limit=2` }));
});

test("an auth path is blocked wherever it sits in the path", () => {
  const { guard } = makeGuard();
  for (const url of [
    "https://api.acme-studio.example/v1/supabase/auth/v1/signup",
    `${PROJECT}/x/AUTH/v1`,
    `${PROJECT}/x/%61uth/v1/token`,
  ]) {
    assert.throws(() => guard.evaluate({ url }), (e) => e instanceof PlatformBlockedError, url);
  }
  assert.doesNotThrow(() => guard.evaluate({ url: "https://api.acme-studio.example/v1/author/v10" }));
});

test("more platform and third-party infrastructure is blocked", () => {
  const { guard } = makeGuard();
  for (const host of [
    "api.github.com", "github.com", "vercel.com", "app.netlify.com", "api.openai.com", "api.anthropic.com",
    "www.paypal.com", "tenant.auth0.com", "identitytoolkit.googleapis.com", "accounts.google.com",
  ]) {
    assert.throws(() => guard.evaluate({ url: `https://${host}/` }), (e) => e instanceof PlatformBlockedError, host);
    assert.throws(() => parseScope(scopeObject({ targets: { hosts: [host] }, allowed_actions: ["read"] })), host);
  }
});

test("embedded resources each need their own limit", async () => {
  const { guard, env } = makeGuard();
  const bad = [
    "select=*,orders(*)&limit=1",
    "select=id,orders(id,items(*))&limit=1&orders.limit=2",
    "select=id,o:orders!inner(*)&limit=1&orders.limit=2",
    "select=id,orders()&limit=1",
    "select=id,orders(id&limit=1",
    "select=id)&limit=1",
    "select=(*)&limit=1",
  ];
  for (const q of bad) {
    await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles?${q}` }), (e) => e instanceof LimitViolationError, q);
  }
  assert.equal(env.calls.length, 0);
  const good = [
    "select=id,name&limit=3",
    "select=id,orders(*)&limit=1&orders.limit=3",
    "select=id,orders(id,items(*))&limit=1&orders.limit=2&orders.items.limit=2",
    "select=id,o:orders!inner(*)&limit=1&o.limit=2", // the alias is what PostgREST reads the limit under
    "select=count()&limit=1",
    "select=total:price.sum(),id&limit=1",
    "select=id,orders(count())&limit=1&orders.limit=2",
  ];
  for (const q of good) assert.doesNotThrow(() => guard.evaluate({ url: `${PROJECT}/rest/v1/profiles?${q}` }), q);
});

test("embedPaths reads nesting, aliases, hints and aggregates", () => {
  assert.deepEqual(embedPaths("id,name"), []);
  assert.deepEqual(embedPaths("a(b(c(*)),d(*))"), ["a", "a.b", "a.b.c", "a.d"]);
  assert.deepEqual(embedPaths("x:orders!fk!inner(*)"), ["x"]);
  assert.deepEqual(embedPaths("count(),price.max()"), []);
  assert.equal(embedPaths("a(("), null);
  assert.equal(embedPaths("a(b))"), null);
});

test("headers that move the path, the client, the schema or the framing are refused", async () => {
  const { guard, env } = makeGuard();
  for (const h of [
    "X-Original-URL", "x-rewrite-url", "X-Forwarded-Host", "Forwarded", "X-Forwarded-For", "X-Real-IP",
    "Content-Length", "Transfer-Encoding", "Connection", "Upgrade", "TE", "Expect",
  ]) {
    await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1`, headers: { [h]: "x" } }), InvalidRequestError, h);
  }
  assert.equal(env.calls.length, 0);
});

test("a schema header cannot move a canary write to another schema", async () => {
  const { guard, env } = makeGuard();
  for (const h of ["Content-Profile", "Accept-Profile", "content-profile"]) {
    for (const method of ["POST", "PATCH", "DELETE"]) {
      const url = method === "POST" ? CANARY : `${CANARY}?id=eq.1`; // PATCH and DELETE need a row filter
      await assert.rejects(guard.request({ method, url, body: "{}", headers: { [h]: "private" } }), InvalidRequestError, `${method} ${h}`);
    }
  }
  assert.equal(env.calls.length, 0);
  await guard.request({ method: "POST", url: CANARY, body: "{}", headers: { "Content-Profile": "public" } });
  // Reads may look at another exposed schema: that is what an anonymous-access check needs.
  await guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1`, headers: { "Accept-Profile": "private" } });
  assert.equal(env.calls.length, 2);
});

test("header names and values are validated", () => {
  const { guard } = makeGuard();
  const url = `${PROJECT}/rest/v1/profiles?limit=1`;
  assert.throws(() => guard.evaluate({ url, headers: { "bad name": "x" } }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ url, headers: { "x-a": "line\nbreak" } }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ url, headers: { "x-a": "nul\u0000" } }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ url, headers: { "x-a": "y".repeat(9000) } }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ url, headers: Object.fromEntries(Array.from({ length: 31 }, (_, i) => [`x-h${i}`, "1"])) }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ url, headers: { prefer: "count=exact" } }), InvalidRequestError);
  assert.doesNotThrow(() => guard.evaluate({ url, headers: { apikey: "k", authorization: "Bearer t", prefer: "count=estimated" } }));
});

test("request bodies are strings of bounded size", () => {
  const { guard } = makeGuard();
  assert.throws(() => guard.evaluate({ method: "POST", url: CANARY, body: "x".repeat(64 * 1024 + 1) }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ method: "POST", url: CANARY, body: Buffer.from("x") as unknown as string }), InvalidRequestError);
  assert.throws(() => guard.evaluate({ method: "POST", url: CANARY, body: "é".repeat(40_000) }), InvalidRequestError); // 80 000 bytes
  assert.doesNotThrow(() => guard.evaluate({ method: "POST", url: CANARY, body: "x".repeat(64 * 1024) }));
});

test("transport failures are typed errors and never carry the query string", async () => {
  const env = fakeEnv();
  const down = createGuard(parseScope(scopeObject()), {
    ...env.options(),
    transport: (async () => { throw new Error("boom"); }) as typeof fetch,
  });
  await assert.rejects(down.request({ url: `${PROJECT}/rest/v1/profiles?limit=1&apikey=SECRET123` }), (e) => {
    return e instanceof TransportError && e.exitCode === 30 && !e.message.includes("SECRET123");
  });

  const cut = createGuard(parseScope(scopeObject()), {
    ...env.options(),
    transport: (async () => new Response(new ReadableStream({
      start(c) { c.enqueue(new Uint8Array(3)); c.error(new Error("socket hang up")); },
    }))) as typeof fetch,
  });
  await assert.rejects(cut.request({ url: `${PROJECT}/rest/v1/profiles?limit=1` }), (e) => e instanceof TransportError && /socket hang up/.test(e.message));

  assert.throws(() => makeGuard().guard.evaluate({ url: "https://[bad?apikey=SECRET123" }), (e) => e instanceof InvalidRequestError && !e.message.includes("SECRET123"));
});

test("a host that resolves into the operator's network is refused before anything is sent", async () => {
  for (const bad of [["127.0.0.1"], ["10.0.0.5"], ["169.254.169.254"], ["93.184.216.34", "192.168.1.10"], ["::1"], ["fd00::1"], ["::ffff:10.0.0.1"], []]) {
    const { guard, env } = makeGuard({}, { resolveHost: async () => bad });
    await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1` }), (e) => e instanceof OutOfScopeError && e.exitCode === 20, bad.join(","));
    assert.equal(env.calls.length, 0);
    assert.equal(guard.stats().sent, 0, "a refused target must not use budget");
  }
  const ok = makeGuard({}, { resolveHost: async () => ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] });
  await ok.guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1` });
  assert.equal(ok.env.calls.length, 1);
});

test("a failed DNS lookup is a transport error and uses no budget; denied requests never reach DNS", async () => {
  let lookups = 0;
  const { guard, env } = makeGuard({}, { resolveHost: async () => { lookups++; throw new Error("ENOTFOUND"); } });
  await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1` }), (e) => e instanceof TransportError && e.exitCode === 30);
  await assert.rejects(guard.request({ url: "https://evil.example.net/" }), OutOfScopeError);
  assert.equal(lookups, 1);
  assert.equal(env.calls.length, 0);
  assert.equal(guard.stats().sent, 0);
});

test("the real network transport refuses to run with certificate checks switched off", () => {
  const prev = process.env["NODE_TLS_REJECT_UNAUTHORIZED"];
  process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";
  try {
    assert.throws(() => createGuard(parseScope(scopeObject())), InvalidRequestError);
    assert.doesNotThrow(() => createGuard(parseScope(scopeObject()), fakeEnv().options())); // injected transport: nothing to verify
  } finally {
    if (prev === undefined) delete process.env["NODE_TLS_REJECT_UNAUTHORIZED"];
    else process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = prev;
  }
});
