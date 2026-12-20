import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { createLedger, createPinnedTransport, createRedactor, InvalidRequestError, parseScope, ScopeInvalidError } from "../src/index.js";
import { isBlockedHost } from "../src/platform.js";
import { embeddedTables, enumerateResources } from "../src/recon/resources.js";
import { apiPaths } from "../src/recon/routes.js";
import { scanTags } from "../src/recon/html.js";
import { fingerprint } from "../src/recon/fingerprint.js";
import { PROJECT, makeGuard, scopeObject } from "./helpers.js";
import { TLS_CERT, TLS_KEY } from "./tls-fixture.js";

// Each test here pins down a defect that was found by reading the code or by running recon against a real production
// build, and that the earlier tests did not cover. All of them were reproduced by hand on the 0.5.0 code first.

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

// --- recon: HTML scanner ----------------------------------------------------------------------------------------

test("a Turkish capital İ before the scripts does not make the scanner lose every tag after it", () => {
  const page = (title: string): string => `<html><head><title>${title}</title><script type="module" crossorigin src="/assets/index-AbCd1234.js"></script><SCRIPT SRC="/b.js"></SCRIPT></head></html>`;
  for (const title of ["Istanbul", "İstanbul İİİ İletişim", "ǅ İ ß İ"]) {
    const tags = scanTags(page(title), new Set(["script"]));
    assert.deepEqual(tags.map((t) => t.attrs["src"]), ["/assets/index-AbCd1234.js", "/b.js"], title);
    assert.equal(tags[0]!.attrs["type"], "module");
  }
});

test("the fingerprint still reads meta tags that follow a İ", () => {
  const html = `<html><head><title>İstanbul</title><meta name="author" content="Lovable"><meta name="twitter:site" content="@lovable_dev"></head></html>`;
  const d = fingerprint({ host: "shop.example.tn", headers: {}, html, scriptUrls: [], markers: new Set(), facts: { supabaseConfig: false, firebaseConfig: false, otherApis: 0 } });
  assert.ok(d.some((x) => x.name === "Lovable"));
});

// --- recon: what the code names ---------------------------------------------------------------------------------

test("realtime-js's own /api/broadcast is not reported as an endpoint of the application", () => {
  const vendor = 'e.pathname===""||e.pathname==="/"?e.pathname="/api/broadcast":e.pathname=e.pathname.replace(/\\/$/,"")';
  assert.deepEqual(apiPaths(vendor), []);
  assert.deepEqual(apiPaths(`url.pathname = '/api/broadcast'`), []);
  assert.deepEqual(apiPaths('e.pathname=e.pathname+"/api/broadcast",e.href'), []);
  // The same string in application code is the application's.
  assert.deepEqual(apiPaths(`fetch("/api/broadcast",{method:"POST"})`).map((h) => h.path), ["/api/broadcast"]);
  assert.deepEqual(apiPaths(`fetch("/api/orders")`).map((h) => h.path), ["/api/orders"]);
});

test("tables named only inside a select string are enumerated, marked as embedded", () => {
  assert.deepEqual(embeddedTables("*, order_items(*), author:profiles!author_id(name), ...org(id), count(), price.sum()"), ["order_items", "profiles", "org"]);
  const src = ['t.from("orders").select("*, order_items(*)");', 'a.from("x").select(`\n id,\n comments (body),\n owner:profiles!inner(name)\n`);', 'k.from("z").select("*");', 'b.from("y").insert({a:1});'].join("\n");
  const got = enumerateResources(src).map((h) => `${h.name}:${h.via}`).sort();
  assert.deepEqual(got, ["comments:embed", "order_items:embed", "orders:call", "profiles:embed", "x:call", "y:call", "z:call"]);
  // An embed takes the schema of the call it sits in.
  const withSchema = enumerateResources('db.schema("app").from("a").select("*, b(*)")').find((h) => h.name === "b");
  assert.equal(withSchema?.schema, "app");
});

// --- evidence: numbers ------------------------------------------------------------------------------------------

test("long JSON numbers are masked in the redactor, whatever the column is called", () => {
  const r = createRedactor();
  const out = r.json({ customer_ref: 4111111111111111, contact: 21620123456, cin_digits: 12345678, balance: 120.5, qty: 3, year: 2026, small_n: 123456, big: 1e21 }) as Record<string, unknown>;
  assert.deepEqual({ ...out }, { customer_ref: "[card]", contact: "[id]", cin_digits: "[id]", balance: 120.5, qty: 3, year: 2026, small_n: 123456, big: "[id]" });
  const t: Record<string, number> = {};
  r.json([5551234567], t as never);
  assert.equal(t["id"], 1);
});

test("a card number or a phone stored as a JSON number never reaches the capture file", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-num-"));
  try {
    const ledger = createLedger(parseScope(scopeObject()), { dir });
    const body = JSON.stringify([{ customer_ref: 4111111111111111, contact: 21620123456, tn_cin: 12345678, qty: 3 }]);
    ledger.record({ requestId: 1, sentAt: Date.now(), method: "GET", url: `${PROJECT}/rest/v1/clients?limit=1`, status: 200, headers: { "content-type": "application/json" }, body, truncated: false });
    const disk = readdirSync(join(dir, "captures")).map((f) => readFileSync(join(dir, "captures", f), "utf8")).join("\n");
    for (const secret of ["4111111111111111", "21620123456", "12345678"]) assert.ok(!disk.includes(secret), `${secret} was written to disk`);
    assert.ok(disk.includes('"qty": 3'), "small numbers stay readable");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- guard ------------------------------------------------------------------------------------------------------

test("a method override in the query string is refused, like the override headers", () => {
  const { guard } = makeGuard();
  for (const q of ["_method=DELETE", "_METHOD=DELETE", "x-http-method-override=PUT", "X-HTTP-Method=DELETE", "x-method-override=PATCH", "_http_method=DELETE"]) {
    assert.throws(() => guard.evaluate({ url: `${PROJECT}/rest/v1/profiles?limit=1&${q}` }), InvalidRequestError, q);
  }
  assert.doesNotThrow(() => guard.evaluate({ url: `${PROJECT}/rest/v1/profiles?limit=1&method=eq.get` }));
});

function jwt(role: string): string {
  const b = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "HS256", typ: "JWT" })}.${b({ iss: "supabase", ref: "abcdefghijklmnopqrst", role })}.${Buffer.from("not-a-real-signature-0123456789").toString("base64url")}`;
}

test("the guard never sends a secret-class key: not in a header, not as a Bearer token, not in the query", () => {
  const { guard } = makeGuard();
  const service = jwt("service_role");
  const sbSecret = "sb_secret_abcdefghijklmnopqrstuvwx";
  const attempts: { headers?: Record<string, string>; query?: string }[] = [
    { headers: { apikey: service } },
    { headers: { Authorization: `Bearer ${service}` } },
    { headers: { apikey: sbSecret } },
    { headers: { authorization: `bearer   ${sbSecret}` } },
    { query: `&apikey=${service}` },
    { query: `&token=${sbSecret}` },
  ];
  for (const a of attempts) {
    assert.throws(
      () => guard.evaluate({ url: `${PROJECT}/rest/v1/profiles?limit=1${a.query ?? ""}`, ...(a.headers ? { headers: a.headers } : {}) }),
      (e) => e instanceof InvalidRequestError && !String(e.message).includes(service) && !String(e.message).includes(sbSecret),
      JSON.stringify(a).slice(0, 60),
    );
  }
  // What a stranger legitimately holds stays allowed.
  const allowed: Record<string, string>[] = [{ apikey: jwt("anon") }, { authorization: `Bearer ${jwt("authenticated")}` }, { apikey: "sb_publishable_abcdefghijklmnopqrstuvwx" }];
  for (const headers of allowed) {
    assert.doesNotThrow(() => guard.evaluate({ url: `${PROJECT}/rest/v1/profiles?limit=1`, headers }));
  }
});

// --- scope and platform -----------------------------------------------------------------------------------------

test("an api_base cannot be a shared hosting domain itself, same rule as a host", () => {
  for (const b of ["https://vercel.app/api", "https://lovable.app/v1", "https://supabase.co/rest/v1"]) {
    assert.throws(() => parseScope(scopeObject({ targets: { api_bases: [b] } })), ScopeInvalidError, b);
  }
  assert.doesNotThrow(() => parseScope(scopeObject({ targets: { api_bases: ["https://my-api.vercel.app/v1"], supabase_projects: ["abcdefghijklmnopqrst"] } })));
});

test("a trailing dot does not turn platform infrastructure into an ordinary host", () => {
  for (const h of ["supabase.com.", "api.stripe.com.", "x.lovable.dev."]) assert.ok(isBlockedHost(h), h);
  assert.ok(!isBlockedHost("app.acme-studio.example."));
});

// --- command line -----------------------------------------------------------------------------------------------

test("recon with a URL that cannot be parsed is a usage error (exit 2), not an internal error", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
  try {
    const day = 86_400_000;
    const file = join(dir, "scope.json");
    writeFileSync(file, JSON.stringify(scopeObject({
      window: { start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() },
      authorization: { owner_name: "Acme Studio Ltd", owner_email: "owner@acme-studio.example", permission_ref: "SOW-2026-014", granted_on: new Date(Date.now() - 2 * day).toISOString().slice(0, 10) },
    })));
    const r = spawnSync(process.execPath, [CLI, "recon", file, "not a url"], { encoding: "utf8" });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /USAGE/);
    assert.doesNotMatch(r.stderr, /internal error|at new URL/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- transport --------------------------------------------------------------------------------------------------

test("when the reader stops early on a compressed response, the connection is closed with it", async () => {
  const plain = Buffer.alloc(8 * 1024 * 1024);
  for (let i = 0; i < plain.length; i += 4) plain.writeUInt32LE((i * 2654435761) >>> 0, i); // not compressible to nothing
  const gz = gzipSync(plain, { level: 1 });
  let closed!: () => void;
  const socketClosed = new Promise<void>((r) => (closed = r));
  const server = createServer({ cert: TLS_CERT, key: TLS_KEY }, (req, res) => {
    req.socket.once("close", closed);
    res.writeHead(200, { "content-type": "text/javascript", "content-encoding": "gzip" });
    res.write(gz.subarray(0, 64 * 1024));
    res.write(gz.subarray(64 * 1024)); // more than the reader will take; the server keeps the connection open
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const port = (server.address() as AddressInfo).port;
    const transport = createPinnedTransport({ resolver: async () => [{ address: "127.0.0.1", family: 4 }], isAllowed: () => true, ca: TLS_CERT });
    const res = await transport(`https://localhost:${port}/x.js`, { signal: AbortSignal.timeout(15_000) });
    const reader = res.body!.getReader();
    await reader.read();
    await reader.cancel();
    const outcome = await Promise.race([socketClosed.then(() => "closed"), new Promise((r) => setTimeout(() => r("open"), 3000))]);
    assert.equal(outcome, "closed", "the socket stayed open after the reader gave up");
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
});
