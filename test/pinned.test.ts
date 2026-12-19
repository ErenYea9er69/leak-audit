import assert from "node:assert/strict";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { OutOfScopeError, TransportError, createGuard, createPinnedTransport, parseScope } from "../src/index.js";
import { PROJECT, fakeEnv, scopeObject } from "./helpers.js";
import { TLS_CERT, TLS_KEY } from "./tls-fixture.js";

const LOOPBACK = [{ address: "127.0.0.1", family: 4 }];

async function withServer(handler: Parameters<typeof createServer>[1], fn: (base: string) => Promise<void>): Promise<void> {
  const server: Server = createServer({ cert: TLS_CERT, key: TLS_KEY }, handler);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    await fn(`https://localhost:${(server.address() as AddressInfo).port}`);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

// Reaches the local server on purpose: the test seams allow loopback, and the production defaults never do.
const local = (resolver = async () => LOOPBACK) => createPinnedTransport({ resolver, isAllowed: () => true, ca: TLS_CERT });

test("DNS rebinding: a host that answers with a private address is refused at connect time, with the guard's own error", async () => {
  const calls: string[] = [];
  const t = createPinnedTransport({ resolver: async (h) => { calls.push(h); return [{ address: "10.0.0.1", family: 4 }]; } });
  await assert.rejects(t("https://rebind.example/x"), (e) => e instanceof OutOfScopeError && e.exitCode === 20);
  for (const records of [
    [{ address: "127.0.0.1", family: 4 }],
    [{ address: "169.254.169.254", family: 4 }],
    [{ address: "8.8.8.8", family: 4 }, { address: "10.0.0.1", family: 4 }], // one bad address among good ones refuses the lot
    [{ address: "::ffff:7f00:1", family: 6 }],
    [],
  ]) {
    await assert.rejects(createPinnedTransport({ resolver: async () => records })("https://rebind.example/x"), OutOfScopeError, JSON.stringify(records));
  }
  assert.deepEqual(calls, ["rebind.example"]);
});

test("a name is resolved once per request, and the socket connects to the address that was checked", async () => {
  let resolutions = 0;
  const seen: (string | undefined)[] = [];
  await withServer((req, res) => { seen.push(req.socket.remoteAddress); res.end("ok"); }, async (base) => {
    const t = local(async () => { resolutions++; return LOOPBACK; });
    await (await t(`${base}/a`)).text();
    await (await t(`${base}/b`)).text();
    assert.equal(resolutions, 2, "one resolution per request, none for the check and another for the connect");
    assert.deepEqual(seen, ["127.0.0.1", "127.0.0.1"]);
  });
});

test("a resolver that changes its answer is judged afresh on every request", async () => {
  await withServer((_, res) => res.end("ok"), async (base) => {
    let answer = LOOPBACK;
    const t = createPinnedTransport({ resolver: async () => answer, isAllowed: (a) => a === "127.0.0.1", ca: TLS_CERT });
    assert.equal((await t(`${base}/`)).status, 200);
    answer = [{ address: "10.0.0.1", family: 4 }]; // the second answer an attacker's DNS server would give
    await assert.rejects(t(`${base}/`), OutOfScopeError);
  });
});

test("DNS failure surfaces as a transport error, not a crash", async () => {
  const t = createPinnedTransport({ resolver: async () => { throw new Error("ENOTFOUND nowhere.example"); } });
  await assert.rejects(t("https://nowhere.example/"), (e) => e instanceof TransportError && /DNS lookup for nowhere\.example failed/.test(e.message));
});

test("status, headers, bodies, redirects, HEAD, 204 and compressed responses come back as a normal Response", async () => {
  await withServer((req, res) => {
    const url = req.url ?? "";
    if (url === "/json") { res.writeHead(200, { "content-type": "application/json", "set-cookie": ["a=1", "b=2"] }); res.end('[{"id":1}]'); }
    else if (url === "/redirect") { res.writeHead(302, { location: "https://elsewhere.example/x" }); res.end(); }
    else if (url === "/empty") { res.writeHead(204); res.end(); }
    else if (url === "/gzip") { res.writeHead(200, { "content-encoding": "gzip", "content-type": "text/plain" }); res.end(gzipSync("compressed body")); }
    else if (url === "/missing") { res.writeHead(404, { "content-type": "application/json" }); res.end('{"code":"PGRST116"}'); }
    else if (req.method === "POST") { let b = ""; req.on("data", (d) => (b += d)); req.on("end", () => res.end(`echo:${b}:${req.headers["x-probe"]}`)); }
    else { res.end("default"); }
  }, async (base) => {
    const t = local();
    const json = await t(`${base}/json`, { headers: { "x-probe": "1" } });
    assert.equal(json.status, 200);
    assert.equal(json.headers.get("content-type"), "application/json");
    assert.deepEqual(json.headers.getSetCookie(), ["a=1", "b=2"]);
    assert.equal(await json.text(), '[{"id":1}]');

    const redirect = await t(`${base}/redirect`);
    assert.equal(redirect.status, 302, "a redirect is returned, not followed");
    assert.equal(redirect.headers.get("location"), "https://elsewhere.example/x");

    assert.equal((await t(`${base}/empty`)).status, 204);
    const head = await t(`${base}/json`, { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), "");

    const gz = await t(`${base}/gzip`);
    assert.equal(await gz.text(), "compressed body");
    assert.equal(gz.headers.get("content-encoding"), null);

    const missing = await t(`${base}/missing`);
    assert.equal(missing.status, 404);
    assert.equal(await missing.text(), '{"code":"PGRST116"}');

    const posted = await t(`${base}/x`, { method: "POST", body: '{"a":1}', headers: { "x-probe": "yes" } });
    assert.equal(await posted.text(), 'echo:{"a":1}:yes');
  });
});

test("a certificate the system does not trust is refused, and an abort stops a stalled request", async () => {
  await withServer((_, res) => { res.writeHead(200); res.write("start"); /* never ends */ }, async (base) => {
    const untrusting = createPinnedTransport({ resolver: async () => LOOPBACK, isAllowed: () => true }); // no ca: self-signed is rejected
    await assert.rejects(untrusting(`${base}/`), /self.signed|certificate|SELF_SIGNED/i);

    const res = await local()(`${base}/`, { signal: AbortSignal.timeout(300) });
    await assert.rejects(res.text(), /abort|timeout|terminated/i, "the timeout covers the body too");
  });
});

test("only https URLs and string bodies are accepted, and the guard hands connect-time refusals through unchanged", async () => {
  const t = createPinnedTransport({ resolver: async () => LOOPBACK });
  await assert.rejects(t("http://x.example/"), TransportError);
  await assert.rejects(t("https://x.example/", { method: "POST", body: new Uint8Array(1) as unknown as string }), TransportError);
  await assert.rejects(t(new Request("https://x.example/")), TransportError);

  const env = fakeEnv();
  const guard = createGuard(parseScope(scopeObject()), env.options({ transport: (async () => { throw new OutOfScopeError("rebound"); }) as typeof fetch }));
  await assert.rejects(guard.request({ url: `${PROJECT}/rest/v1/profiles?limit=1` }), (e) => e instanceof OutOfScopeError && e.exitCode === 20);
});
