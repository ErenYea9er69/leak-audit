import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { extname, join } from "node:path";
import { describe, it } from "node:test";
import { createGuard, createPinnedTransport, createRecorder, createRedactor, parseScope, runRecon } from "../src/index.js";
import { allBytes, openLedger, tmp } from "./evidence-helpers.js";
import { fakeEnv, scopeObject } from "./helpers.js";
import { REAL, astResources, walk } from "./real-helpers.js";
import { TLS_CERT, TLS_KEY } from "./tls-fixture.js";

// Recon against a REAL production build: Vite 5, React 18, react-router, supabase-js, minified, hashed file names,
// code-split routes. The application source sits next to the build (test/real/vite-build/src), so what recon finds in the
// minified code is compared with what the TypeScript parser finds in the source it was built from.

const HOST = "app.acme-studio.example";
const DIST = join(REAL, "vite-build/dist");
const SRC = join(REAL, "vite-build/src");
const TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript" };
const LOOPBACK = [{ address: "127.0.0.1", family: 4 }];

async function withBuild(fn: (port: number, seen: string[]) => Promise<void>): Promise<void> {
  const seen: string[] = [];
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const path = (req.url ?? "/").split("?")[0]!;
    seen.push(`${req.method} ${path}`);
    let file = join(DIST, path === "/" ? "index.html" : path);
    try { if (!statSync(file).isFile()) throw new Error("not a file"); } catch { file = join(DIST, "index.html"); } // single-page-app fallback
    const body = readFileSync(file);
    res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "content-length": body.length });
    res.end(req.method === "HEAD" ? undefined : body);
  };
  const server: Server = createServer({ cert: TLS_CERT, key: TLS_KEY }, handler);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try { await fn((server.address() as AddressInfo).port, seen); }
  finally { server.closeAllConnections(); await new Promise<void>((r) => server.close(() => r())); }
}

const bundle = (): string => readFileSync(join(DIST, "assets", readdirSync(join(DIST, "assets")).find((f) => f.startsWith("index-"))!), "utf8");
const signatureOf = (jwt: string): string => jwt.split(".")[2]!;
const jwtsInBundle = (): string[] => bundle().match(/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g) ?? [];

describe("recon on a real minified production build", () => {
  it("finds what the source says, classifies the keys, and keeps both key values off disk", async () => {
    await withBuild(async (port, seen) => {
      const env = fakeEnv();
      const pinned = createPinnedTransport({ resolver: async () => LOOPBACK, isAllowed: () => true, ca: TLS_CERT });
      const transport = (async (input: string | URL | Request, init?: RequestInit) => {
        const u = new URL(String(input));
        return pinned(`https://localhost:${port}${u.pathname}${u.search}`, init);
      }) as typeof fetch;
      const scope = parseScope(scopeObject({ allowed_actions: ["read"], canary_tables: [], limits: { max_requests: 400, max_requests_per_second: 5 }, targets: { hosts: [HOST], api_bases: [], supabase_projects: [] } }));
      const guard = createGuard(scope, env.options({ transport }));
      const t = tmp();
      const ledger = openLedger(t.dir);
      try {
        const { inventory: inv } = await runRecon({ guard, recorder: createRecorder(guard, ledger), redactor: createRedactor(), target: `https://${HOST}/`, now: env.now });
        assert.equal(inv.complete, true);

        // Entry bundle plus the two lazy route chunks, found through Vite's dependency list.
        assert.equal(inv.scripts.fetched.length, 3);
        assert.ok(inv.stack.some((d) => d.name === "Vite") && inv.stack.some((d) => d.name === "React"));
        assert.ok(inv.stack.some((d) => d.name === "Lovable" && d.confidence === "high"), "from the page's meta tags");

        // Backend and keys.
        assert.equal(inv.backends.supabase.length, 1);
        const sb = inv.backends.supabase[0]!;
        assert.equal(sb.ref, "abcdefghijklmnopqrst");
        assert.equal(sb.scope, "out_of_scope");
        assert.equal(sb.publishableKeys.length, 1);
        assert.equal(sb.publishableKeys[0]!.role, "anon");
        assert.equal(inv.secretClassKeys.length, 1);
        assert.equal(inv.secretClassKeys[0]!.kind, "supabase_service_role_jwt");

        // Names: the same set the TypeScript parser finds in the source this bundle was built from, plus the table that is
        // only named inside a select string, which the parser (looking at call arguments) does not list.
        const truth = astResources(walk(SRC));
        const got = new Set(inv.resources.filter((x) => ["table", "bucket", "rpc", "edge_function"].includes(x.kind) && !(x.via.length === 1 && x.via[0] === "embed")).filter((x) => !x.via.includes("path")).map((x) => `${x.kind}:${x.name}`));
        assert.deepEqual([...got].sort(), [...truth].sort());
        const embedded = inv.resources.find((x) => x.name === "order_items");
        assert.deepEqual(embedded?.via, ["embed"]);

        // Routes, and only the application's own API path: realtime-js's /api/broadcast is the library's.
        const pages = inv.routes.pages.map((p) => p.path);
        for (const p of ["/", "/admin", "/dashboard", "/settings/billing"]) assert.ok(pages.includes(p), `route ${p}`);
        assert.deepEqual(inv.routes.apiPaths.map((a) => a.path), ["/api/admin/export"]);

        // Neither key's signature is anywhere in the inventory or the evidence directory.
        const keys = jwtsInBundle();
        assert.equal(keys.length, 2, "the bundle holds the anon key and the service_role key");
        const everything = JSON.stringify(inv) + allBytes(t.dir);
        for (const k of keys) assert.ok(!everything.includes(signatureOf(k)) && !everything.includes(k), "a key value reached disk");

        // Only GET and HEAD, only the scoped host, and the ledger still verifies.
        assert.ok(seen.every((s) => s.startsWith("GET ") || s.startsWith("HEAD ")));
        assert.equal(ledger.verify().ok, true);
      } finally { t.done(); }
    });
  });
});
