import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { createGuard, createPinnedTransport, createRecorder, createRedactor, parseScope, runRecon } from "../src/index.js";
import { readLedgerState } from "../src/ledger-format.js";
import { allBytes, openLedger, tmp } from "./evidence-helpers.js";
import { fakeEnv, scopeObject } from "./helpers.js";
import { REAL, astResources, astResourcesOfText, read, walk } from "./real-helpers.js";
import { TLS_CERT, TLS_KEY } from "./tls-fixture.js";

// End to end through the real guard, recorder, ledger and pinned transport. The server is local; only the URL is
// rewritten on its way out (the guard allows no port and https only, so the scoped name cannot be a local port).
// What the server answers with is real files from public repositories (test/real/NOTICE). Two caveats, stated here
// and in the README's verification matrix:
//  - the "script" the page loads is the real source files of the Lovable export joined into one file. A production
//    bundle is minified; that case needs built bundles and is NOT RUN.
//  - the .env file is written from the real public values found in the real client.ts, because the repository (rightly)
//    does not commit one.

const HOST = "app.acme-studio.example";
const LOOPBACK = [{ address: "127.0.0.1", family: 4 }];
const REAL_REF = (/https:\/\/([a-z]{20})\.supabase\.co/.exec(read("lovable/src/integrations/client.ts")))![1]!;

type Site = Record<string, { type: string; body: string | Buffer } | undefined>;

function lovableScript(): string {
  return walk(join(REAL, "lovable/src")).filter((f) => !f.endsWith("main.tsx")).map((f) => readFileSync(f, "utf8")).join("\n;\n");
}

function baseSite(): Site {
  return {
    "/": { type: "text/html; charset=utf-8", body: read("lovable/index.html") },
    "/src/main.tsx": { type: "text/javascript", body: lovableScript() },
    "/robots.txt": { type: "text/plain", body: read("lovable/public/robots.txt") },
    "/sitemap.xml": { type: "application/xml", body: read("lovable/public/sitemap.xml") },
    "/manifest.json": { type: "application/manifest+json", body: read("lovable/public/manifest.json") },
  };
}

interface Seen { method: string; path: string; host: string }

async function withSite(site: Site, fallback: boolean | { type: string; body: string | Buffer }, fn: (port: number, seen: Seen[]) => Promise<void>): Promise<void> {
  const seen: Seen[] = [];
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const path = (req.url ?? "/").split("?")[0]!;
    seen.push({ method: req.method ?? "?", path, host: req.headers.host ?? "" });
    let hit = site[path];
    if (hit === undefined && fallback !== false) hit = fallback === true ? site["/"] : fallback;
    if (hit === undefined) { res.writeHead(404, { "content-type": "text/plain" }).end("Not Found"); return; }
    const body = typeof hit.body === "string" ? Buffer.from(hit.body) : hit.body;
    res.writeHead(200, { "content-type": hit.type, "content-length": body.length });
    res.end(req.method === "HEAD" ? undefined : body);
  };
  const server: Server = createServer({ cert: TLS_CERT, key: TLS_KEY }, handler);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try { await fn((server.address() as AddressInfo).port, seen); }
  finally { server.closeAllConnections(); await new Promise<void>((r) => server.close(() => r())); }
}

async function recon(port: number, over: Record<string, unknown> = {}, opts: { maxRequests?: number; beforeRun?: (g: ReturnType<typeof createGuard>) => void } = {}) {
  const env = fakeEnv();
  const pinned = createPinnedTransport({ resolver: async () => LOOPBACK, isAllowed: () => true, ca: TLS_CERT });
  const wanted: string[] = [];
  const transport = (async (input: string | URL | Request, init?: RequestInit) => {
    const u = new URL(String(input));
    wanted.push(`${u.protocol}//${u.host}`);
    return pinned(`https://localhost:${port}${u.pathname}${u.search}`, init);
  }) as typeof fetch;
  const scope = parseScope(scopeObject({ allowed_actions: ["read"], canary_tables: [], limits: { max_requests: 400, max_requests_per_second: 5 }, targets: { hosts: [HOST], api_bases: [], supabase_projects: [] }, ...over }));
  const guard = createGuard(scope, env.options({ transport }));
  const t = tmp();
  const ledger = openLedger(t.dir);
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: ["Acme Studio Ltd", "Jane Doe"] });
  opts.beforeRun?.(guard);
  const { beforeRun: _unused, ...runOpts } = opts;
  void _unused;
  const result = await runRecon({ guard, recorder, redactor, target: `https://${HOST}/`, nonce: () => "n0nceab12", now: env.now, ...runOpts });
  const lines = readLedgerState(ledger.path).entries.map((e) => e.line);
  return { result, ledger, guard, lines, wanted, dir: t.dir, done: t.done };
}

const exposureOf = (inv: { exposure: { path: string; status: string }[] }, path: string): string | undefined => inv.exposure.find((e) => e.path === path)?.status;

describe("recon end to end: the Lovable export, behind a single-page-app fallback", () => {
  it("finds what the real files contain, proves nothing is exposed, and leaves a verifiable ledger", async () => {
    await withSite(baseSite(), true, async (port, seen) => {
      const r = await recon(port);
      try {
        const inv = r.result.inventory;
        assert.equal(inv.complete, true);

        // Stack: from the real index.html.
        assert.ok(inv.stack.some((d) => d.name === "Lovable" && d.confidence === "high"));

        // Backend: the project in the real client.ts. It is not in this scope, so the report says so.
        assert.equal(inv.backends.supabase.length, 1);
        const sb = inv.backends.supabase[0]!;
        assert.equal(sb.ref, REAL_REF);
        assert.equal(sb.scope, "out_of_scope");
        assert.equal(sb.publishableKeys.length, 1);
        assert.equal(sb.publishableKeys[0]!.role, "anon");

        // Resources: the same set the TypeScript parser finds in the very files that were served.
        const served = walk(join(REAL, "lovable/src")).filter((f) => !f.endsWith("main.tsx"));
        const truth = astResources(served);
        const got = new Set(inv.resources.filter((x) => ["table", "bucket", "rpc", "edge_function"].includes(x.kind)).map((x) => `${x.kind}:${x.name}`));
        assert.deepEqual([...got].sort(), [...truth].sort());

        // Routes from the real App.tsx, and the real sitemap.
        const pages = inv.routes.pages.map((p) => p.path);
        for (const p of ["/play", "/leaderboard", "/admin/users", "/hall-of-fame"]) assert.ok(pages.includes(p), `route ${p}`);
        assert.equal(inv.routes.sitemap.urls, (read("lovable/public/sitemap.xml").match(/<loc>/g) ?? []).length);
        assert.ok(inv.routes.sitemap.foreignHosts > 0, "the real sitemap names the lovable.app host, not this one");

        // Soft-404: the host answers 200 with index.html for every path. No probe may be believed.
        const wrong = inv.exposure.filter((e) => e.status === "exposed" || e.status === "likely");
        assert.deepEqual(wrong.map((e) => e.path), []);
        assert.ok(inv.exposure.length >= 30, "the probes ran");

        // The ledger: one line per request sent, chain intact, and the counts agree three ways.
        assert.equal(r.ledger.verify().ok, true);
        assert.equal(seen.length, r.guard.stats().sent);
        assert.equal(inv.requests.attempted, r.lines.filter((l) => l.type === "request").length + r.lines.filter((l) => l.type === "failure").length);

        // Nothing reached a host other than the target, and nothing but GET and HEAD was sent.
        assert.deepEqual([...new Set(r.wanted)], [`https://${HOST}`]);
        assert.deepEqual([...new Set(seen.map((s) => s.method))].sort(), ["GET", "HEAD"]);
        assert.ok(seen.every((s) => !/supabase|firebase|googleapis/.test(s.host + s.path)));

        // The key value is nowhere on disk and nowhere in the inventory; only its handoff in memory has it.
        const jwt = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(read("lovable/src/integrations/client.ts"))![0];
        assert.ok(!allBytes(r.dir).includes(jwt), "key value in evidence directory");
        assert.ok(!JSON.stringify(inv).includes(jwt), "key value in inventory");
        assert.ok(!JSON.stringify(inv).includes(jwt.split(".")[2]!), "key signature in inventory");
        assert.equal(r.result.handoff.supabase[0]!.keys[0]!.value, jwt);
        assert.ok(!allBytes(r.dir).includes("Acme Studio Ltd"), "owner name in evidence");
      } finally { r.done(); }
    });
  });

  it("with the real project in scope the inventory says in_scope, and still sends nothing to it", async () => {
    await withSite(baseSite(), true, async (port, seen) => {
      const r = await recon(port, { targets: { hosts: [HOST], api_bases: [], supabase_projects: [REAL_REF] } });
      try {
        assert.equal(r.result.inventory.backends.supabase[0]!.scope, "in_scope");
        assert.ok(seen.every((s) => s.host.startsWith("localhost")));
        assert.deepEqual([...new Set(r.wanted)], [`https://${HOST}`]);
      } finally { r.done(); }
    });
  });

  it("stops at its own request cap and says what it did not do", async () => {
    await withSite(baseSite(), true, async (port, seen) => {
      const r = await recon(port, {}, { maxRequests: 8 });
      try {
        assert.ok(seen.length <= 8, `sent ${seen.length}`);
        assert.ok(r.result.inventory.notTested.length > 0);
        assert.equal(r.ledger.verify().ok, true);
      } finally { r.done(); }
    });
  });
});

describe("recon end to end: files that really are exposed", () => {
  it("reports a real .git, a real package.json, a real SQL migration, a real zip and an .env, and not the file that is absent", async () => {
    const work = mkdtempSync(join(tmpdir(), "st-site-"));
    try {
      // A real git repository made from the real files of the Lovable export.
      const repo = join(work, "repo");
      cpSync(join(REAL, "lovable"), repo, { recursive: true });
      const git = (...a: string[]): void => { execFileSync("git", ["-C", repo, ...a], { stdio: "ignore" }); };
      git("init", "-q");
      git("-c", "user.name=t", "-c", "user.email=t@t.invalid", "add", "-A");
      git("-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "-m", "real files");
      const gitFile = (n: string): Buffer => readFileSync(join(repo, ".git", n));

      // A real zip of the real files.
      execFileSync("zip", ["-qr", join(work, "backup.zip"), "src", "public"], { cwd: join(REAL, "lovable") });
      const zip = readFileSync(join(work, "backup.zip"));

      // A real SQL migration from qualia, and a .env made of the real public values from client.ts.
      const sql = readFileSync(join(REAL, "qualia/supabase/migrations", readdirSync(join(REAL, "qualia/supabase/migrations"))[0]!));
      const clientTs = read("lovable/src/integrations/client.ts");
      const env = `VITE_SUPABASE_URL=https://${REAL_REF}.supabase.co\nVITE_SUPABASE_PUBLISHABLE_KEY=${/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(clientTs)![0]}\n`;

      const site = baseSite();
      site["/.git/HEAD"] = { type: "text/plain", body: gitFile("HEAD") };
      site["/.git/config"] = { type: "text/plain", body: gitFile("config") };
      site["/.git/index"] = { type: "application/octet-stream", body: gitFile("index") };
      site["/package.json"] = { type: "application/json", body: read("lovable/package.json") };
      site["/backup.zip"] = { type: "application/zip", body: zip };
      site["/dump.sql"] = { type: "application/sql", body: sql };
      site["/.env"] = { type: "text/plain", body: env };

      await withSite(site, true, async (port, seen) => {
        const r = await recon(port);
        try {
          const inv = r.result.inventory;
          assert.equal(exposureOf(inv, "/.git/HEAD"), "exposed");
          assert.equal(exposureOf(inv, "/.git/config"), "exposed");
          assert.equal(exposureOf(inv, "/package.json"), "exposed");
          assert.equal(exposureOf(inv, "/dump.sql"), "exposed");
          assert.equal(exposureOf(inv, "/.env"), "exposed");
          assert.ok(["exposed", "likely"].includes(exposureOf(inv, "/backup.zip") ?? ""), `zip: ${exposureOf(inv, "/backup.zip")}`);
          // .git/index is a binary file: the verdict may rest on headers, never on a downloaded copy.
          assert.ok(["exposed", "likely"].includes(exposureOf(inv, "/.git/index") ?? ""));
          // Present on no path of this site, though the SPA fallback answers 200 to everything.
          assert.equal(exposureOf(inv, "/.env.production"), "not_exposed");
          assert.equal(exposureOf(inv, "/site.zip"), "not_exposed");
          assert.equal(exposureOf(inv, "/swagger.json"), "not_exposed");

          // The .env reports names, not values.
          const envProbe = inv.exposure.find((e) => e.path === "/.env")!;
          assert.deepEqual([...(envProbe.names ?? [])].sort(), ["VITE_SUPABASE_PUBLISHABLE_KEY", "VITE_SUPABASE_URL"]);
          const jwt = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(clientTs)![0];
          assert.ok(!JSON.stringify(inv).includes(jwt));
          assert.ok(!allBytes(r.dir).includes(jwt));

          // Binary files: nothing downloaded, so the evidence directory holds no zip bytes.
          assert.ok(!allBytes(r.dir).includes("PK\u0003\u0004"), "zip bytes stored");
          assert.ok(!seen.some((s) => s.method === "GET" && s.path === "/backup.zip"), "backup.zip was downloaded");
          assert.equal(r.ledger.verify().ok, true);
        } finally { r.done(); }
      });
    } finally { rmSync(work, { recursive: true, force: true }); }
  });

  it("a host that answers 404 to unknown paths gives the same verdicts without relying on the fallback check", async () => {
    await withSite(baseSite(), false, async (port) => {
      const r = await recon(port);
      try {
        assert.deepEqual(r.result.inventory.exposure.filter((e) => e.status === "exposed" || e.status === "likely"), []);
        assert.equal(statSync(r.dir).isDirectory(), true);
      } finally { r.done(); }
    });
  });
});

describe("recon end to end: a catch-all that would pass a verifier if the baseline did not rule it out", () => {
  it("a host that answers every unknown path with a real zip as application/octet-stream: no binary probe is reported", async () => {
    const work = mkdtempSync(join(tmpdir(), "st-site-"));
    try {
      execFileSync("zip", ["-qr", join(work, "any.zip"), "src", "public"], { cwd: join(REAL, "lovable") });
      const zip = readFileSync(join(work, "any.zip"));
      await withSite(baseSite(), { type: "application/octet-stream", body: zip }, async (port) => {
        const r = await recon(port);
        try {
          const inv = r.result.inventory;
          assert.deepEqual(inv.exposure.filter((e) => e.status === "exposed" || e.status === "likely").map((e) => e.path), []);
          assert.ok(inv.exposure.some((e) => e.kind === "backup_archive" && e.status === "not_exposed"));
        } finally { r.done(); }
      });
    } finally { rmSync(work, { recursive: true, force: true }); }
  });

  it("a host that answers every unknown path with the real package.json: that is not a finding", async () => {
    await withSite(baseSite(), { type: "application/json", body: read("lovable/package.json") }, async (port) => {
      const r = await recon(port);
      try {
        const inv = r.result.inventory;
        assert.equal(exposureOf(inv, "/package.json"), "not_exposed");
        assert.deepEqual(inv.exposure.filter((e) => e.status === "exposed" || e.status === "likely").map((e) => e.path), []);
      } finally { r.done(); }
    });
  });
});

describe("recon end to end: source maps (real rxjs 7.8.2 bundle and maps from the npm registry)", () => {
  const withMap = (script: string, mapName: string, map: string | null): Site => {
    const site = baseSite();
    site["/src/main.tsx"] = { type: "text/javascript", body: read(script) };
    if (map !== null) site[`/src/${mapName}`] = { type: "application/json", body: read(map) };
    return site;
  };

  it("a bundle with an exposed map that embeds the original sources: found, counted and read", async () => {
    await withSite(withMap("rxjs/rxjs.umd.js", "rxjs.umd.js.map", "rxjs/rxjs.umd.js.map"), false, async (port) => {
      const r = await recon(port);
      try {
        const m = r.result.inventory.sourceMaps;
        assert.equal(m.length, 1);
        assert.equal(m[0]!.status, "exposed");
        assert.equal(m[0]!.via, "comment");
        // Ground truth read from the same real file with JSON.parse.
        const real = JSON.parse(read("rxjs/rxjs.umd.js.map")) as { sources: string[]; sourcesContent: string[] };
        assert.equal(real.sources.length, 238);
        assert.equal(m[0]!.sources?.total, real.sources.length);
        assert.equal(m[0]!.sources?.firstParty + m[0]!.sources!.thirdParty + m[0]!.sources!.tooling, real.sources.length);
        assert.equal(m[0]!.sources?.thirdParty, real.sources.filter((x) => x.includes("node_modules")).length);
        assert.equal(m[0]!.hasSourcesContent, true);
        assert.notEqual(m[0]!.homeDirectoryLeaked, true);

        // What the enumerator reports from the embedded sources equals the parser's reading of the same text. rxjs names no
        // Supabase table, so this proves no name is invented. That a name IS recovered from sourcesContent has no real
        // fixture (it needs a real map of a Supabase app) and is NOT RUN.
        const truth = new Set<string>();
        real.sourcesContent.forEach((c, i) => astResourcesOfText(`s${i}.ts`, c, truth));
        const got = new Set(r.result.inventory.resources.filter((x) => ["table", "bucket", "rpc", "edge_function"].includes(x.kind)).filter((x) => x.origins.includes("source-map")).map((x) => `${x.kind}:${x.name}`));
        assert.deepEqual([...got].sort(), [...truth].filter((x) => /^(table|bucket|rpc|edge_function):/.test(x)).sort());
        assert.equal(truth.size, 0, "if rxjs ever names a table, this test needs its comment updated");
        assert.equal(r.ledger.verify().ok, true);
      } finally { r.done(); }
    });
  });

  it("a real map without sourcesContent is reported as such", async () => {
    const site = baseSite();
    site["/src/main.tsx"] = { type: "text/javascript", body: read("rxjs/cjs-index.js") };
    site["/src/index.js.map"] = { type: "application/json", body: read("rxjs/cjs-index.js.map") };
    await withSite(site, false, async (port) => {
      const r = await recon(port);
      try {
        const real = JSON.parse(read("rxjs/cjs-index.js.map")) as { sources: string[]; sourcesContent?: string[] };
        assert.equal(real.sourcesContent, undefined);
        const m = r.result.inventory.sourceMaps[0]!;
        assert.equal(m.status, "exposed");
        assert.equal(m.sources?.total, real.sources.length);
        assert.equal(m.hasSourcesContent, false);
      } finally { r.done(); }
    });
  });

  it("a script that points to a map the host does not have: not found, not exposed", async () => {
    await withSite(withMap("rxjs/rxjs.umd.js", "rxjs.umd.js.map", null), false, async (port) => {
      const r = await recon(port);
      try {
        assert.ok(r.result.inventory.sourceMaps.length >= 1);
        assert.ok(r.result.inventory.sourceMaps.every((m) => m.status !== "exposed"));
      } finally { r.done(); }
    });
  });

  it("behind a single-page-app fallback the map URL answers with the home page: not exposed", async () => {
    await withSite(withMap("rxjs/rxjs.umd.js", "rxjs.umd.js.map", null), true, async (port) => {
      const r = await recon(port);
      try {
        assert.ok(r.result.inventory.sourceMaps.every((m) => m.status !== "exposed"));
      } finally { r.done(); }
    });
  });
});

describe("recon end to end: a run that has to stop", () => {
  it("budget spent: the run ends, says so, keeps what it found, and the ledger still verifies", async () => {
    await withSite(baseSite(), true, async (port, seen) => {
      const r = await recon(port, { limits: { max_requests: 7, max_requests_per_second: 5 } }, { maxRequests: 100 });
      try {
        const inv = r.result.inventory;
        assert.equal(inv.complete, false);
        assert.equal(inv.aborted?.code, "BUDGET_EXCEEDED");
        assert.ok(seen.length <= 7, `sent ${seen.length}`);
        // What was read before the stop is kept: the page was fetched first.
        assert.ok(inv.stack.some((d) => d.name === "Lovable"));
        assert.equal(r.ledger.verify().ok, true);
      } finally { r.done(); }
    });
  });

  it("kill switch pulled during the run: the run ends with KILL_SWITCH and no further request is sent", async () => {
    let killAfter = 4;
    let killed: (() => void) | null = null;
    const site = baseSite();
    await withSite(site, true, async (port, seen) => {
      const hook = setInterval(() => { if (seen.length >= killAfter && killed !== null) { killed(); killed = null; } }, 1);
      try {
        const r = await recon(port, {}, { beforeRun: (g) => { killed = () => g.kill("test"); } });
        try {
          const inv = r.result.inventory;
          assert.equal(inv.complete, false);
          assert.equal(inv.aborted?.code, "KILL_SWITCH");
          const atStop = seen.length;
          await new Promise((res) => setTimeout(res, 50));
          assert.equal(seen.length, atStop, "a request went out after the stop");
          assert.ok(atStop < 30, `sent ${atStop}`);
          assert.equal(r.ledger.verify().ok, true);
        } finally { r.done(); }
      } finally { clearInterval(hook); }
    });
    void killAfter;
  });
});

