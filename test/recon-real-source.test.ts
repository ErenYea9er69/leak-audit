import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import ts from "typescript";
import { REAL, astResources, read, walk } from "./real-helpers.js";
import { classifyKey } from "../src/recon/keys.js";
import { extractConfig } from "../src/recon/extract.js";
import { enumerateResources, mergeResources } from "../src/recon/resources.js";
import { clientRoutes, parseRobots, parseSitemap } from "../src/recon/routes.js";
import { fingerprint } from "../src/recon/fingerprint.js";
import { scanTags } from "../src/recon/html.js";

const NOW = Date.parse("2026-12-20T12:00:00Z");

// These tests read real files copied from public repositories (see test/real/NOTICE). Expected values are not typed in
// from the output of the code under test: they are read from the same files by an independent method (the TypeScript
// compiler's parser, or a decoded JWT payload), or they are facts visible in the file.

function regexResources(files: string[]): Set<string> {
  const hits = files.flatMap((f) => enumerateResources(readFileSync(f, "utf8")));
  return new Set(mergeResources(hits).filter((r) => ["table", "bucket", "rpc", "edge_function"].includes(r.kind) && r.via.includes("call")).map((r) => `${r.kind}:${r.name}`));
}

describe("recon on real source: Supabase client (Lovable export, Tom19840813/Next-Please-)", () => {
  const client = read("lovable/src/integrations/client.ts");

  it("finds the project URL and publishable key written in client.ts", () => {
    const e = extractConfig(client, NOW);
    assert.equal(e.supabaseUrls.length, 1);
    assert.equal(e.keys.length, 1);
    // Independent check: decode the JWT payload here, without the code under test.
    const jwt = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(client)?.[0];
    assert.ok(jwt, "the real file contains a JWT");
    const payload = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as { ref: string; role: string; iss: string; exp: number };
    assert.equal(payload.role, "anon");
    assert.equal(e.supabaseUrls[0]!.ref, payload.ref);
    assert.equal(e.supabaseUrls[0]!.url, `https://${payload.ref}.supabase.co`);
    const info = e.keys[0]!.info;
    assert.equal(info.class, "publishable");
    assert.equal(info.role, "anon");
    assert.equal(info.ref, payload.ref);
    assert.equal(info.exp, payload.exp);
    assert.equal(info.expired, payload.exp * 1000 < NOW);
    assert.equal(e.otherJwts, 0);
  });

  it("marks the same key expired when the clock is past its exp claim", () => {
    const jwt = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(client)![0];
    const exp = (JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as { exp: number }).exp;
    assert.equal(classifyKey(jwt, (exp + 1) * 1000)?.expired, true);
    assert.equal(classifyKey(jwt, (exp - 1) * 1000)?.expired, false);
  });

  it("does not report a key as secret when it is the anon role", () => {
    assert.notEqual(extractConfig(client, NOW).keys[0]!.info.class, "secret");
  });
});

describe("resource enumerator against a TypeScript-AST ground truth on real files", () => {
  for (const [label, dir] of [["Lovable export", "lovable/src"], ["qualia", "qualia/src"]] as const) {
    it(`${label}: every table, bucket, rpc and edge function the parser sees, the enumerator sees`, () => {
      const files = walk(join(REAL, dir));
      assert.ok(files.length >= 6, "real files are present");
      const truth = astResources(files);
      const got = regexResources(files);
      assert.ok(truth.size >= 3, `ground truth has entries (${truth.size})`);
      const missed = [...truth].filter((x) => !got.has(x));
      const extra = [...got].filter((x) => !truth.has(x));
      assert.deepEqual(missed, [], `enumerator missed: ${missed.join(", ")}`);
      assert.deepEqual(extra, [], `enumerator invented: ${extra.join(", ")}`);
    });
  }

  it("Lovable export: the five tables named in the source are all found", () => {
    const merged = mergeResources(walk(join(REAL, "lovable/src")).flatMap((f) => enumerateResources(readFileSync(f, "utf8"))));
    const tables = merged.filter((r) => r.kind === "table").map((r) => r.name);
    for (const t of ["game_invitations", "ad_settings", "user_subscriptions", "profiles", "game_scores"]) assert.ok(tables.includes(t), `missing table ${t}`);
  });
});

describe("resource enumerator on real Firebase source (pascal-brand38/firbase-react-helloworld)", () => {
  it("finds the Firestore document path and the Storage path written in the source", () => {
    const files = [join(REAL, "firebase/components/Firestore.jsx"), join(REAL, "firebase/components/Storage.jsx")];
    const merged = mergeResources(files.flatMap((f) => enumerateResources(readFileSync(f, "utf8"))));
    const fs = merged.filter((r) => r.kind === "firestore_collection").map((r) => r.name);
    const st = merged.filter((r) => r.kind === "firebase_storage_path").map((r) => r.name);
    // Facts read from the real files: grep'd below, not assumed.
    const src = files.map((f) => readFileSync(f, "utf8")).join("\n");
    const docCall = /doc\(\s*\w+\s*,\s*["']([^"']+)["']/.exec(src);
    const refCall = /ref\(\s*\w+\s*,\s*['"]([^'"]+)['"]/.exec(src);
    assert.ok(docCall && refCall, "the real files contain the calls");
    assert.ok(fs.includes(docCall[1]!), `firestore ${docCall[1]} in ${fs.join(",")}`);
    assert.ok(st.some((s) => s.startsWith(refCall[1]!.split("/")[0]!)), `storage ${refCall[1]} in ${st.join(",")}`);
  });

  it("extracts the committed Firebase web config and keeps it apart from the Supabase finds", () => {
    const e = extractConfig(read("firebase/App.jsx"), NOW);
    assert.equal(e.firebase.length, 1);
    const fb = e.firebase[0]!;
    const src = read("firebase/App.jsx");
    for (const field of ["projectId", "authDomain", "storageBucket", "messagingSenderId", "appId"] as const) {
      const m = new RegExp(`${field}\\s*:\\s*["']([^"']+)["']`).exec(src);
      assert.ok(m, `${field} is in the real file`);
      assert.equal(fb[field], m[1]);
    }
    assert.equal(e.supabaseUrls.length, 0);
    assert.equal(e.keys.length, 0);
  });
});

describe("routes, robots, sitemap and fingerprint on real files", () => {
  it("client routes equal the paths the AST finds in <Route path=…> in App.tsx", () => {
    const file = join(REAL, "lovable/src/App.tsx");
    const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const truth: string[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isJsxSelfClosingElement(n) || ts.isJsxOpeningElement(n)) {
        if (n.tagName.getText() === "Route") for (const a of n.attributes.properties) if (ts.isJsxAttribute(a) && a.name.getText() === "path" && a.initializer && ts.isStringLiteral(a.initializer)) truth.push(a.initializer.text);
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    assert.ok(truth.length >= 8);
    assert.deepEqual([...new Set(clientRoutes(read("lovable/src/App.tsx")).map((r) => r.path))].sort(), [...new Set(truth)].sort());
  });

  it("robots.txt: the Sitemap line and the Allow rule of the real file", () => {
    const text = read("lovable/public/robots.txt");
    const r = parseRobots(text);
    const sitemapLine = /^Sitemap:\s*(\S+)/im.exec(text);
    assert.ok(sitemapLine);
    assert.deepEqual(r.sitemaps, [...text.matchAll(/^Sitemap:\s*(\S+)/gim)].map((m) => m[1]));
    assert.ok(r.allow.includes("/"));
  });

  it("sitemap.xml: as many URLs as <loc> elements", () => {
    const xml = read("lovable/public/sitemap.xml");
    const n = (xml.match(/<loc>/g) ?? []).length;
    const s = parseSitemap(xml);
    assert.equal(s.urls.length, n);
    assert.equal(s.isIndex, false);
    assert.ok(s.urls.every((u) => u.startsWith("https://")));
  });

  it("fingerprint: the real index.html is a Lovable export, from signals visible in the file", () => {
    const html = read("lovable/index.html");
    assert.match(html, /gptengineer\.js/);
    assert.match(html, /lovable_dev/);
    const tags = scanTags(html, new Set(["script"]));
    const scriptUrls = tags.map((t) => t.attrs["src"]).filter((s): s is string => typeof s === "string").map((s) => new URL(s, "https://target.invalid/").href);
    const d = fingerprint({ host: "target.invalid", headers: {}, html, scriptUrls, markers: new Set(), facts: { supabaseConfig: true, firebaseConfig: false, otherApis: 0 } });
    const lovable = d.find((x) => x.name === "Lovable");
    assert.ok(lovable);
    assert.equal(lovable.confidence, "high");
  });

  it("fingerprint: the real Vite+React index.html (Firebase example) is not called Lovable", () => {
    const html = read("firebase/index.html");
    const d = fingerprint({ host: "target.invalid", headers: {}, html, scriptUrls: ["https://target.invalid/src/main.jsx"], markers: new Set(), facts: { supabaseConfig: false, firebaseConfig: true, otherApis: 0 } });
    assert.equal(d.find((x) => x.name === "Lovable"), undefined);
  });
});
