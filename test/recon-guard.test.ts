import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { writeInventoryFile, type Inventory } from "../src/index.js";
import { extractConfig } from "../src/recon/extract.js";
import { scanTags } from "../src/recon/html.js";
import { enumerateResources } from "../src/recon/resources.js";
import { parseSourceMap } from "../src/recon/sourcemap.js";
import { clientRoutes, parseSitemap } from "../src/recon/routes.js";
import { scopeObject } from "./helpers.js";

const RECON = fileURLToPath(new URL("../../src/recon/", import.meta.url));
const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const files = readdirSync(RECON).filter((f) => f.endsWith(".ts"));

describe("recon source rules (tripwire, not proof)", () => {
  const parsed = files.map((f) => ({ f, tree: ts.createSourceFile(f, readFileSync(join(RECON, f), "utf8"), ts.ScriptTarget.ES2022, true) }));
  const calls = (name: string): string[] => {
    const hits: string[] = [];
    for (const { f, tree } of parsed) {
      const visit = (n: ts.Node): void => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === name) hits.push(f);
        ts.forEachChild(n, visit);
      };
      visit(tree);
    }
    return hits;
  };

  it("the scan sees the recon files", () => {
    for (const f of ["recon.ts", "fetcher.ts", "extract.ts", "exposure.ts", "inventory.ts"]) assert.ok(files.includes(f), f);
  });

  it("only fetcher.ts sends: no other recon file calls .request()", () => {
    assert.deepEqual([...new Set(calls("request"))], ["fetcher.ts"]);
  });

  it("recon never builds its own guard or transport, and never writes a request body", () => {
    for (const { f, tree } of parsed) {
      const visit = (n: ts.Node): void => {
        if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
          const spec = n.moduleSpecifier.text;
          assert.ok(!/pinned|platform\/|budget/.test(spec), `${f} imports ${spec}`);
          for (const b of n.importClause?.namedBindings && ts.isNamedImports(n.importClause.namedBindings) ? n.importClause.namedBindings.elements : []) {
            assert.ok(!["createGuard", "createPinnedTransport"].includes(b.name.text), `${f} imports ${b.name.text}`);
          }
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "request") {
          const arg = n.arguments[0];
          assert.ok(arg !== undefined && ts.isObjectLiteralExpression(arg), `${f}: request() is called with an object literal, so its fields can be checked`);
          for (const prop of arg.properties) assert.ok(!(prop.name !== undefined && ts.isIdentifier(prop.name) && prop.name.text === "body"), `${f}: sends a request body`);
        }
        ts.forEachChild(n, visit);
      };
      visit(tree);
    }
  });

  it("every method named as a string in src/recon is GET or HEAD", () => {
    const seen = new Set<string>();
    for (const { tree } of parsed) {
      const visit = (n: ts.Node): void => {
        if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name) && n.name.text === "method" && ts.isStringLiteral(n.initializer)) seen.add(n.initializer.text);
        ts.forEachChild(n, visit);
      };
      visit(tree);
    }
    for (const m of seen) assert.ok(m === "GET" || m === "HEAD", `method ${m}`);
  });
});

describe("recon command-line refusals (nothing is sent)", () => {
  function run(extra: string[], scope: Record<string, unknown> | null = null) {
    const dir = mkdtempSync(join(tmpdir(), "st-recon-cli-"));
    try {
      const day = 86_400_000;
      const file = join(dir, "scope.json");
      writeFileSync(file, JSON.stringify(scope ?? scopeObject({
        window: { start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() },
        authorization: { owner_name: "Acme Studio Ltd", owner_email: "owner@acme-studio.example", permission_ref: "SOW-2026-014", granted_on: new Date(Date.now() - 2 * day).toISOString().slice(0, 10) },
        allowed_actions: ["read"], canary_tables: [], targets: { hosts: ["app.acme-studio.example"], api_bases: [], supabase_projects: [] },
      })));
      const r = spawnSync(process.execPath, [CLI, "recon", file, ...extra], { encoding: "utf8" });
      return { ...r, usageFile: existsSync(`${file}.usage.json`), dir };
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  it("no URL, an unknown option, a bad number: exit 2", () => {
    for (const args of [[], ["https://app.acme-studio.example/", "--bogus"], ["https://app.acme-studio.example/", "--max-requests", "0"], ["https://app.acme-studio.example/", "--max-requests", "x"], ["https://app.acme-studio.example/", "--out"]]) {
      const r = run(args);
      assert.equal(r.status, 2, `${args.join(" ")}: ${r.stderr}`);
    }
  });

  it("an http URL is refused (exit 26) and a host outside the scope is refused (exit 20), with no request counted", () => {
    const a = run(["http://app.acme-studio.example/"]);
    assert.equal(a.status, 26, a.stderr);
    assert.equal(a.usageFile, false);
    const b = run(["https://not-in-scope.example/"]);
    assert.equal(b.status, 20, b.stderr);
    assert.equal(b.usageFile, false);
  });
});

describe("inventory file", () => {
  it("is written owner-only, as valid JSON, and leaves no temporary file", () => {
    const dir = mkdtempSync(join(tmpdir(), "st-inv-"));
    try {
      const inv = { schema: 1, tool: "stranger-test", target: { url: "https://app.acme-studio.example/", host: "app.acme-studio.example" } } as unknown as Inventory;
      const path = join(dir, "x.inventory.json");
      writeInventoryFile(path, inv);
      assert.deepEqual(JSON.parse(readFileSync(path, "utf8")), inv);
      assert.equal(statSync(path).mode & 0o077, 0, "group/other permissions");
      assert.deepEqual(readdirSync(dir), ["x.inventory.json"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

// Robustness, not functional verification: hostile input is synthetic by nature. These show the scanners stay linear on
// shapes that make a backtracking pattern take minutes. They say nothing about whether the scanners find the right things.
describe("robustness: scanners stay fast on hostile input (synthetic input; not a functional check)", () => {
  const BUDGET_MS = 2000;
  const time = (fn: () => void): number => { const t = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t) / 1e6; };
  const N = 1_000_000;
  const shapes: Record<string, string> = {
    "repeated eyJ": "eyJ".repeat(N / 3),
    "long base64url run": `eyJ${"A".repeat(N)}`,
    "dots": `eyJ${"a.".repeat(N / 2)}`,
    "from( repeated": ".from(".repeat(N / 6),
    "from( with whitespace": `.from(${" ".repeat(N)}`,
    "quote storms": "\"'`".repeat(N / 3),
    "unterminated tag": `<script ${"a=".repeat(N / 2)}`,
    "comment openers": "<!--".repeat(N / 4),
    "supabase prefix": "https://abcdefghijklmnopqrs".repeat(N / 27),
    "path: repeated": "path:\"/".repeat(N / 7),
    "loc repeated": "<loc>".repeat(N / 5),
    "ref( repeated": "ref(a,".repeat(N / 6),
  };
  for (const [name, text] of Object.entries(shapes)) {
    it(name, () => {
      const ms = time(() => {
        extractConfig(text, Date.now());
        enumerateResources(text);
        clientRoutes(text);
        parseSitemap(text);
        scanTags(text, new Set(["script", "link", "meta"]));
        parseSourceMap(text);
      });
      assert.ok(ms < BUDGET_MS, `${name}: ${ms.toFixed(0)} ms`);
    });
  }
});
