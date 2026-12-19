import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// Tripwire, not proof: future checks must send traffic through guard.request().
// It parses every source file under src/ (subfolders included) and looks at the syntax tree, so a URL or a comment
// on the same line cannot hide a call. String-built module names (import("no"+"de:https")) are covered by banning
// dynamic import() and require() outright.
const SRC = fileURLToPath(new URL("../../src/", import.meta.url));

const NETWORK_MODULES = new Set([
  "http", "https", "http2", "net", "tls", "dns", "dns/promises", "dgram", "child_process", "worker_threads",
  "cluster", "vm", "inspector", "undici", "axios", "node-fetch", "got", "ws", "superagent", "request",
]);
// Each of these may be imported by exactly one file. guard.ts never imports a network module itself.
const MODULE_OWNERS: Record<string, string[]> = { "dns/promises": ["resolve.ts"], net: ["resolve.ts"], https: ["pinned.ts"], dns: ["pinned.ts"] };
const BANNED_IDENTIFIERS = new Set(["XMLHttpRequest", "WebSocket", "EventSource", "Worker", "SharedWorker", "eval", "Function"]);

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sourceFiles(join(dir, e.name)) : /\.(?:ts|mts|cts|js|mjs|cjs)$/.test(e.name) ? [join(dir, e.name)] : [],
  );
}

function inspect(file: string): { problems: string[]; fetchIdentifiers: number } {
  return inspectText(relative(SRC, file), readFileSync(file, "utf8"));
}

function inspectText(rel: string, code: string): { problems: string[]; fetchIdentifiers: number } {
  const tree = ts.createSourceFile(rel, code, ts.ScriptTarget.ES2022, true);
  const problems: string[] = [];
  let fetchIdentifiers = 0;

  const module = (spec: string, node: ts.Node): void => {
    const name = spec.replace(/^node:/, "");
    if (!NETWORK_MODULES.has(name)) return;
    const owners = MODULE_OWNERS[name];
    if (!owners?.includes(rel)) problems.push(`${rel}: imports ${spec} (line ${tree.getLineAndCharacterOfPosition(node.getStart()).line + 1})`);
  };

  const visit = (node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      module(node.moduleSpecifier.text, node);
    }
    if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) problems.push(`${rel}: dynamic import()`);
      if (ts.isIdentifier(node.expression) && node.expression.text === "require") problems.push(`${rel}: require()`);
    }
    if (ts.isIdentifier(node)) {
      if (node.text === "fetch") fetchIdentifiers++;
      if (BANNED_IDENTIFIERS.has(node.text)) problems.push(`${rel}: uses ${node.text}`);
    }
    if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && /^(?:globalThis|global|window|self)$/.test(node.expression.text)) {
      problems.push(`${rel}: computed access on ${node.expression.text}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  return { problems, fetchIdentifiers };
}

test("source scan covers every file under src, including subfolders", () => {
  const names = sourceFiles(SRC).map((f) => relative(SRC, f));
  for (const expected of ["guard.ts", "budget.ts", "resolve.ts", "scope.ts", "platform.ts", "cli.ts"]) {
    assert.ok(names.includes(expected), `${expected} missing from scan: ${names.join(", ")}`);
  }
});

test("only src/guard.ts names fetch, and no file imports a network module it does not own", () => {
  const problems: string[] = [];
  for (const file of sourceFiles(SRC)) {
    const rel = relative(SRC, file);
    const r = inspect(file);
    problems.push(...r.problems);
    if (rel !== "guard.ts" && r.fetchIdentifiers > 0) problems.push(`${rel}: names fetch`);
  }
  assert.deepEqual(problems, []);
});

test("guard.ts reaches the network only through the injected transport, or the pinned one by default", () => {
  const r = inspect(join(SRC, "guard.ts"));
  assert.equal(r.fetchIdentifiers, 2); // `typeof fetch` in GuardOptions and in the cast of the default transport
  const code = readFileSync(join(SRC, "guard.ts"), "utf8");
  assert.match(code, /opts\.transport \?\? \(createPinnedTransport\(\) as typeof fetch\)/);
  assert.doesNotMatch(code, /globalThis\.fetch/, "the default must not be the plain global fetch: it resolves DNS again after the check");
});

test("pinned.ts is the only file that opens connections, and never follows a redirect or reuses a socket", () => {
  const code = readFileSync(join(SRC, "pinned.ts"), "utf8");
  assert.match(code, /agent: false/);
  assert.doesNotMatch(code, /\bfollowRedirects\b|\bmaxRedirects\b|keepAlive/);
  assert.match(code, /lookup: lookup as RequestOptions\["lookup"\]/, "the address check has to sit in the connection's own lookup");
});

test("the scanner itself catches what it is meant to catch", () => {
  const bad: [string, string][] = [
    ["static https import", 'import { request } from "node:https";'],
    ["bare module name", 'import net from "net";'],
    ["re-export", 'export * from "undici";'],
    ["dynamic import", 'const m = await import("node:" + "https");'],
    ["require", 'const h = require("https");'],
    ["child process", 'import { spawn } from "node:child_process";'],
    ["XMLHttpRequest", "const x = new XMLHttpRequest();"],
    ["computed global", 'const f = globalThis["fe" + "tch"];'],
    ["eval", 'eval("1")'],
    // A URL earlier on the line used to strip the rest of the line as a "comment".
    ["fetch after a URL on the same line", 'const u = "https://example.test/"; fetch(u);'],
  ];
  for (const [label, code] of bad) {
    const r = inspectText("checks/x.ts", code);
    assert.ok(r.problems.length > 0 || r.fetchIdentifiers > 0, `not caught: ${label}`);
  }
  // A module owner may import its module; nobody else may.
  assert.deepEqual(inspectText("resolve.ts", 'import { BlockList } from "node:net";').problems, []);
  assert.equal(inspectText("budget.ts", 'import { BlockList } from "node:net";').problems.length, 1);
  assert.deepEqual(inspectText("x.ts", "// fetch( only in a comment\nconst a = 1;").fetchIdentifiers, 0);
});
