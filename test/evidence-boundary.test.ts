import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// Tripwires on the source of the Phase 2 files, in the style of no-direct-network.test.ts: they parse the syntax tree,
// so a comment or a string cannot hide a call. They do not prove the code is right; they stop the rules from eroding
// quietly when someone edits a file later.
const SRC = fileURLToPath(new URL("../../src/", import.meta.url));
const EVIDENCE = ["redact.ts", "minimize.ts", "lock.ts", "ledger-format.ts", "ledger.ts", "purge.ts"];

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(SRC + file, "utf8"), ts.ScriptTarget.ES2022, true);
}

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (c) => walk(c, visit));
}

function imports(file: string): { spec: string; typeOnly: boolean; names: string[] }[] {
  const out: { spec: string; typeOnly: boolean; names: string[] }[] = [];
  walk(parse(file), (n) => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const bindings = n.importClause?.namedBindings;
      out.push({
        spec: n.moduleSpecifier.text,
        typeOnly: n.importClause?.isTypeOnly ?? false,
        names: bindings !== undefined && ts.isNamedImports(bindings) ? bindings.elements.map((e) => e.name.text) : [],
      });
    }
  });
  return out;
}

function identifiers(file: string): string[] {
  const ids: string[] = [];
  walk(parse(file), (n) => { if (ts.isIdentifier(n)) ids.push(n.text); });
  return ids;
}

function calls(file: string, name: string): ts.CallExpression[] {
  const found: ts.CallExpression[] = [];
  walk(parse(file), (n) => { if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === name) found.push(n); });
  return found;
}

const MODULES = new Set(["node:fs", "node:path", "node:crypto", "zod"]);

test("evidence files import no network module, and reach guard.ts only for a type", () => {
  for (const file of EVIDENCE) {
    for (const i of imports(file)) {
      if (i.spec.startsWith("./")) {
        if (i.spec === "./guard.js") {
          assert.ok(i.typeOnly, `${file}: imports a value from guard.ts`);
          assert.deepEqual(i.names, ["GuardResponse"], `${file}: takes more than the response type from guard.ts`);
        }
        continue;
      }
      assert.ok(MODULES.has(i.spec), `${file}: imports ${i.spec}`);
    }
    const ids = identifiers(file);
    for (const banned of ["fetch", "XMLHttpRequest", "WebSocket", "eval", "require", "createGuard"]) {
      assert.ok(!ids.includes(banned), `${file}: names ${banned}`);
    }
  }
});

test("only ledger.ts writes to the ledger, and only by appending", () => {
  const allowed = ["closeSync", "fsyncSync", "lstatSync", "mkdirSync", "openSync", "writeSync"];
  const fs = imports("ledger.ts").find((i) => i.spec === "node:fs");
  assert.ok(fs);
  assert.deepEqual([...fs.names].sort(), allowed, "ledger.ts uses a file function that is not on the append-only list");
  const ids = identifiers("ledger.ts");
  for (const banned of [
    "writeFileSync", "appendFileSync", "renameSync", "unlinkSync", "rmSync", "rmdirSync", "truncateSync", "ftruncateSync",
    "copyFileSync", "cpSync", "utimesSync", "futimesSync", "chmodSync", "fchmodSync", "symlinkSync", "linkSync", "createWriteStream",
    "promises", "writeFile", "appendFile", "rename", "unlink", "truncate",
  ]) {
    assert.ok(!ids.includes(banned), `ledger.ts names ${banned}`);
  }
  const flags = calls("ledger.ts", "openSync").map((c) => (c.arguments[1] !== undefined && ts.isStringLiteral(c.arguments[1]) ? c.arguments[1].text : "?"));
  assert.deepEqual(flags.sort(), ["a", "wx"], "openSync must be called only with \"a\" (ledger) or \"wx\" (new capture file)");
});

test("ledger-format.ts is read-only", () => {
  const fs = imports("ledger-format.ts").find((i) => i.spec === "node:fs");
  assert.deepEqual([...(fs?.names ?? [])].sort(), ["lstatSync", "readFileSync"]);
});

test("purge.ts deletes with one unlink, never references the ledger file, and only opens files to read them", () => {
  const ids = identifiers("purge.ts");
  for (const name of ["LEDGER_FILE", "ledgerPath", "writeSync", "appendFileSync", "writeFileSync", "truncateSync", "renameSync"]) {
    assert.ok(!ids.includes(name), `purge.ts names ${name}`);
  }
  assert.equal(calls("purge.ts", "unlinkSync").length, 0, "deleting goes through one named default, not a call on the side");
  assert.equal(ids.filter((i) => i === "unlinkSync").length, 2, "unlinkSync appears once as the import and once as the default remover");
  for (const c of calls("purge.ts", "openSync")) {
    assert.ok(c.arguments[1] !== undefined && ts.isStringLiteral(c.arguments[1]) && c.arguments[1].text === "r", "purge opens files read-only");
  }
});

test("the redactor and minimizer touch no files at all", () => {
  for (const file of ["redact.ts", "minimize.ts"]) {
    assert.ok(!imports(file).some((i) => i.spec === "node:fs" || i.spec === "node:path"), `${file} imports the file system`);
  }
});
