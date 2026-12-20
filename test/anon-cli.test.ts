import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { anonCommand } from "../src/anon/command.js";
import { ExitCode, UsageError } from "../src/errors.js";
import { createGuard } from "../src/guard.js";
import { labScope, labScopeJson } from "./helpers/lab-project.js";

// Argument handling of `stranger-test anon`. Nothing here reaches the network: every case is refused while the arguments
// are read, before recon starts. The transport given to the guard fails the test if it is ever called.

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = [resolve(HERE, "../src/cli.js"), resolve(HERE, "../../dist/src/cli.js")].find((p) => spawnSync("test", ["-f", p]).status === 0)!;

const scope = labScope();
const guard = createGuard(scope, { transport: (async () => assert.fail("the network was used while reading arguments")) as typeof fetch, sleep: async () => undefined });
const URL_OK = "https://shop.chinook-lab.example/";

describe("anon arguments", () => {
  const bad: [string, string[], RegExp][] = [
    ["no URL", [], /needs <scope.json> <https-url>/],
    ["an option where the URL belongs", ["--endpoints"], /needs <scope.json> <https-url>/],
    ["a URL that is not one", ["not a url"], /valid https URL/],
    ["an unknown option", [URL_OK, "--bogus"], /unknown option for anon: --bogus/],
    ["--sample-rows above 3", [URL_OK, "--sample-rows", "4"], /--sample-rows needs a whole number from 1 to 3/],
    ["--sample-rows 0", [URL_OK, "--sample-rows", "0"], /from 1 to 3/],
    ["--sample-rows not a number", [URL_OK, "--sample-rows", "many"], /from 1 to 3/],
    ["--max-requests missing its value", [URL_OK, "--max-requests"], /--max-requests needs a whole number/],
    ["--max-requests above the cap", [URL_OK, "--max-requests", "5000"], /from 1 to 2000/],
    ["--table with a space", [URL_OK, "--table", "a b"], /plain table name/],
    ["--table with a quote", [URL_OK, "--table", "x'y"], /plain table name/],
    ["--table missing its value", [URL_OK, "--table"], /plain table name/],
    ["--out missing its value", [URL_OK, "--out"], /--out needs a file name/],
  ];
  for (const [name, args, re] of bad) {
    it(`refuses ${name}`, async () => {
      await assert.rejects(anonCommand(scope, "/nonexistent/scope.json", guard, args, () => undefined), (e: Error) => e instanceof UsageError && re.test(e.message));
    });
  }
  it("refuses more than 200 --table names", async () => {
    const args = [URL_OK];
    for (let i = 0; i < 201; i++) args.push("--table", `t${i}`);
    await assert.rejects(anonCommand(scope, "/nonexistent/scope.json", guard, args, () => undefined), /at most 200/);
  });
});

describe("the command line", () => {
  it("--help lists the anon command and its options", () => {
    const r = spawnSync(process.execPath, [CLI, "--help"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /stranger-test anon <scope\.json> <https-url>/);
    assert.match(r.stdout, /--endpoints/);
  });

  it("a bad option exits with the usage code and says why, without touching the network", () => {
    const dir = mkdtempSync(join(tmpdir(), "st-anon-cli-"));
    const sp = join(dir, "scope.json");
    writeFileSync(sp, JSON.stringify(labScopeJson()));
    const r = spawnSync(process.execPath, [CLI, "anon", sp, URL_OK, "--sample-rows", "9"], { encoding: "utf8" });
    assert.equal(r.status, ExitCode.USAGE);
    assert.match(r.stderr, /--sample-rows needs a whole number/);
  });
});
