import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { KEY_VAR, buildReproduction, curlFor, headersFor, shellQuote, type RequestSpec } from "../src/anon/repro.js";

// The shell is the real bash on this machine. `curl` is replaced by a function that prints the arguments it was given, so the
// test sees exactly what the shell would hand to curl after quoting and expansion.

const bash = spawnSync("bash", ["--version"], { encoding: "utf8" });
const skip = bash.status === 0 ? false : "bash is not available";

function argsAsShellSees(cmd: string, env: Record<string, string>): string[] {
  const script = `curl() { printf '%s\\0' "$@"; }\n${cmd}\n`;
  const r = spawnSync("bash", ["-c", script], { encoding: "utf8", env: { PATH: process.env["PATH"] ?? "", ...env } });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.split("\0").slice(0, -1);
}

const specs: Record<string, RequestSpec> = {
  "jwt key on a table": { url: "https://strangertestlabprojx.supabase.co/rest/v1/customer?select=*&limit=3", keyMode: "apikey+bearer", extra: { Prefer: "count=estimated" } },
  "publishable key, other schema": { url: "https://strangertestlabprojx.supabase.co/rest/v1/staff?select=*&limit=3", keyMode: "apikey", extra: { Prefer: "count=estimated", "Accept-Profile": "pagila" } },
  "no key": { url: "https://shop.chinook-lab.example/api/health", keyMode: "none", extra: {} },
};

describe("reproduction builder", { skip }, () => {
  for (const [name, spec] of Object.entries(specs)) {
    it(`${name}: valid shell, and the arguments are the headers the tool sends`, () => {
      const cmd = curlFor(spec);
      assert.equal(spawnSync("bash", ["-n", "-c", cmd]).status, 0, "bash -n rejected the command");
      const got = argsAsShellSees(cmd, { [KEY_VAR]: "KEYVALUE" });
      const headers = headersFor(spec, spec.keyMode === "none" ? undefined : "KEYVALUE");
      const wantHeaders = Object.entries(headers).map(([k, v]) => `${k}: ${v}`).sort();
      const gotHeaders = got.filter((_, i) => got[i - 1] === "-H").sort();
      assert.deepEqual(gotHeaders, wantHeaders);
      assert.ok(got.includes(spec.url), "the URL arrives as one argument");
    });

    it(`${name}: the key is only ever the variable`, () => {
      const cmd = curlFor(spec);
      assert.ok(!cmd.includes("KEYVALUE"));
      assert.equal(cmd.includes(`$${KEY_VAR}`), spec.keyMode !== "none");
    });
  }

  it("shellQuote survives characters a shell would act on", () => {
    for (const s of ["a'b", "$HOME", "`id`", "a b;c|d", "x\\y", "\"q\"", "tab\there", "é世界"]) {
      const out = spawnSync("bash", ["-c", `printf '%s' ${shellQuote(s)}`], { encoding: "utf8" });
      assert.equal(out.stdout, s);
    }
  });

  it("the verdict line says what was found and the expectation says how to tell", () => {
    const r = buildReproduction(specs["jwt key on a table"]!, { verdict: "READABLE", outcome: "rows", httpStatus: 200, returned: 3, count: { value: 59, basis: "header", lowerBound: false } });
    assert.match(r.verdict, /^READABLE: HTTP 200; 3 rows, data came back\. About 59 rows in total/);
    assert.match(r.expect, /Set ANON_KEY/);
    const d = buildReproduction(specs["jwt key on a table"]!, { verdict: "NOT_READABLE", outcome: "permission_denied", httpStatus: 401, returned: null, code: "42501" });
    assert.match(d.verdict, /error code 42501/);
  });

  it("refuses to build headers for a keyed request without a key", () => {
    assert.throws(() => headersFor(specs["jwt key on a table"]!), /no key|none was given/);
  });
});
