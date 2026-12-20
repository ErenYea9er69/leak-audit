import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import type { AnonReport } from "../src/anon/types.js";
import { runAnon } from "../src/anon/run.js";
import { createGuard } from "../src/guard.js";
import { createLedger } from "../src/ledger.js";
import { createRecorder } from "../src/recorder.js";
import { createRedactor } from "../src/redact.js";
import { runRecon } from "../src/recon/recon.js";
import { loadScope } from "../src/scope.js";

// The test that settles what the lab cannot: Phase 4 against a real Supabase project over the real network, with PostgREST
// in front of PostgreSQL. It runs only for someone who owns such a project (or holds written permission) and says so:
//
//   STRANGER_TEST_LIVE_SCOPE=/path/to/scope.json   a scope file that authorises the project and its app
//   STRANGER_TEST_LIVE_URL=https://app.example     the app whose public code names the project
//   STRANGER_TEST_LIVE_EXPECT=/path/to/expect.json optional: {"readable": ["table", ...], "notReadable": ["table", ...]}
//
// The expectation file is the owner's own knowledge of their project (what they deliberately exposed and what they locked).
// Without these variables the test is reported as skipped. It is never reported as passed.

const scopePath = process.env["STRANGER_TEST_LIVE_SCOPE"];
const target = process.env["STRANGER_TEST_LIVE_URL"];
const expectPath = process.env["STRANGER_TEST_LIVE_EXPECT"];
const skip = scopePath === undefined || target === undefined ? "set STRANGER_TEST_LIVE_SCOPE and STRANGER_TEST_LIVE_URL to run against a project you are authorised to test" : false;

describe("Stranger Test against a live, authorised Supabase project", { skip }, () => {
  it("runs, accounts for every request, and agrees with the owner's expectations", async () => {
    const scope = loadScope(scopePath!);
    const guard = createGuard(scope);
    const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
    const ledger = createLedger(scope, { dir: join(mkdtempSync(join(tmpdir(), "st-live-")), "ledger"), redactor });
    const recorder = createRecorder(guard, ledger);
    const { inventory, handoff } = await runRecon({ guard, recorder, redactor, target: target! });
    assert.ok(inventory.complete, "recon did not finish");
    assert.ok(handoff.supabase.length > 0, "recon found no Supabase project in the app");
    const report: AnonReport = await runAnon({ guard, recorder, redactor, inventory, handoff, ledger });

    for (const p of report.projects) assert.notEqual(p.keyControl?.status, "rejected", `the server rejected the key of ${p.ref}`);
    assert.ok(report.summary.tested > 0);
    assert.equal(ledger.verify().ok, true);
    const text = JSON.stringify(report);
    for (const s of handoff.supabase) for (const k of s.keys) assert.ok(!text.includes(k.value), "a key is in the report");
    for (const r of report.projects.flatMap((p) => p.results)) if (r.verdict === "READABLE") assert.ok(r.reproduction?.curl.includes("$ANON_KEY"));

    if (expectPath !== undefined) {
      const expect = JSON.parse(readFileSync(expectPath, "utf8")) as { readable?: string[]; notReadable?: string[] };
      const verdict = (name: string): string | undefined => report.projects.flatMap((p) => p.results).find((r) => r.name === name || `${r.schema}.${r.name}` === name)?.verdict;
      for (const n of expect.readable ?? []) assert.equal(verdict(n), "READABLE", n);
      for (const n of expect.notReadable ?? []) assert.equal(verdict(n), "NOT_READABLE", n);
    }
  });
});
