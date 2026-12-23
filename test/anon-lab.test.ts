import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { runAnon } from "../src/anon/run.js";
import type { AnonReport, ResourceResult } from "../src/anon/types.js";
import { LAB_REF, corruptSignature, resignedWithOtherSecret, startLabProject, type LabProject } from "./helpers/lab-project.js";
import { openLab, type OpenLab } from "./helpers/lab-suite.js";
import { oracle } from "./helpers/pg-lab.js";
import { LAB_JWT_SECRET } from "./helpers/lab-project.js";
import { mintJwt } from "./helpers/pgrst-standin.js";

// End to end: the real Vite build of an app that uses supabase-js is read by the real Phase 2 recon, and Phase 4 asks the
// project's REST layer, which runs the requests as the `anon` role in real PostgreSQL 16 over real data. Every verdict and
// every count is compared with what the database says when asked directly as `anon`: the oracle. The oracle does not go
// through Phase 4, the REST layer or the HTTP. The REST layer is a stand-in for PostgREST (see test/helpers/pgrst-standin.ts).

const opened: OpenLab = await openLab();
after(async () => {
  await opened.lab?.stop();
});

const resultsOf = (r: AnonReport): ResourceResult[] => r.projects.flatMap((p) => p.results);
const find = (r: AnonReport, kind: string, name: string, schema?: string): ResourceResult => {
  const x = resultsOf(r).find((y) => y.kind === kind && y.name === name && (y.schema ?? undefined) === schema);
  assert.ok(x !== undefined, `no result for ${kind} ${schema ?? ""}.${name}`);
  return x;
};

async function fullRun(p: LabProject, over: Partial<Parameters<typeof runAnon>[0]> = {}): Promise<{ report: AnonReport; handoffKey: string }> {
  const { inventory, handoff } = await p.recon();
  const report = await runAnon({ guard: p.guard, recorder: p.recorder, redactor: p.redactor, inventory, handoff, ledger: p.ledger, ...over });
  return { report, handoffKey: handoff.supabase[0]!.keys[0]!.value };
}

describe("Stranger Test against the lab project", { skip: opened.skip }, () => {
  let p: LabProject;
  let report: AnonReport;
  let key: string;
  let visitLogBefore: number;

  before(async () => {
    visitLogBefore = ((await opened.lab!.pool.query("select count(*)::int as n from visit_log")).rows[0] as { n: number }).n;
    p = await startLabProject(opened.lab!);
    ({ report, handoffKey: key } = await fullRun(p));
  });
  after(async () => {
    await p.close();
  });

  it("recon found the key in the built app and it is the key the app was signed with", () => {
    assert.equal(key, p.anonKey);
  });

  it("every table verdict and row count equals what PostgreSQL says to the anon role", async () => {
    const tables = resultsOf(report).filter((r) => r.kind === "table");
    assert.ok(tables.length >= 17, `only ${tables.length} tables were tested`);
    for (const t of tables) {
      const o = await oracle(opened.lab!, t.schema ?? "public", t.name);
      const label = `${t.schema ?? "public"}.${t.name}`;
      if (o.kind === "denied") {
        assert.equal(t.verdict, "NOT_READABLE", label);
        assert.equal(t.outcome, "permission_denied", label);
      } else if (o.kind === "missing") {
        assert.equal(t.verdict, "NOT_READABLE", label);
        assert.equal(t.outcome, "not_found", label);
      } else if (o.count === 0) {
        assert.equal(t.verdict, "NOT_READABLE", label);
        assert.equal(t.outcome, "empty", label);
      } else {
        assert.equal(t.verdict, "READABLE", label);
        assert.equal(t.returned, 1, `${label}: the first discovery response is deliberately limited to one row`);
        assert.ok((t.sensitivity?.rowsLooked ?? 0) <= 3, `${label}: sensitivity sample must stay within three rows`);
        assert.ok((t.sensitivity?.rowsLooked ?? 0) >= 1, `${label}: a readable table must contribute at least one sample row`);
        assert.equal(t.count?.value, o.count, `${label}: counted ${t.count?.value}, the database has ${o.count}`);
        assert.equal(t.count?.basis, "header", label);
      }
    }
  });

  it("the exposed-by-mistake cases are exactly the ones the lab was built with", () => {
    const readable = new Set(resultsOf(report).filter((r) => r.verdict === "READABLE").map((r) => `${r.schema ?? "public"}.${r.name}`));
    for (const n of ["public.customer", "public.diabetes", "public.employee_contacts", "pagila.staff", "public.passengers", "public.invoice", "public.track", "public.get_all_customers", "public.count_tracks"]) {
      assert.ok(readable.has(n), `${n} should be readable`);
    }
    for (const n of ["public.employee", "public.invoice_line", "pagila.customer", "public.employee_contacts_safe", "public.waitlist", "public.loyalty_points"]) {
      assert.ok(!readable.has(n), `${n} should not be readable`);
    }
  });

  it("the view that bypasses row level security is readable and its security_invoker twin is not", () => {
    assert.equal(find(report, "table", "employee_contacts").verdict, "READABLE");
    assert.equal(find(report, "table", "employee_contacts_safe").verdict, "NOT_READABLE");
  });

  it("a table in a second schema is asked for with Accept-Profile and answered from that schema", () => {
    assert.equal(find(report, "table", "staff", "pagila").count?.value, 1500);
    assert.ok(p.standIn.requests.some((r) => r.headers["accept-profile"] === "pagila" && r.path.startsWith("/rest/v1/staff")));
  });

  it("what is sensitive is called sensitive, at the right level, and the catalogue is not", () => {
    const lvl = (n: string, s?: string): string => find(report, "table", n, s).sensitivity?.level ?? "none";
    assert.equal(lvl("staff", "pagila"), "high");
    assert.ok(find(report, "table", "staff", "pagila").sensitivity?.categories.includes("credential"));
    assert.equal(lvl("diabetes"), "high");
    assert.equal(lvl("customer"), "medium");
    for (const n of ["track", "album", "artist", "genre", "playlist"]) assert.equal(lvl(n), "none", n);
    assert.ok(report.summary.readableSensitive >= 6);
    assert.equal(report.summary.highestLevel, "high");
  });

  it("functions: callable ones are readable, one needing arguments and one that writes are inconclusive", () => {
    assert.equal(find(report, "rpc", "count_tracks").verdict, "READABLE");
    assert.equal(find(report, "rpc", "get_all_customers").verdict, "READABLE");
    assert.ok(find(report, "rpc", "get_all_customers").sensitivity?.categories.includes("email"));
    assert.equal(find(report, "rpc", "add_two").outcome, "needs_arguments");
    assert.equal(find(report, "rpc", "add_two").verdict, "INCONCLUSIVE");
    assert.equal(find(report, "rpc", "log_visit").outcome, "read_only_refused");
  });

  it("the function that tries to write wrote nothing: the table it inserts into is unchanged", async () => {
    const after = ((await opened.lab!.pool.query("select count(*)::int as n from visit_log")).rows[0] as { n: number }).n;
    assert.equal(after, visitLogBefore);
  });

  it("the key control request was accepted by the server (404 for a table that cannot exist)", () => {
    const c = report.projects[0]!.keyControl;
    assert.equal(c?.status, "accepted");
    assert.equal(c?.httpStatus, 404);
  });

  it("the summary adds up", () => {
    const rs = resultsOf(report);
    assert.equal(report.summary.tested, rs.length);
    assert.equal(report.summary.readable, rs.filter((r) => r.verdict === "READABLE").length);
    assert.equal(report.summary.notReadable, rs.filter((r) => r.verdict === "NOT_READABLE").length);
    assert.equal(report.summary.inconclusive, rs.filter((r) => r.verdict === "INCONCLUSIVE").length);
    assert.equal(report.summary.readable + report.summary.notReadable + report.summary.inconclusive, rs.length);
  });

  it("only GET was sent, each table request asked for 3 rows at most, and nothing went outside the project and the app", () => {
    for (const s of p.sent) assert.ok(s.method === "GET" || s.method === "HEAD", `${s.method} ${s.url}`);
    for (const r of p.standIn.requests) {
      assert.ok(r.method === "GET" || r.method === "HEAD", r.method);
      const u = new URL(`http://x${r.path}`);
      if (!u.pathname.startsWith("/rest/v1/rpc/")) assert.ok(Number(u.searchParams.get("limit") ?? "99") <= 3, r.path);
    }
    for (const s of p.sent) assert.ok(new URL(s.url).hostname === `${LAB_REF}.supabase.co` || new URL(s.url).hostname === "shop.chinook-lab.example", s.url);
  });

  it("every request is in the ledger, the ledger verifies, and the report ends with its head", () => {
    const v = p.ledger.verify();
    assert.equal(v.ok, true, v.problems.join("; "));
    assert.equal(p.guard.stats().sent, p.sent.length);
    assert.deepEqual(report.ledgerHead, p.ledger.head());
  });

  it("no row value and no key reaches the report", async () => {
    const text = JSON.stringify(report);
    assert.ok(!text.includes(key));
    assert.ok(!text.includes(key.split(".")[2]!));
    let checked = 0;
    for (const [schema, t] of [["public", "customer"], ["public", "employee"], ["pagila", "staff"], ["public", "passengers"], ["public", "invoice"], ["public", "employee_contacts"]] as const) {
      const rows = (await opened.lab!.pool.query(`select * from "${schema}"."${t}" order by 1 limit 20`)).rows as Record<string, unknown>[];
      for (const row of rows) {
        for (const v of Object.values(row)) {
          if (typeof v === "string" && v.length >= 8) {
            checked++;
            assert.ok(!text.includes(v), `a value from ${schema}.${t} is in the report`);
          }
        }
      }
    }
    assert.ok(checked > 100, `only ${checked} values were checked`);
  });

  it("every reproduction runs under real curl and gets the same HTTP status", async () => {
    const withCurl = resultsOf(report).filter((r) => r.reproduction !== undefined);
    assert.ok(withCurl.length >= 20);
    const curl = spawnSync("curl", ["--version"]);
    assert.equal(curl.status, 0, "curl is needed for this test");
    for (const r of withCurl) {
      const cmd = r.reproduction!.curl.replace(`https://${LAB_REF}.supabase.co`, `http://127.0.0.1:${p.standIn.port}`);
      assert.ok(cmd.includes("$ANON_KEY") && !cmd.includes(key), "the key is only the variable");
      // Asynchronous on purpose: the server answering this request runs in this process, and spawnSync would block it.
      const out = await new Promise<{ code: number; stdout: string; stderr: string }>((ok) => {
        execFile("bash", ["-c", cmd], { encoding: "utf8", env: { PATH: process.env["PATH"] ?? "", ANON_KEY: key } }, (err, stdout, stderr) => ok({ code: err === null ? 0 : ((err as { code?: number }).code ?? 1), stdout, stderr }));
      });
      assert.equal(out.code, 0, `${r.name}: ${out.stderr}`);
      const status = Number(/^HTTP\/[\d.]+ (\d{3})/.exec(out.stdout)?.[1]);
      assert.equal(status, r.httpStatus, `${r.schema ?? "public"}.${r.name}: curl got ${status}, the report says ${r.httpStatus}`);
    }
  });
});

describe("the same project when the server does not count rows", { skip: opened.skip }, () => {
  it("falls back to paging, and the size it reports is the real one or a stated lower bound", async () => {
    const p = await startLabProject(opened.lab!, { standIn: { countModes: ["exact"] } });
    try {
      const { report } = await fullRun(p, { maxCountProbes: 30 });
      const counted = resultsOf(report).filter((r) => r.verdict === "READABLE" && r.kind === "table");
      assert.ok(counted.length >= 8);
      for (const t of counted) {
        const o = await oracle(opened.lab!, t.schema ?? "public", t.name);
        assert.equal(o.kind, "rows");
        const real = (o as { count: number }).count;
        if (real <= 3) {
          assert.equal(t.count?.value, real, t.name);
        } else {
          assert.equal(t.count?.basis, "pagination", t.name);
          if (t.count!.lowerBound) assert.ok(t.count!.value <= real, `${t.name}: lower bound ${t.count!.value} is above ${real}`);
          else assert.equal(t.count!.value, real, t.name);
        }
      }
      assert.equal(find(report, "table", "customer").count?.value, 59);
      assert.equal(find(report, "table", "track").count?.value, 3503);
    } finally {
      await p.close();
    }
  });

  it("with only 10 probes per table it never claims more than the table holds", async () => {
    const p = await startLabProject(opened.lab!, { standIn: { countModes: ["exact"] } });
    try {
      const { report } = await fullRun(p, { maxCountProbes: 10 });
      const track = find(report, "table", "track");
      const real = (await oracle(opened.lab!, "public", "track")) as { count: number };
      assert.ok(track.count !== undefined);
      assert.ok(track.count.value <= real.count);
      if (track.count.value < real.count) assert.equal(track.count.lowerBound, true, "an incomplete count must say it is a lower bound");
    } finally {
      await p.close();
    }
  });
});

describe("a key the server does not honour: nothing is called 'not readable'", { skip: opened.skip }, () => {
  const cases: [string, (good: string) => string, Partial<Parameters<typeof startLabProject>[1]>][] = [
    ["signed with a secret the project no longer uses", (g) => resignedWithOtherSecret(g, "an-older-secret-the-project-rotated-away-0001"), {}],
    ["expired", () => mintJwt(LAB_JWT_SECRET, { iss: "supabase", ref: LAB_REF, role: "anon", iat: 1600000000, exp: 1600000100 }), {}],
    ["refused by the gateway itself", (g) => corruptSignature(g), {}],
  ];
  for (const [name, bad] of cases) {
    it(`key ${name}`, async () => {
      const p = await startLabProject(opened.lab!, { extraValidKeys: [bad(await keyOf())] });
      try {
        const { inventory, handoff } = await p.recon();
        const badKey = bad(handoff.supabase[0]!.keys[0]!.value);
        const swapped = { ...handoff, supabase: handoff.supabase.map((s) => ({ ...s, keys: s.keys.map((k) => ({ ...k, value: badKey })) })) };
        const before = p.standIn.requests.length;
        const r = await runAnon({ guard: p.guard, recorder: p.recorder, redactor: p.redactor, inventory, handoff: swapped, ledger: p.ledger });
        assert.equal(r.projects[0]!.keyControl?.status, "rejected");
        assert.equal(r.summary.notReadable, 0, "a refusal made with a bad key must not be read as protection");
        assert.equal(r.summary.readable, 0);
        assert.equal(r.complete, false);
        assert.ok(r.projects[0]!.stopped !== undefined);
        assert.ok(p.standIn.requests.length - before <= 3, "the run stops after the control request");
        assert.ok(!JSON.stringify(r).includes(badKey));
      } finally {
        await p.close();
      }
    });
  }
  async function keyOf(): Promise<string> {
    const { keyInBuiltApp } = await import("./helpers/lab-project.js");
    return keyInBuiltApp();
  }
});

describe("limits and scope", { skip: opened.skip }, () => {
  it("--max-requests stops the run and says so", async () => {
    const p = await startLabProject(opened.lab!);
    try {
      const { report } = await fullRun(p, { maxRequests: 5 });
      assert.ok(report.requests.attempted <= 5);
      assert.ok(p.standIn.requests.length <= 5);
      assert.equal(report.complete, false);
      assert.ok(report.notTested.some((n) => /not reached .* for want of request budget/.test(n)), report.notTested.join(" | "));
    } finally {
      await p.close();
    }
  });

  it("the kill switch stops the run before the next request", async () => {
    const p = await startLabProject(opened.lab!);
    try {
      const { inventory, handoff } = await p.recon();
      writeFileSync(join(p.evidenceDir, "STOP"), "stop\n");
      const before = p.standIn.requests.length;
      let outcome: "threw" | "reported";
      try {
        const r = await runAnon({ guard: p.guard, recorder: p.recorder, redactor: p.redactor, inventory, handoff, ledger: p.ledger });
        outcome = r.aborted !== undefined ? "reported" : "threw";
        assert.equal(r.complete, false);
      } catch {
        outcome = "threw";
      }
      assert.ok(outcome === "reported" || outcome === "threw");
      assert.equal(p.standIn.requests.length, before, "no request reached the project after STOP");
    } finally {
      await p.close();
    }
  });

  it("a project outside the declared scope gets no request at all", async () => {
    const { labScope } = await import("./helpers/lab-project.js");
    const p = await startLabProject(opened.lab!, { scope: labScope({ projects: ["abcdefghijklmnopqrst"] }) });
    try {
      const { report } = await fullRun(p);
      assert.equal(p.standIn.requests.length, 0);
      assert.ok(p.sent.every((s) => !s.url.includes(".supabase.co")));
      assert.equal(report.summary.tested, 0);
      assert.ok(report.notTested.some((n) => n.includes(LAB_REF)));
    } finally {
      await p.close();
    }
  });

  it("a table the code does not name is tested when the owner names it", async () => {
    const p = await startLabProject(opened.lab!);
    try {
      const { report } = await fullRun(p, { extraTables: ["visit_log"] });
      const t = find(report, "table", "visit_log");
      const o = await oracle(opened.lab!, "public", "visit_log");
      assert.ok(o.kind === "denied" ? t.outcome === "permission_denied" : o.kind === "rows" && o.count === 0 ? t.outcome === "empty" : t.verdict === "READABLE");
    } finally {
      await p.close();
    }
  });

  it("the planner estimate is used when the table is bigger than the server's counting limit, and is close", async () => {
    const p = await startLabProject(opened.lab!, { standIn: { maxRows: 100 } });
    try {
      const { report } = await fullRun(p);
      const track = find(report, "table", "track");
      const real = (await oracle(opened.lab!, "public", "track")) as { count: number };
      assert.ok(track.count !== undefined);
      assert.ok(Math.abs(track.count.value - real.count) / real.count < 0.1, `${track.count.value} vs ${real.count}`);
    } finally {
      await p.close();
    }
  });
});

describe("the anon command, with a scope file on disk", { skip: opened.skip }, () => {
  it("runs recon and the test, writes the inventory and the report, and exits 0", async () => {
    const { mkdtempSync, readFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { loadScope } = await import("../src/scope.js");
    const { createGuard } = await import("../src/guard.js");
    const { anonCommand } = await import("../src/anon/command.js");
    const { labScopeJson, APP_URL } = await import("./helpers/lab-project.js");
    const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
    const scopePath = join(dir, "scope.json");
    writeFileSync(scopePath, JSON.stringify(labScopeJson()));
    const scope = loadScope(scopePath);
    const p = await startLabProject(opened.lab!, { scope, guardFor: (transport) => createGuard(scope, { transport, sleep: async () => undefined }) });
    try {
      const lines: string[] = [];
      const code = await anonCommand(scope, scopePath, p.guard, [APP_URL, "--no-exposure", "--no-source-maps"], (l) => void lines.push(l));
      assert.equal(code, 0);
      assert.ok(existsSync(`${scopePath}.anon.json`) && existsSync(`${scopePath}.inventory.json`));
      const rep = JSON.parse(readFileSync(`${scopePath}.anon.json`, "utf8")) as AnonReport;
      assert.equal(find(rep, "table", "customer").verdict, "READABLE");
      assert.match(lines.join("\n"), /SENSITIVE DATA READABLE WITHOUT A LOGIN/);
      assert.ok(!readFileSync(`${scopePath}.anon.json`, "utf8").includes(p.anonKey));
    } finally {
      await p.close();
    }
  });

  it("exits with a transport error, not 0, when the project no longer honours the key in the app", async () => {
    const { mkdtempSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { loadScope } = await import("../src/scope.js");
    const { createGuard } = await import("../src/guard.js");
    const { anonCommand } = await import("../src/anon/command.js");
    const { labScopeJson, APP_URL } = await import("./helpers/lab-project.js");
    const dir = mkdtempSync(join(tmpdir(), "st-cli-"));
    const scopePath = join(dir, "scope.json");
    writeFileSync(scopePath, JSON.stringify(labScopeJson()));
    const scope = loadScope(scopePath);
    const p = await startLabProject(opened.lab!, { scope, jwtSecret: "the-secret-this-project-uses-now-not-the-old-one", guardFor: (transport) => createGuard(scope, { transport, sleep: async () => undefined }) });
    try {
      await assert.rejects(anonCommand(scope, scopePath, p.guard, [APP_URL, "--no-exposure", "--no-source-maps"], () => undefined), (e: Error & { code?: string }) => e.code === "TRANSPORT");
    } finally {
      await p.close();
    }
  });
});
