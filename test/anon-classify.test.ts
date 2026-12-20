import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { classifyControl, classifyRead, parseContentRange, type Answer } from "../src/anon/classify.js";
import { LAB_JWT_SECRET, keyInBuiltApp } from "./helpers/lab-project.js";
import { openLab, type OpenLab } from "./helpers/lab-suite.js";
import { mintJwt, startStandIn, type StandIn } from "./helpers/pgrst-standin.js";

// Every answer classified here was produced by a request to the REST layer over the real PostgreSQL lab, not typed in.
// What the lab cannot produce is not tested here: a 429 from a rate limiter and a 5xx from a failing server need a real
// server that rate-limits or fails. Those two branches of classifyRead are untested, and the README says so.

const opened: OpenLab = await openLab();
let si: StandIn;
const anon = keyInBuiltApp();
const rotated = mintJwt("some-other-secret-the-project-does-not-use-000000", { iss: "supabase", ref: "strangertestlabprojx", role: "anon", iat: 1700000000, exp: 2000000000 });
const expired = mintJwt(LAB_JWT_SECRET, { iss: "supabase", ref: "strangertestlabprojx", role: "anon", iat: 1600000000, exp: 1600000100 });

async function ask(path: string, over: { key?: string; headers?: Record<string, string> } = {}): Promise<Answer> {
  const r = await fetch(`http://127.0.0.1:${si.port}${path}`, { headers: { apikey: over.key ?? anon, ...(over.headers ?? {}) } });
  return { status: r.status, headers: Object.fromEntries(r.headers.entries()), body: await r.text() };
}

after(async () => {
  await opened.lab?.stop();
});

describe("classifyRead on answers from the real database", { skip: opened.skip }, () => {
  before(async () => {
    si = await startStandIn({ pool: opened.lab!.pool, jwtSecret: LAB_JWT_SECRET, schemas: ["public", "pagila"], validKeys: [anon, rotated, expired] });
  });
  after(async () => {
    await si.close();
  });

  it("rows: a readable table is READABLE with the number of rows returned", async () => {
    const c = classifyRead("table", await ask("/rest/v1/customer?select=*&limit=3", { headers: { prefer: "count=estimated" } }));
    assert.equal(c.verdict, "READABLE");
    assert.equal(c.outcome, "rows");
    assert.equal(c.returned, 3);
  });

  it("empty: row level security that hides every row is NOT_READABLE and carries the caveat", async () => {
    const c = classifyRead("table", await ask("/rest/v1/employee?select=*&limit=3"));
    assert.equal(c.verdict, "NOT_READABLE");
    assert.equal(c.outcome, "empty");
    assert.ok(c.caveat !== undefined && c.caveat.length > 20);
  });

  it("42501: a revoked table is NOT_READABLE because PostgreSQL itself refused the role", async () => {
    const a = await ask("/rest/v1/invoice_line?select=*&limit=3");
    assert.equal(a.status, 401);
    const c = classifyRead("table", a);
    assert.equal(c.verdict, "NOT_READABLE");
    assert.equal(c.outcome, "permission_denied");
    assert.equal(c.code, "42501");
  });

  it("PGRST205: a table that does not exist is NOT_READABLE / not_found", async () => {
    const c = classifyRead("table", await ask("/rest/v1/loyalty_points?select=*&limit=3"));
    assert.equal(c.verdict, "NOT_READABLE");
    assert.equal(c.outcome, "not_found");
    assert.equal(c.code, "PGRST205");
  });

  it("PGRST106: a schema the project does not expose is reported as such", async () => {
    const c = classifyRead("table", await ask("/rest/v1/customer?select=*&limit=3", { headers: { "accept-profile": "private" } }));
    assert.equal(c.outcome, "schema_not_exposed");
    assert.equal(c.code, "PGRST106");
  });

  it("a key signed with another secret (PGRST301) is INCONCLUSIVE, never 'not readable'", async () => {
    const a = await ask("/rest/v1/employee?select=*&limit=3", { key: rotated });
    assert.equal(a.status, 401);
    const c = classifyRead("table", a);
    assert.equal(c.verdict, "INCONCLUSIVE");
    assert.equal(c.outcome, "key_rejected");
    assert.equal(c.code, "PGRST301");
  });

  it("an expired key (PGRST303) is INCONCLUSIVE", async () => {
    const c = classifyRead("table", await ask("/rest/v1/employee?select=*&limit=3", { key: expired }));
    assert.equal(c.verdict, "INCONCLUSIVE");
    assert.equal(c.outcome, "key_rejected");
    assert.equal(c.code, "PGRST303");
  });

  it("the gateway's own refusal of an unknown key is INCONCLUSIVE", async () => {
    const c = classifyRead("table", await ask("/rest/v1/employee?select=*&limit=3", { key: anon.slice(0, -4) + "AAAA" }));
    assert.equal(c.verdict, "INCONCLUSIVE");
    assert.equal(c.outcome, "key_rejected");
  });

  it("rpc: a function with no arguments that returns data is READABLE", async () => {
    const c = classifyRead("rpc", await ask("/rest/v1/rpc/count_tracks"));
    assert.equal(c.verdict, "READABLE");
  });

  it("rpc: a function that exists with other arguments is INCONCLUSIVE / needs_arguments", async () => {
    const a = await ask("/rest/v1/rpc/add_two");
    assert.equal(a.status, 404);
    const c = classifyRead("rpc", a);
    assert.equal(c.verdict, "INCONCLUSIVE");
    assert.equal(c.outcome, "needs_arguments");
  });

  it("rpc: a function that does not exist at all is not_found", async () => {
    const c = classifyRead("rpc", await ask("/rest/v1/rpc/no_such_function_here"));
    assert.equal(c.verdict, "NOT_READABLE");
    assert.equal(c.outcome, "not_found");
  });

  it("rpc: a volatile function that writes is refused by the read-only transaction (25006)", async () => {
    const a = await ask("/rest/v1/rpc/log_visit");
    const c = classifyRead("rpc", a);
    assert.equal(c.verdict, "INCONCLUSIVE");
    assert.equal(c.outcome, "read_only_refused");
    assert.equal(c.code, "25006");
  });
});

describe("classifyControl and parseContentRange on real answers", { skip: opened.skip }, () => {
  before(async () => {
    si = await startStandIn({ pool: opened.lab!.pool, jwtSecret: LAB_JWT_SECRET, schemas: ["public", "pagila"], validKeys: [anon, rotated], countModes: ["exact"] });
  });
  after(async () => {
    await si.close();
  });

  it("a nonexistent table answered with PGRST205 means the key was accepted", async () => {
    assert.equal(classifyControl(await ask("/rest/v1/st_probe_deadbeef?select=*&limit=1")), "accepted");
  });

  it("a key signed with another secret means the key was rejected", async () => {
    assert.equal(classifyControl(await ask("/rest/v1/st_probe_deadbeef?select=*&limit=1", { key: rotated })), "rejected");
  });

  it("Content-Range with a total, with no total, and for an empty answer", async () => {
    const withTotal = await ask("/rest/v1/customer?select=customer_id&limit=3", { headers: { prefer: "count=exact" } });
    assert.deepEqual(parseContentRange(withTotal.headers["content-range"]), { range: [0, 2], total: 59 });
    const noTotal = await ask("/rest/v1/customer?select=customer_id&limit=3");
    assert.deepEqual(parseContentRange(noTotal.headers["content-range"]), { range: [0, 2], total: null });
    const empty = await ask("/rest/v1/employee?select=*&limit=3", { headers: { prefer: "count=exact" } });
    assert.deepEqual(parseContentRange(empty.headers["content-range"]), { range: null, total: 0 });
  });

  it("an absent or malformed header gives null", () => {
    assert.equal(parseContentRange(undefined), null);
    assert.equal(parseContentRange("nonsense"), null);
  });
});
