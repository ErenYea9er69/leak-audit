import assert from "node:assert/strict";
import { test } from "node:test";
import { createRedactor, minimizeBody, type Tally } from "../src/index.js";

const R = createRedactor();
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const min = (body: string, ct = "application/json", tally: Tally = {}) => minimizeBody(body, ct, R, tally, { freeText: "keep" });
const masked = (body: string, ct = "application/json", opts = {}) => minimizeBody(body, ct, R, {}, opts);

test("1000 rows become a count and one masked sample row", () => {
  const rows = Array.from({ length: 1000 }, (_, i) => ({ id: i + 1, email: `user${i}@example.com`, full_name: `Person ${i}`, phone: "+21620123456", plan: "free" }));
  const out = masked(JSON.stringify(rows));
  assert.equal(out.kind, "json");
  assert.ok(out.kind === "json");
  assert.equal(out.rows, 1000);
  assert.equal(out.shape, "array");
  assert.deepEqual(JSON.parse(JSON.stringify(out.sample)), { id: "[id]", email: "[email]", full_name: "[name]", phone: "[phone]", plan: "[text:4]" });
  const stored = JSON.stringify(out);
  assert.ok(stored.length < 600, `stored ${stored.length} characters for 1000 rows`);
  assert.ok(!stored.includes("user1@") && !stored.includes("user999") && !stored.includes("Person 1"));
});

test("an empty result is rows 0 with no sample, which is itself the finding", () => {
  const out = min("[]");
  assert.ok(out.kind === "json");
  assert.equal(out.rows, 0);
  assert.equal(out.sample, null);
});

test("a PostgREST error is not a row set: no count, and the error code is kept", () => {
  const out = min('{"code":"42501","message":"permission denied for table profiles","details":null,"hint":null}');
  assert.ok(out.kind === "json");
  assert.equal(out.shape, "object");
  assert.equal(out.rows, null);
  assert.equal((out.sample as Record<string, unknown>)["code"], "42501");
});

test("a root object with several arrays counts the largest and lists them all", () => {
  const body = JSON.stringify({ data: { users: [{ email: "a@example.com" }, { email: "b@example.com" }, { email: "c@example.com" }], tags: ["x", "y"] }, count: 3, "bob@example.com": [] });
  const out = min(body);
  assert.ok(out.kind === "json");
  assert.equal(out.rows, 3);
  assert.deepEqual(out.collections, [
    { path: "$.data.users", rows: 3 },
    { path: "$.data.tags", rows: 2 },
    { path: "$.[email]", rows: 0 }, // an email used as a key does not leak through the path
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(out.sample)), { email: "[email]" });
});

test("the sample is masked first and shortened after: long strings, nested arrays, wide objects", () => {
  const row = { bio: `${"x".repeat(150)} ${JWT} ${"y".repeat(200)}`, orders: [{ n: 1 }, { n: 2 }, { n: 3 }], ...Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`f${i}`, i])) };
  const out = min(JSON.stringify([row, row]));
  assert.ok(out.kind === "json");
  const s = out.sample as Record<string, unknown>;
  assert.ok(out.sampleCutShort);
  assert.ok(!JSON.stringify(s).includes("eyJ"), "the token is masked before any cutting");
  assert.ok(String(s["bio"]).length < 260);
  assert.deepEqual(JSON.parse(JSON.stringify(s["orders"])), [{ n: 1 }, "…[+2 more]"]);
  assert.equal(Object.keys(s).length, 31); // 30 keys plus the marker
  assert.ok(JSON.stringify(out).length < 3000);
});

test("a token on the cutting edge of a text excerpt cannot leak half of itself", () => {
  const body = `${"word ".repeat(48)}${JWT} trailing text`; // the token starts near character 240
  const out = min(body, "text/plain");
  assert.ok(out.kind === "text");
  assert.ok(!out.excerpt.includes("eyJ"), out.excerpt);
  assert.ok(out.excerpt.length <= 256);
  assert.ok(out.excerptTruncated);
  assert.equal(out.chars, body.length);
});

test("text bodies: empty, plain, JSON-looking but broken, and JSON sent with the wrong content type", () => {
  assert.deepEqual(min(""), { kind: "empty" });
  const html = min("<html>mail alice@example.com</html>", "text/html");
  assert.ok(html.kind === "text" && html.excerpt === "<html>mail [email]</html>" && !html.excerptTruncated);
  const broken = min('{"a": [1, 2', "application/json");
  assert.equal(broken.kind, "text");
  const sniffed = min('[{"id":1}]', "text/plain");
  assert.ok(sniffed.kind === "json" && sniffed.rows === 1);
  const scalar = min('"mail alice@example.com"');
  assert.ok(scalar.kind === "json" && scalar.shape === "scalar" && scalar.sample === "mail [email]");
});

test("the redaction tally counts only what was kept", () => {
  const tally: Tally = {};
  min(JSON.stringify([{ email: "a@example.com" }, { email: "b@example.com" }]), "application/json", tally);
  assert.deepEqual(tally, { email: 1 });
});

test("free text is not stored: strings become [text:N] and only tags, dates and an error body's own fields stay readable", () => {
  const row = { id: 1, name: "Bob", bio: "I live at 12 Rue de Paris", contact_person: "Ahmed", plan: "admin", created_at: "2026-12-19T10:30:00Z", born: "1990-04-12", note_to_self: "", n: 5, ok: true, tags: ["sarah", "x y"], nested: { motto: "carpe diem", at: "2026-01-01" } };
  const out = masked(JSON.stringify([row, row]));
  assert.ok(out.kind === "json");
  assert.deepEqual(JSON.parse(JSON.stringify(out.sample)), {
    id: "[id]", name: "[name]", bio: "[pii]", contact_person: "[text:5]", plan: "[text:5]", created_at: "2026-12-19T10:30:00Z", born: "1990-04-12", note_to_self: "",
    n: 5, ok: true, tags: ["[text:5]", "…[+1 more]"], nested: { motto: "[text:10]", at: "2026-01-01" },
  });
  const stored = JSON.stringify(out);
  for (const leak of ["Ahmed", "Rue de Paris", "carpe", "admin", "sarah", "Bob"]) assert.ok(!stored.includes(leak), leak);
});

test("an error body keeps its error fields, but a row with a message column does not", () => {
  const err = masked('{"code":"42501","details":"Failing row contains (7, Sarah Connor, 4111)","hint":null,"message":"permission denied for table users"}');
  assert.ok(err.kind === "json" && err.rows === null);
  assert.deepEqual(JSON.parse(JSON.stringify(err.sample)), { code: "42501", details: "[text:44]", hint: null, message: "permission denied for table users" });
  const chat = masked('[{"id":1,"code":"x1","message":"my password is hunter2, call me","hint":"secret plan"}]');
  assert.ok(chat.kind === "json");
  assert.deepEqual(JSON.parse(JSON.stringify(chat.sample)), { id: "[id]", code: "[text:2]", message: "[text:31]", hint: "[text:11]" });
});

test("a text body keeps its excerpt only when the caller says it is an error or redirect", () => {
  const body = "Name,Email\nSarah Connor,sarah@example.com\n";
  assert.deepEqual(masked(body, "text/csv"), { kind: "text", chars: body.length, excerpt: `[text:${body.length}]`, excerptTruncated: false });
  const err = masked("<html>Forbidden for alice@example.com</html>", "text/html", { keepExcerpt: true });
  assert.ok(err.kind === "text" && err.excerpt === "<html>Forbidden for [email]</html>");
  const keep = minimizeBody(body, "text/csv", R, {}, { freeText: "keep" });
  assert.ok(keep.kind === "text" && keep.excerpt.includes("Sarah"));
});
