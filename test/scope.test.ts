import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AuthorizationMissingError,
  ScopeInvalidError,
  WindowExpiredError,
  WindowNotOpenError,
  assertWindowOpen,
  createGuard,
  findDuplicateKey,
  parseScope,
} from "../src/index.js";
import { NOW, REF, fakeEnv, scopeObject } from "./helpers.js";

test("a complete scope parses and is frozen", () => {
  const scope = parseScope(scopeObject());
  assert.equal(scope.limits.max_requests, 50);
  assert.throws(() => { (scope.limits as { max_requests: number }).max_requests = 9999; }, TypeError);
});

test("missing authorization blocks everything", () => {
  const obj = scopeObject();
  delete obj["authorization"];
  assert.throws(() => parseScope(obj), (e) => e instanceof AuthorizationMissingError && e.exitCode === 12);
  assert.throws(() => parseScope(scopeObject({ authorization: null })), AuthorizationMissingError);
});

test("an incomplete authorization record counts as missing", () => {
  const auth = { owner_name: "Acme", owner_email: "o@acme.example", permission_ref: "", granted_on: "2026-12-15" };
  assert.throws(() => parseScope(scopeObject({ authorization: auth })), AuthorizationMissingError);
  const noOwner = { owner_email: "o@acme.example", permission_ref: "SOW-1", granted_on: "2026-12-15" };
  assert.throws(() => parseScope(scopeObject({ authorization: noOwner })), AuthorizationMissingError);
  const badDate = { owner_name: "Acme", owner_email: "o@acme.example", permission_ref: "SOW-1", granted_on: "2026-02-31" };
  assert.throws(() => parseScope(scopeObject({ authorization: badDate })), AuthorizationMissingError);
});

test("permission granted after the window opens is rejected", () => {
  const auth = { owner_name: "Acme", owner_email: "o@acme.example", permission_ref: "SOW-1", granted_on: "2026-12-19" };
  assert.throws(() => parseScope(scopeObject({ authorization: auth })), AuthorizationMissingError);
});

test("createGuard refuses a scope object that did not come from parseScope", () => {
  const handBuilt = scopeObject() as never;
  assert.throws(() => createGuard(handBuilt), ScopeInvalidError);
  const copy = { ...parseScope(scopeObject()) };
  assert.throws(() => createGuard(copy), ScopeInvalidError);
});

test("expired and not-yet-open windows stop the guard from being built", () => {
  const scope = parseScope(scopeObject());
  const late = fakeEnv(Date.parse("2027-01-10T00:00:01Z"));
  assert.throws(() => createGuard(scope, late.options()), (e) => e instanceof WindowExpiredError && e.exitCode === 14);
  const early = fakeEnv(Date.parse("2026-12-17T23:59:59Z"));
  assert.throws(() => createGuard(scope, early.options()), (e) => e instanceof WindowNotOpenError && e.exitCode === 13);
  assert.doesNotThrow(() => assertWindowOpen(scope, NOW));
});

test("unknown keys, bad enums and out-of-range limits are rejected", () => {
  assert.throws(() => parseScope(scopeObject({ extra: 1 })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ allowed_actions: ["write"] })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ allowed_actions: [] })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ limits: { max_requests: 100000, max_requests_per_second: 2 } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ limits: { max_requests: 10, max_requests_per_second: 50 } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["APP.acme.example"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["127.0.0.1"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { supabase_projects: ["short"] } })), ScopeInvalidError);
});

test("window must be ordered and at most 30 days", () => {
  assert.throws(() => parseScope(scopeObject({ window: { start: "2026-12-18T00:00:00Z", end: "2026-12-17T00:00:00Z" } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ window: { start: "2026-12-18T00:00:00Z", end: "2027-02-01T00:00:00Z" } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ window: { start: "2026-12-18", end: "2026-12-20" } })), ScopeInvalidError);
});

test("platform infrastructure can never be declared as a target", () => {
  for (const host of ["api.stripe.com", "*.stripe.com", "supabase.com", "api.supabase.com", "app.lovable.dev"]) {
    assert.throws(() => parseScope(scopeObject({ targets: { hosts: [host] } })), ScopeInvalidError, host);
  }
  assert.throws(() => parseScope(scopeObject({ targets: { api_bases: ["https://api.stripe.com/v1"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { api_bases: [`https://${REF}.supabase.co/auth/v1`] } })), ScopeInvalidError);
});

test("wildcards over shared hosting domains are rejected, exact tenant hosts are fine", () => {
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["*.lovable.app"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["*.vercel.app"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["*.supabase.co"] } })), ScopeInvalidError);
  assert.doesNotThrow(() => parseScope(scopeObject({ targets: { hosts: ["myapp.lovable.app"] }, allowed_actions: ["read"] })));
});

test("api_bases must be https DNS names without credentials, query or fragment", () => {
  for (const bad of ["http://api.acme.example/v1", "https://127.0.0.1/v1", "https://u:p@api.acme.example/", "https://api.acme.example/v1?x=1", "not a url"]) {
    assert.throws(() => parseScope(scopeObject({ targets: { api_bases: [bad] } })), ScopeInvalidError, bad);
  }
});

test("canary_write needs canary tables and a Supabase project; empty target list is rejected", () => {
  assert.throws(() => parseScope(scopeObject({ canary_tables: [] })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: { hosts: ["app.acme.example"] } })), ScopeInvalidError);
  assert.throws(() => parseScope(scopeObject({ targets: {} })), ScopeInvalidError);
  assert.doesNotThrow(() => parseScope(scopeObject({ allowed_actions: ["read"], canary_tables: [] })));
});

test("api_bases are taken literally: no dot segments, ports or encodings that silently widen or break them", () => {
  const read = { allowed_actions: ["read"], canary_tables: [] };
  const bad = [
    "https://api.acme.example/v1/../",
    "https://api.acme.example/v1/%2e%2e/",
    "https://api.acme.example/v1/./x",
    "https://api.acme.example/v1/a%2fb",
    "https://api.acme.example/v1//x",
    "https://api.acme.example/v1;x=1",
    "https://api.acme.example:8443/v1",
    "https://api.acme.example\\v1",
  ];
  for (const b of bad) {
    assert.throws(() => parseScope(scopeObject({ ...read, targets: { api_bases: [b] } })), ScopeInvalidError, b);
  }
  for (const b of ["https://api.acme.example", "https://api.acme.example/", "https://api.acme.example/v1", "https://API.acme.example/v1/"]) {
    assert.doesNotThrow(() => parseScope(scopeObject({ ...read, targets: { api_bases: [b] } })), b);
  }
});

test("wildcards over country-code second-level suffixes are rejected, a real registered domain is fine", () => {
  const read = { allowed_actions: ["read"], canary_tables: [] };
  for (const base of ["co.za", "org.uk", "gov.tn", "com.tn", "ac.jp", "gouv.fr".replace("gouv", "gob"), "com.eg", "co.nz", "appspot.com", "run.app", "ngrok-free.app"]) {
    assert.throws(() => parseScope(scopeObject({ ...read, targets: { hosts: [`*.${base}`] } })), ScopeInvalidError, base);
  }
  for (const host of ["*.acme-studio.example", "*.acme.co.za", "*.acme.org.uk", "*.shop.example.com"]) {
    assert.doesNotThrow(() => parseScope(scopeObject({ ...read, targets: { hosts: [host] } })), host);
  }
});

test("free-text fields refuse control and invisible formatting characters", () => {
  const auth = { owner_name: "Acme", owner_email: "o@acme.example", permission_ref: "SOW-1", granted_on: "2026-12-15" };
  for (const [field, value] of [
    ["owner_name", "Acme\n  permission   FAKE"],
    ["owner_name", "Acme\u001b[31m"],
    ["permission_ref", "SOW-1\r\nextra"],
    ["permission_ref", "SOW-\u202E1"],
    ["owner_name", "Ac\u200bme"],
  ] as const) {
    assert.throws(() => parseScope(scopeObject({ authorization: { ...auth, [field]: value } })), AuthorizationMissingError, `${field} ${JSON.stringify(value)}`);
  }
  const contact = { name: "Jane\nDoe", email: "j@acme.example", phone: "+21620123456" };
  assert.throws(() => parseScope(scopeObject({ emergency_contact: contact })), ScopeInvalidError);
  assert.doesNotThrow(() => parseScope(scopeObject({ authorization: { ...auth, owner_name: "Société Générale Tunisie" } })));
});

test("granted_on is compared with the window start in UTC, whatever offset the start is written in", () => {
  const auth = { owner_name: "Acme", owner_email: "o@acme.example", permission_ref: "SOW-1", granted_on: "2026-12-18" };
  // 2026-12-18T00:30+05:00 is 2026-12-17T19:30Z: permission dated the 18th came after the window opened.
  const early = { start: "2026-12-18T00:30:00+05:00", end: "2026-12-25T00:00:00Z" };
  assert.throws(() => parseScope(scopeObject({ authorization: auth, window: early })), AuthorizationMissingError);
  const late = { start: "2026-12-18T23:30:00-05:00", end: "2026-12-25T00:00:00Z" }; // 2026-12-19T04:30Z
  assert.doesNotThrow(() => parseScope(scopeObject({ authorization: auth, window: late })));
});

test("findDuplicateKey finds repeats at any depth and ignores look-alikes inside strings", () => {
  assert.equal(findDuplicateKey('{"a":1,"b":2}'), null);
  assert.equal(findDuplicateKey('{"a":1,"a":2}'), "a");
  assert.equal(findDuplicateKey('{"t":{"hosts":[],"hosts":["x"]}}'), "t.hosts");
  assert.equal(findDuplicateKey('{"l":[{"k":1},{"k":1,"k":2}]}'), "l[1].k");
  assert.equal(findDuplicateKey('{"a":1,"\\u0061":2}'), "a"); // escaped spelling of the same key
  assert.equal(findDuplicateKey('{"a":"x\\",\\"a\\":1","b":{"a":1}}'), null); // quotes, commas and braces inside strings
  assert.equal(findDuplicateKey('{"a":{"x":1},"b":{"x":1}}'), null); // same key in sibling objects is fine
  assert.equal(findDuplicateKey('{"n":-1.5e3,"t":true,"z":null,"s":" "}'), null);
});

test("a canary table must be named canary_*, so a typo cannot make a real table writable", () => {
  for (const name of ["profiles", "users", "notes", "canary", "mycanary_notes", "Canary_notes", "canary_", "_canary_x", "canary_" + "a".repeat(60)]) {
    assert.throws(() => parseScope(scopeObject({ canary_tables: [name] })), ScopeInvalidError, name);
  }
  for (const name of ["canary_notes", "canary_2", "canary_a_b_c"]) {
    assert.doesNotThrow(() => parseScope(scopeObject({ canary_tables: [name] })), name);
  }
});

test("a shared hosting domain itself cannot be a host, one app on it can", () => {
  const hosts = (h: string[]) => ({ targets: { hosts: h, api_bases: [], supabase_projects: [] }, allowed_actions: ["read"], canary_tables: [] });
  for (const h of ["vercel.app", "lovable.app", "github.io", "pages.dev", "netlify.app", "supabase.co"]) {
    assert.throws(() => parseScope(scopeObject(hosts([h]))), ScopeInvalidError, h);
  }
  assert.doesNotThrow(() => parseScope(scopeObject(hosts(["my-app.vercel.app", "acme.lovable.app", "app.acme-studio.example"]))));
});


test("read-only scopes do not require an emergency phone, canary write scopes do", () => {
  const readOnly = scopeObject({
    allowed_actions: ["read"],
    canary_tables: [],
    emergency_contact: { name: "Jane Doe", email: "jane@acme-studio.example" },
  });
  assert.doesNotThrow(() => parseScope(readOnly));

  const canaryWrite = scopeObject({
    allowed_actions: ["read", "canary_write"],
    canary_tables: ["canary_notes"],
    emergency_contact: { name: "Jane Doe", email: "jane@acme-studio.example" },
  });
  assert.throws(() => parseScope(canaryWrite), /canary_write requires a real E\.164 emergency phone number/);
});
