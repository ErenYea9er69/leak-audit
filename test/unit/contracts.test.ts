import assert from "node:assert/strict";
import test from "node:test";
import { readValidatedPublishableKey, validateSupabaseProjectUrl } from "../../src/anon/key-env.js";
import { UsageError } from "../../src/errors.js";
import { LIVE_CATALOG_SQL } from "../../src/internals/catalog.js";
import { MAX_RESPONSE_ROW_LIMIT } from "../../src/limits.js";

test("read probes enforce a one-row maximum", () => {
  assert.equal(MAX_RESPONSE_ROW_LIMIT, 1);
});

test("live catalog captures effective schema, relation and function ACLs", () => {
  assert.match(LIVE_CATALOG_SQL, /'grants'/);
  assert.match(LIVE_CATALOG_SQL, /aclexplode\(coalesce\(c\.relacl/);
  assert.match(LIVE_CATALOG_SQL, /aclexplode\(coalesce\(n\.nspacl/);
  assert.match(LIVE_CATALOG_SQL, /aclexplode\(coalesce\(p\.proacl/);
  assert.match(LIVE_CATALOG_SQL, /identityArguments/);
  assert.match(LIVE_CATALOG_SQL, /'anon', 'authenticated', 'service_role'/);
});

test("Big Mode Supabase URL and env key validation accept only safe publishable inputs", () => {
  const result = validateSupabaseProjectUrl("https://abcdefghijklmnopqrst.supabase.co/");
  assert.equal(result.ref, "abcdefghijklmnopqrst");
  assert.equal(result.origin, "https://abcdefghijklmnopqrst.supabase.co");
  assert.throws(() => validateSupabaseProjectUrl("https://abcdefghijklmnopqrst.supabase.co/rest/v1"), UsageError);
  assert.throws(() => validateSupabaseProjectUrl("http://abcdefghijklmnopqrst.supabase.co/"), UsageError);
  assert.throws(() => validateSupabaseProjectUrl("https://attacker.example/"), UsageError);

  const b64 = (obj: object) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const nowSec = Math.floor(Date.now() / 1000);
  const validAnonJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "abcdefghijklmnopqrst", exp: nowSec + 3600 })}.sig`;
  const serviceJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "service_role", ref: "abcdefghijklmnopqrst", exp: nowSec + 3600 })}.sig`;
  const expiredAnonJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "abcdefghijklmnopqrst", exp: nowSec - 60 })}.sig`;
  const wrongRefJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "zyxwvutsrqponmlkjihg", exp: nowSec + 3600 })}.sig`;

  const ok = readValidatedPublishableKey("abcdefghijklmnopqrst", "TEST_ANON_KEY", { TEST_ANON_KEY: validAnonJwt });
  assert.equal(ok.format, "jwt");
  assert.equal(ok.fingerprint.length, 12);

  const okPub = readValidatedPublishableKey("abcdefghijklmnopqrst", "TEST_PUB_KEY", { TEST_PUB_KEY: "sb_publishable_abc123def456ghi789" });
  assert.equal(okPub.format, "sb_publishable");

  assert.throws(() => readValidatedPublishableKey("abcdefghijklmnopqrst", "K", { K: "sb_secret_abc123def456ghi789" }), UsageError);
  assert.throws(() => readValidatedPublishableKey("abcdefghijklmnopqrst", "K", { K: serviceJwt }), UsageError);
  assert.throws(() => readValidatedPublishableKey("abcdefghijklmnopqrst", "K", { K: expiredAnonJwt }), UsageError);
  assert.throws(() => readValidatedPublishableKey("abcdefghijklmnopqrst", "K", { K: wrongRefJwt }), UsageError);
});
