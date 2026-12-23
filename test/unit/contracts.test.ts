import assert from "node:assert/strict";
import test from "node:test";
import { LIVE_CATALOG_SQL } from "../../src/internals/catalog.js";
import { MAX_RESPONSE_ROW_LIMIT } from "../../src/limits.js";
import { validateQuickProjectUrl } from "../../src/anon/quick-url.js";
import { UsageError } from "../../src/errors.js";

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

test("quick mode accepts only a precise HTTPS Supabase project origin", () => {
  const result = validateQuickProjectUrl("https://abcdefghijklmnopqrst.supabase.co/");
  assert.equal(result.ref, "abcdefghijklmnopqrst");
  assert.equal(result.origin, "https://abcdefghijklmnopqrst.supabase.co");
  assert.throws(() => validateQuickProjectUrl("https://abcdefghijklmnopqrst.supabase.co/rest/v1"), UsageError);
  assert.throws(() => validateQuickProjectUrl("http://abcdefghijklmnopqrst.supabase.co/"), UsageError);
  assert.throws(() => validateQuickProjectUrl("https://attacker.example/"), UsageError);
});
