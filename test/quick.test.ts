import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { UsageError } from "../src/errors.js";
import { validateQuickProjectUrl } from "../src/anon/quick.js";

describe("quick self-serve mode input validation", () => {
  it("accepts only the exact HTTPS Supabase project origin", () => {
    assert.deepEqual(validateQuickProjectUrl("https://abcdefghijklmnopqrst.supabase.co"), {
      ref: "abcdefghijklmnopqrst",
      origin: "https://abcdefghijklmnopqrst.supabase.co",
    });
    assert.deepEqual(validateQuickProjectUrl("https://abcdefghijklmnopqrst.supabase.co/"), {
      ref: "abcdefghijklmnopqrst",
      origin: "https://abcdefghijklmnopqrst.supabase.co",
    });
  });

  it("rejects custom hosts, paths, credentials, ports, and non-HTTPS URLs", () => {
    for (const value of [
      "http://abcdefghijklmnopqrst.supabase.co",
      "https://example.com",
      "https://abcdefghijklmnopqrst.supabase.co/rest/v1",
      "https://user:pass@abcdefghijklmnopqrst.supabase.co",
      "https://abcdefghijklmnopqrst.supabase.co:8443",
      "https://abcdefghijklmnopqrst.supabase.co?x=1",
    ]) assert.throws(() => validateQuickProjectUrl(value), UsageError, value);
  });
});
