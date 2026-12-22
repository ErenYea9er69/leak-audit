import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  COMMON_TABLES,
  InvalidRequestError,
  LimitViolationError,
  PlatformBlockedError,
  ScopeInvalidError,
  parseScope,
  splitSuggestion,
} from "../src/index.js";
import { EXPOSURE_PROBES } from "../src/recon/exposure.js";
import { classifyKey } from "../src/recon/keys.js";
import { PROJECT, makeGuard, scopeObject } from "./helpers.js";

function makeJwt(payload: Record<string, unknown>): string {
  const b64 = (obj: Record<string, unknown>) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}.signature`;
}

describe("0.7.1 review fixes", () => {
  it("classifies privileged Postgres role JWTs as secret regardless of issuer", () => {
    for (const role of ["service_role", "supabase_admin", "postgres", "authenticator"]) {
      const token = makeJwt({ role, iss: "custom-selfhosted-issuer" });
      const info = classifyKey(token, Date.now());
      assert.equal(info?.class, "secret", role);
    }
  });

  it("blocks secret-class keys anywhere inside headers or query values", async () => {
    const { guard, env } = makeGuard();
    const secretJwt = makeJwt({ role: "service_role", iss: "custom-issuer" });
    await assert.rejects(
      guard.request({
        url: `${PROJECT}/rest/v1/profiles?limit=1`,
        headers: { cookie: `session=abc; auth=${secretJwt}; path=/` },
      }),
      InvalidRequestError,
    );
    await assert.rejects(
      guard.request({
        url: `${PROJECT}/rest/v1/profiles?limit=1&note=prefix_${secretJwt}`,
      }),
      InvalidRequestError,
    );
    assert.equal(env.calls.length, 0);
  });

  it("rejects non-project supabase.co hosts in scope and guard", async () => {
    for (const host of ["status.supabase.co", "api.supabase.co", "other.supabase.co"]) {
      assert.throws(() => parseScope(scopeObject({ targets: { hosts: [host], api_bases: [], supabase_projects: [] } })), ScopeInvalidError, host);
      const { guard } = makeGuard();
      await assert.rejects(guard.request({ url: `https://${host}/` }), PlatformBlockedError, host);
    }
  });

  it("enforces limit<=3 on HEAD requests to /rest/v1/", () => {
    const { guard } = makeGuard();
    assert.throws(() => guard.evaluate({ method: "HEAD", url: `${PROJECT}/rest/v1/profiles` }), LimitViolationError);
    assert.doesNotThrow(() => guard.evaluate({ method: "HEAD", url: `${PROJECT}/rest/v1/profiles?limit=3` }));
  });

  it("refuses Prefer: count=exact while allowing estimated and planned", () => {
    const { guard } = makeGuard();
    const url = `${PROJECT}/rest/v1/profiles?limit=1`;
    assert.throws(() => guard.evaluate({ url, headers: { prefer: "count=exact" } }), InvalidRequestError);
    assert.doesNotThrow(() => guard.evaluate({ url, headers: { prefer: "count=estimated" } }));
    assert.doesNotThrow(() => guard.evaluate({ url, headers: { prefer: "count=planned" } }));
  });

  it("refuses URLs longer than 4096 characters before sending", () => {
    const { guard } = makeGuard();
    const longUrl = `${PROJECT}/rest/v1/profiles?limit=1&pad=${"a".repeat(4100)}`;
    assert.throws(() => guard.evaluate({ url: longUrl }), InvalidRequestError);
  });

  it("includes all 5 debug exposure probes (39 total)", () => {
    assert.equal(EXPOSURE_PROBES.length, 39);
    const paths = new Set(EXPOSURE_PROBES.map((p) => p.path));
    for (const p of ["/debug", "/_debug", "/phpinfo.php", "/actuator/env", "/server-status"]) {
      assert.ok(paths.has(p), p);
    }
  });

  it("exports COMMON_TABLES and splitSuggestion for Phase 4 hint/guess discovery", () => {
    assert.ok(COMMON_TABLES.length >= 40);
    assert.deepEqual(splitSuggestion("public.profiles"), { name: "profiles" });
    assert.deepEqual(splitSuggestion("pagila.staff"), { name: "staff", schema: "pagila" });
    assert.equal(splitSuggestion("invalid;name"), null);
  });
});
