import test from "node:test";
import assert from "node:assert/strict";
import { analyzeCors, analyzeWebHeaders, classifyCors, summarizeWebFindings } from "../src/web/checks.js";

const ORIGIN = "https://stranger-test.invalid";

test("web header checks report missing baseline headers without calling them exploit proof", () => {
  const findings = analyzeWebHeaders("/", { "content-type": "text/html" });
  const codes = new Set(findings.map((f) => f.code));
  assert.ok(codes.has("missing_hsts"));
  assert.ok(codes.has("missing_csp"));
  assert.ok(codes.has("missing_nosniff"));
  assert.ok(codes.has("missing_frame_protection"));
  assert.ok(codes.has("missing_permissions_policy"));
  assert.equal(findings.find((f) => f.code === "missing_csp")?.severity, "low");
  assert.ok(findings.every((f) => f.grade === "PROVEN"));
});

test("web header checks accept a basic hardened response", () => {
  const findings = analyzeWebHeaders("/", {
    "content-type": "text/html",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
  });
  assert.equal(findings.length, 0);
});

test("CORS reflection with credentials is a high-confidence finding", () => {
  const headers = {
    "access-control-allow-origin": ORIGIN,
    "access-control-allow-credentials": "true",
    "vary": "Origin",
  };
  const findings = analyzeCors("/api/private", headers, ORIGIN, "OPTIONS");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.code, "cors_untrusted_origin_with_credentials");
  assert.equal(findings[0]?.severity, "high");
});

test("CORS reflection without credentials is not overstated as a private-data leak", () => {
  const findings = analyzeCors("/public", { "access-control-allow-origin": ORIGIN }, ORIGIN, "HEAD");
  assert.ok(findings.some((f) => f.code === "cors_reflects_untrusted_origin" && f.severity === "low"));
  assert.ok(findings.some((f) => f.code === "cors_dynamic_origin_without_vary" && f.severity === "medium"));
  assert.ok(findings.every((f) => f.grade === "PROVEN"));
});

test("wildcard CORS is informational, not classified as credentialed access", () => {
  const findings = analyzeCors("/public", {
    "access-control-allow-origin": "*",
    "access-control-allow-credentials": "true",
  }, ORIGIN, "OPTIONS");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "info");
  assert.equal(findings[0]?.code, "cors_wildcard_origin");
});

test("CORS summary categorizes the controlled probe safely", () => {
  assert.deepEqual(classifyCors({
    "access-control-allow-origin": ORIGIN,
    "access-control-allow-credentials": "true",
    "vary": "Accept-Encoding, Origin",
  }, ORIGIN), {
    allowOrigin: "test-origin-reflected",
    allowCredentials: true,
    varyIncludesOrigin: true,
  });
});

test("severity totals are stable", () => {
  const findings = analyzeWebHeaders("/", { "content-type": "text/html", server: "nginx/1.2" });
  assert.deepEqual(summarizeWebFindings(findings), {
    critical: 0,
    high: 0,
    medium: 0,
    low: 4,
    info: 3,
  });
});


test("a null allow-origin response is not called reflection of a different test origin", () => {
  const findings = analyzeCors("/", { "access-control-allow-origin": "null", "access-control-allow-credentials": "true" }, ORIGIN, "OPTIONS");
  assert.equal(findings.length, 0);
});
