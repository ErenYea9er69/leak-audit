import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { webCommand } from "../src/web/command.js";
import type { Guard, GuardRequest, GuardResponse } from "../src/guard.js";
import type { Recorder } from "../src/recorder.js";
import type { Scope } from "../src/scope.js";

test("web command stays on its target, sends only HEAD and OPTIONS, and records bounded findings", async () => {
  const temp = mkdtempSync(join(tmpdir(), "stranger-web-test-"));
  const outPath = join(temp, "web.json");
  const methods: string[] = [];
  const guard = {
    evaluate(req: GuardRequest) { return { method: (req.method ?? "GET").toUpperCase(), url: req.url, headers: req.headers ?? {} }; },
    stats() { return { remaining: 100 }; },
  } as unknown as Guard;
  let requestId = 0;
  const recorder: Recorder = {
    async request(req) {
      methods.push(req.method ?? "GET");
      const headers = (req.method ?? "GET") === "HEAD"
        ? { "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "referrer-policy": "strict-origin", "server": "example" }
        : { "access-control-allow-origin": "https://stranger-test.invalid", "access-control-allow-credentials": "true", "vary": "Origin" };
      const response: GuardResponse = {
        requestId: ++requestId,
        sentAt: Date.now(),
        method: req.method ?? "GET",
        url: req.url,
        status: 204,
        headers,
        body: "",
        truncated: false,
      };
      return { response, line: {} as never };
    },
  };
  try {
    const exit = await webCommand(
      { environment: "staging" } as Scope,
      join(temp, "scope.json"),
      guard,
      recorder,
      ["https://app.example", "--path", "/login", "--out", outPath],
      () => undefined,
    );
    const report = JSON.parse(readFileSync(outPath, "utf8")) as { findings: { code: string; object: string }[]; requests: { attempted: number; cap: number } };
    assert.equal(exit, 0);
    assert.deepEqual(methods, ["HEAD", "OPTIONS", "HEAD", "OPTIONS"]);
    assert.equal(report.requests.attempted, 4);
    assert.ok(report.findings.some((f) => f.code === "cors_untrusted_origin_with_credentials" && f.object === "/"));
    assert.ok(report.findings.some((f) => f.code === "server_banner_disclosure"));
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
