import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { UsageError, runSecrets, scanTextForSecrets, summarizeSecrets } from "../src/index.js";
import { createRedactor } from "../src/redact.js";
import { secretsCommand } from "../src/secrets/command.js";
import { mintJwt } from "./helpers/pgrst-standin.js";

// Build synthetic non-real fixture strings dynamically so we never commit literal secret-like prefixes in git.
const dyn = (...parts: string[]): string => parts.join("");

describe("Phase 9 secret exposure (bundle, repo, git history, key classifier)", () => {
  let tmpDir: string;
  const REF = "strangertestsecretax";
  const signingKey = "phase9-fixture-only-hmac-key";
  const anonJwt = mintJwt(signingKey, { role: "anon", ref: REF, iss: "supabase" });
  const serviceJwt = mintJwt(signingKey, { role: "service_role", ref: REF, iss: "supabase" });

  const fakeSbSecret = dyn("sb_secret_", "TESTFIXTURE9988776655");
  const fakeSbPub = dyn("sb_publishable_", "TESTFIXTURE1122334455");
  const fakeStripeLive = dyn("sk_live_", "TESTFIXTURE00000000000000");
  const fakeStripePub = dyn("pk_live_", "TESTFIXTURE00000000000000");
  const fakeOpenAi = dyn("sk-proj-", "TESTFIXTUREabcdefghij1234567890");
  const fakeAnthropic = dyn("sk-ant-", "TESTFIXTUREabcdefghij1234567890");
  const fakeAws = dyn("AKIA", "TESTFIXTURE12345");
  const fakeDbUrl = dyn("postgres://", "appuser:TESTPASS1234@db.example.invalid:5432/prod");

  before(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "st-sec-"));
  });

  after(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("separates critical secrets from expected public/publishable keys with zero raw leakage", () => {
    const bundleContent = [
      `const pub = "${fakeSbPub}";`,
      `const stripePub = "${fakeStripePub}";`,
      `const anon = "${anonJwt}";`,
      `const ga = "G-AB12CD34EF";`,
      `const secret = "${fakeSbSecret}";`,
      `const stripeSecret = "${fakeStripeLive}";`,
      `const openai = "${fakeOpenAi}";`,
      `const anthropic = "${fakeAnthropic}";`,
      `const aws = "${fakeAws}";`,
      `const db = "${fakeDbUrl}";`,
      `const svc = "${serviceJwt}";`,
    ].join("\n");

    const scan = scanTextForSecrets("app.bundle.js", bundleContent, "bundle");
    const secrets = scan.hits.filter((h) => h.classification === "secret");
    const publishable = scan.hits.filter((h) => h.classification === "publishable");
    const ids = scan.hits.filter((h) => h.classification === "identifier");

    assert.equal(secrets.length, 7, `expected 7 secret hits, got ${secrets.map((s) => s.kind).join(", ")}`);
    assert.equal(publishable.length, 3, "expected sb_publishable, pk_live, and anon JWT");
    assert.equal(ids.length, 1, "expected GA4 identifier");
    assert.ok(secrets.every((s) => s.fingerprint.length === 12));
    // Anthropic must not double-match OpenAI generic sk- rule
    assert.equal(secrets.filter((s) => s.provider === "openai").length, 1);
    assert.equal(secrets.filter((s) => s.provider === "anthropic").length, 1);
  });

  it("computes git history exposure windows and rotation urgency accurately", () => {
    const realViteBundle = readFileSync(new URL("../../test/real/vite-build/dist/assets/index-CWDGZ6G-.js", import.meta.url), "utf8");
    const report = runSecrets({
      redactor: createRedactor(),
      bundleFiles: [{ name: "index-CWDGZ6G-.js", content: realViteBundle }],
      repoFiles: [{ name: "src/config.ts", content: `export const url = "${fakeSbPub}";\nexport const live = "${fakeStripeLive}";` }],
      historyEntries: [
        { commit: "aaa111111111", date: "2026-10-01T10:00:00Z", patch: `+const k = "${fakeAws}";\n+const s = "${fakeStripeLive}";` },
        { commit: "bbb222222222", date: "2026-10-15T10:00:00Z", patch: `-const k = "${fakeAws}";` },
      ],
    });

    const awsExp = report.exposures.find((e) => e.provider === "aws")!;
    assert.equal(awsExp.firstSeenCommit, "aaa111111111");
    assert.equal(awsExp.removedInCommit, "bbb222222222");
    assert.equal(awsExp.stillPresent, false);
    assert.equal(awsExp.rotationUrgency, "high");

    const stripeExp = report.exposures.find((e) => e.provider === "stripe")!;
    assert.equal(stripeExp.firstSeenCommit, "aaa111111111");
    assert.equal(stripeExp.removedInCommit, undefined);
    assert.equal(stripeExp.stillPresent, true);
    assert.equal(stripeExp.rotationUrgency, "immediate");

    // Ensure zero raw secret values survive anywhere in the report or summary.
    const serialized = JSON.stringify(report);
    for (const raw of [fakeSbSecret, fakeStripeLive, fakeOpenAi, fakeAnthropic, fakeAws, fakeDbUrl, serviceJwt]) {
      assert.ok(!serialized.includes(raw), `raw secret leaked into report`);
    }
    assert.match(summarizeSecrets(report), /secrets/);
  });

  it("runs secrets CLI command and refuses bad options", async () => {
    const repoFile = join(tmpDir, "app.ts");
    const histFile = join(tmpDir, "history.json");
    const outFile = join(tmpDir, "out.secrets.json");
    writeFileSync(repoFile, `const k = "${fakeSbPub}";\nconst bad = "${fakeAws}";\n`);
    writeFileSync(histFile, JSON.stringify([{ commit: "ccc333333333", date: "2026-11-01T00:00:00Z", patch: `+const bad = "${fakeAws}";` }]));

    const code = await secretsCommand(join(tmpDir, "scope.json"), ["--repo", repoFile, "--history", histFile, "--out", outFile], [], () => undefined);
    assert.equal(code, 0);
    const written = JSON.parse(readFileSync(outFile, "utf8")) as { summary: { secretFindings: number; publishableSuppressed: number } };
    assert.equal(written.summary.secretFindings, 1);
    assert.equal(written.summary.publishableSuppressed, 1);
    assert.ok(!readFileSync(outFile, "utf8").includes(fakeAws));

    await assert.rejects(secretsCommand(join(tmpDir, "scope.json"), ["--bogus"], [], () => undefined), UsageError);
  });
});
