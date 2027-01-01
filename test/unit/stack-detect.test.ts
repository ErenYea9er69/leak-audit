import assert from "node:assert/strict";
import test from "node:test";
import { buildAttackPlan } from "../../src/agent/planner.js";
import { detectStackAndEnvironment } from "../../src/detect/stack.js";
import { AuthorizationMissingError } from "../../src/errors.js";
import { buildSimpleScopeDraft, parseScope } from "../../src/scope.js";

test("simplified scope setup requires only target URL and explicit authorization confirmation", () => {
  const scope = buildSimpleScopeDraft({
    targetUrl: "https://any-book.vercel.app/",
    authorized: true,
  });
  assert.equal(scope.authorization.authorized, true);
  assert.equal(scope.environment, "auto");
  assert.deepEqual(scope.targets.hosts, ["any-book.vercel.app"]);
  assert.deepEqual(scope.targets.supabase_projects, []);
  assert.deepEqual(scope.allowed_actions, ["read"]);

  // Legacy fields or missing explicit confirmation must be rejected.
  assert.throws(
    () =>
      parseScope({
        version: 1,
        authorization: {
          owner_name: "Legacy",
          owner_email: "legacy@example.com",
          permission_ref: "REF-1",
          granted_on: "2027-01-01",
        },
        window: { start: "2027-01-01T00:00:00Z", end: "2027-01-08T00:00:00Z" },
        targets: { hosts: ["app.example"], api_bases: [], supabase_projects: [] },
        limits: { max_requests: 100, max_requests_per_second: 2 },
      }),
    AuthorizationMissingError,
  );
});

test("fixture: detects Vercel + Next.js + Neon PostgreSQL + Clerk + Vercel Blob and skips Supabase checks", () => {
  const fakeDbUrl = "postgres://user:SUPERSECRET_PASS@ep-cool-forest-123456-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require";
  const report = detectStackAndEnvironment({
    targetUrl: "https://books-app.vercel.app",
    headers: {
      server: "Vercel",
      "x-vercel-id": "iad1::abc123",
      "x-vercel-cache": "HIT",
      "x-matched-path": "/",
    },
    html: '<html><script src="/_next/static/chunks/app.js"></script><script>self.__next_f=[]</script></html>',
    scriptUrls: ["https://books-app.vercel.app/_next/static/chunks/app.js"],
    packageJsons: [
      {
        name: "package.json",
        content: JSON.stringify({
          dependencies: {
            next: "15.2.0",
            "@neondatabase/serverless": "^0.10.0",
            "drizzle-orm": "^0.38.0",
            "@clerk/nextjs": "^6.0.0",
            "@vercel/blob": "^0.27.0",
            stripe: "^17.0.0",
          },
        }),
      },
    ],
    configFiles: [{ name: "db.config.ts", content: `const url = "${fakeDbUrl}";` }],
    envVarNames: ["NEON_DATABASE_URL", "CLERK_SECRET_KEY", "BLOB_READ_WRITE_TOKEN"],
  });

  assert.equal(report.deploymentEnvironment.value, "production");
  assert.ok(report.hosting.some((h) => h.id === "vercel" && h.confidence === "confirmed"));
  assert.ok(report.backend.some((b) => b.id === "nextjs" && b.confidence === "confirmed"));
  assert.ok(report.database.some((d) => d.id === "neon" && d.confidence === "confirmed"));
  assert.ok(report.database.some((d) => d.id === "postgresql" && d.confidence === "confirmed"));
  assert.ok(!report.database.some((d) => d.id === "supabase"));
  assert.ok(report.auth.some((a) => a.id === "clerk" && a.confidence === "confirmed"));
  assert.ok(report.storage.some((s) => s.id === "vercel_blob" && s.confidence === "confirmed"));
  assert.ok(report.externalServices.some((s) => s.id === "stripe"));

  // Never leak secrets or raw DB URLs in evidence output
  const serialized = JSON.stringify(report);
  assert.doesNotMatch(serialized, /SUPERSECRET_PASS/);
  assert.doesNotMatch(serialized, /postgres:\/\/user:/);

  // Adaptive plan picks Neon checks and skips Supabase checks
  assert.ok(report.recommendedChecks.some((c) => c.id === "neon_postgres_checks"));
  assert.ok(report.skippedProviderChecks.some((c) => /Supabase/i.test(c.provider)));

  const plan = buildAttackPlan({ targetOrigin: "https://books-app.vercel.app", stack: report });
  assert.ok(plan.actions.some((a) => a.kind === "probe_neon_postgres"));
  assert.ok(!plan.actions.some((a) => a.kind === "probe_supabase_anon"));
});

test("fixture: detects Supabase, PlanetScale, MongoDB Atlas, Turso, and NextAuth accurately", () => {
  const supabaseReport = detectStackAndEnvironment({
    targetUrl: "https://staging.example.com",
    packageJsons: [{ name: "package.json", content: JSON.stringify({ dependencies: { "@supabase/supabase-js": "^2.48.0", "next-auth": "^5.0.0" } }) }],
    envVarNames: ["NEXT_PUBLIC_SUPABASE_URL", "NEXTAUTH_SECRET"],
  });
  assert.equal(supabaseReport.deploymentEnvironment.value, "staging");
  assert.ok(supabaseReport.database.some((d) => d.id === "supabase"));
  assert.ok(!supabaseReport.database.some((d) => d.id === "neon"));
  assert.ok(supabaseReport.auth.some((a) => a.id === "nextauth"));
  assert.ok(supabaseReport.recommendedChecks.some((c) => c.id === "supabase_anon_checks"));
  assert.ok(supabaseReport.skippedProviderChecks.some((c) => /Neon/i.test(c.provider)));

  const multiDbReport = detectStackAndEnvironment({
    targetUrl: "https://preview-pr-42.example.com",
    packageJsons: [
      {
        name: "package.json",
        content: JSON.stringify({
          dependencies: {
            "@planetscale/database": "^1.19.0",
            mongodb: "^6.12.0",
            "@libsql/client": "^0.14.0",
          },
        }),
      },
    ],
    configFiles: [{ name: ".env.keys", content: "mongodb+srv://cluster0.abcde.mongodb.net/app libsql://db.turso.io" }],
  });
  assert.equal(multiDbReport.deploymentEnvironment.value, "preview");
  assert.ok(multiDbReport.database.some((d) => d.id === "planetscale"));
  assert.ok(multiDbReport.database.some((d) => d.id === "mongodb_atlas"));
  assert.ok(multiDbReport.database.some((d) => d.id === "turso"));
});

test("unknown target never assumes Supabase, Vercel, or PostgreSQL", () => {
  const report = detectStackAndEnvironment({
    targetUrl: "https://mystery-app.example",
    headers: { "content-type": "text/html" },
    html: "<html><body><h1>Hello</h1></body></html>",
  });
  assert.equal(report.deploymentEnvironment.value, "unknown");
  assert.equal(report.deploymentEnvironment.confidence, "unknown");
  assert.deepEqual(report.hosting, []);
  assert.deepEqual(report.backend, []);
  assert.deepEqual(report.database, []);
  assert.deepEqual(report.auth, []);
  assert.deepEqual(report.storage, []);
  assert.ok(report.unknownCategories.includes("database"));
  assert.ok(report.skippedProviderChecks.some((c) => /Supabase/i.test(c.provider)));
  assert.ok(report.skippedProviderChecks.some((c) => /Neon/i.test(c.provider)));
});
