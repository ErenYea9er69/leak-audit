import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { createGuard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { classifyKey, fingerprint12 } from "../recon/keys.js";
import type { Handoff, Inventory } from "../recon/inventory.js";
import { loadScope } from "../scope.js";
import { VERSION } from "../version.js";
import { summarizeAnon, writeAnonReportFile } from "./report.js";
import { runAnon } from "./run.js";

export const QUICK_USAGE = `  stranger-test quick <https://<project-ref>.supabase.co> --environment staging|production|preview --authorized [--anon-key-env NAME] [--out file]`;

export const QUICK_DESCRIPTION = `quick     Self-serve, read-only Supabase check. Supply the project URL and a publishable anon key in an environment
          variable. It checks a small list of common public table names and never writes. It does not crawl your frontend,
          enumerate the deployed schema, inspect Server Actions, or replace the full two-account audit.`;

export const QUICK_TABLE_NAMES = [
  "profiles", "users", "accounts", "customers", "orders", "payments", "invoices", "messages",
  "documents", "projects", "organizations", "user_roles",
] as const;

export function validateQuickProjectUrl(raw: string): { ref: string; origin: string } {
  let u: URL;
  try { u = new URL(raw); } catch { throw new UsageError("quick needs a valid Supabase project URL"); }
  const match = /^([a-z]{20})\.supabase\.co$/.exec(u.hostname.toLowerCase());
  if (u.protocol !== "https:" || match === null || u.port !== "" || u.username || u.password || u.pathname !== "/" || u.search || u.hash) {
    throw new UsageError("quick accepts only the exact project origin https://<20-letter-ref>.supabase.co, with no path, query, credentials or port");
  }
  return { ref: match[1]!, origin: `https://${match[1]}.supabase.co` };
}

export async function quickCommand(
  rawUrl: string,
  args: string[],
  say: (line: string) => void = (line) => process.stdout.write(`${line}\n`),
): Promise<number> {
  const { ref, origin } = validateQuickProjectUrl(rawUrl);
  let environment: "production" | "staging" | "preview" | undefined;
  let keyEnv = "SUPABASE_ANON_KEY";
  let outPath: string | undefined;
  let authorized = false;
  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--authorized") authorized = true;
    else if (f === "--environment") {
      const v = args[++i];
      if (v !== "production" && v !== "staging" && v !== "preview") throw new UsageError("--environment must be production, staging or preview");
      environment = v;
    } else if (f === "--anon-key-env") {
      const v = args[++i];
      if (v === undefined || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(v)) throw new UsageError("--anon-key-env needs an environment variable name");
      keyEnv = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v.trim() === "") throw new UsageError("--out needs a report file path");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for quick: ${f}`);
  }
  if (!authorized) throw new UsageError("quick requires --authorized. Use it only for a Supabase project you own or have permission to test.");
  if (environment === undefined) throw new UsageError("quick requires --environment staging|production|preview");
  const key = process.env[keyEnv];
  if (key === undefined || key.trim() === "") throw new UsageError(`set ${keyEnv} to the project's publishable anon key before running quick`);
  const keyInfo = classifyKey(key, Date.now());
  if (keyInfo === null || keyInfo.class !== "publishable" || (keyInfo.format !== "sb_publishable" && keyInfo.format !== "jwt")) {
    throw new UsageError("the supplied key is not a publishable Supabase anon key. Secret keys and authenticated-user tokens are refused.");
  }
  if (keyInfo.expired === true) throw new UsageError("the supplied publishable key is expired");
  if (keyInfo.ref !== undefined && keyInfo.ref !== ref) throw new UsageError("the publishable JWT ref does not match the project URL");

  const now = Date.now();
  const dir = resolve(".stranger-test", "quick", `${now}-${process.pid}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const scopePath = join(dir, "scope.json");
  const acknowledgement = "Self-attested quick check. The operator confirmed --authorized.";
  const windowStart = new Date(now - 60_000);
  const scopeDraft = {
    version: 1,
    authorization: {
      owner_name: "Self-attested quick-check operator",
      owner_email: "quick-check@invalid.example",
      permission_ref: "SELF-ATTESTED-QUICK-CHECK",
      granted_on: windowStart.toISOString().slice(0, 10),
    },
    window: { start: windowStart.toISOString(), end: new Date(now + 30 * 60_000).toISOString() },
    environment,
    targets: { hosts: [], api_bases: [], supabase_projects: [ref] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: 80, max_requests_per_second: 5 },
    emergency_contact: { name: "Self-attested quick-check operator", email: "quick-check@invalid.example" },
  };
  writeFileSync(scopePath, `${JSON.stringify(scopeDraft, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  const scope = loadScope(scopePath);
  const guard = createGuard(scope, { killFile: join(dirname(scopePath), "STOP") });
  const ledger = createLedger(scope);
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor();
  const fingerprint = fingerprint12(key);
  const format = keyInfo.format as "sb_publishable" | "jwt";
  const inventory: Inventory = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    target: { url: origin, host: new URL(origin).hostname },
    startedAt: new Date(now).toISOString(),
    finishedAt: new Date(now).toISOString(),
    complete: true,
    requests: { attempted: 0, cap: 0, skipped: {} },
    page: { url: origin, status: null, contentType: "", redirects: 0 },
    stack: [],
    backends: {
      supabase: [{
        ref, url: origin, customDomainSuspected: false, scope: "in_scope", pairing: ["only-project"], refMismatch: false,
        publishableKeys: [{ format, class: "publishable", fingerprint, length: key.length, where: `environment variable ${keyEnv}` }],
      }],
      firebase: [],
      apis: [],
    },
    thirdPartyKeys: [],
    secretClassKeys: [],
    otherJwtCount: 0,
    scripts: { fetched: [], notFetched: [], externalHosts: [] },
    sourceMaps: [],
    routes: { pages: [], apiPaths: [], serverActions: [], graphql: [], robotsDisallow: [], sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 } },
    resources: [],
    exposure: [],
    notTested: [
      acknowledgement,
      "Quick mode tests only a fixed set of common public table names. It does not enumerate deployed schemas or prove full table coverage.",
      "Quick mode does not crawl frontend bundles or inspect server-side code. Next.js Server Actions, route handlers and service-role usage remain untested.",
      "Quick mode performs read-only probes only. It does not test cross-account isolation or real-table writes.",
      "Quick mode does not probe Storage or custom application APIs because it has no frontend inventory or declared bucket list.",
    ],
  };
  const handoff: Handoff = {
    supabase: [{ ref, url: origin, keys: [{ value: key, format, fingerprint }], scope: "in_scope" }],
    firebase: [],
    apiBases: [],
  };

  const report = await runAnon({
    guard, recorder, redactor, inventory, handoff, ledger,
    maxRequests: 70, sampleRows: 3, guessTables: true,
    guessTableNames: QUICK_TABLE_NAMES, maxCountProbes: 0,
  });
  const finalPath = outPath ?? join(dir, "anon-report.json");
  writeAnonReportFile(finalPath, report);
  say(summarizeAnon(report));
  say(`report       ${finalPath}`);
  say(`scope        ${scopePath} (synthetic self-attested quick scope)`);
  say(`evidence     ${ledger.dir}`);
  say(`next         stranger-test verify ${scopePath}`);
  say(`note         ${acknowledgement}`);
  if (report.aborted !== undefined) return ExitCode[report.aborted.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  return ExitCode.OK;
}
