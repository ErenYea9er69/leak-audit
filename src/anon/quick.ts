import { dirname, join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { validateQuickProjectUrl } from "./quick-url.js";
import { createGuard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { classifyKey, fingerprint12 } from "../recon/keys.js";
import type { Handoff, Inventory } from "../recon/inventory.js";
import { loadScope } from "../scope.js";
import { VERSION } from "../version.js";
import { summarizeAnon, writeAnonReportFile } from "./report.js";
import { COMMON_TABLES, runAnon } from "./run.js";

export const QUICK_USAGE = `  stranger-test quick <scope.json> <https://<project-ref>.supabase.co> [--anon-key-env NAME] [--out file]`;

export const QUICK_DESCRIPTION = `quick     Read-only Supabase check using an existing owner-approved scope file. Supply the project URL and a
          publishable key in an environment variable. It does not invent owner or consent details. It checks one row at most
          per request and tries a bounded list of common table-name guesses. It is not a frontend/browser inventory.`;

export const QUICK_TABLE_NAMES = COMMON_TABLES;

export async function quickCommand(
  scopePath: string,
  rawUrl: string,
  args: string[],
  say: (line: string) => void = (line) => process.stdout.write(`${line}\n`),
): Promise<number> {
  const { ref, origin } = validateQuickProjectUrl(rawUrl);
  const scope = loadScope(scopePath);
  if (!scope.targets.supabase_projects.includes(ref)) {
    throw new UsageError(`Supabase project ${ref} is not listed in ${resolve(scopePath)}; create or update the scope with the exact project ref first`);
  }
  if (scope.allowed_actions.length !== 1 || scope.allowed_actions[0] !== "read") {
    throw new UsageError("quick requires a read-only scope with allowed_actions set to [\"read\"]");
  }

  let keyEnv = "SUPABASE_PUBLISHABLE_KEY";
  let outPath = `${resolve(scopePath)}.quick-anon.json`;
  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--anon-key-env") {
      const v = args[++i];
      if (v === undefined || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(v)) throw new UsageError("--anon-key-env needs an environment variable name");
      keyEnv = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v.trim() === "") throw new UsageError("--out needs a report file path");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for quick: ${f}`);
  }

  const key = process.env[keyEnv];
  if (key === undefined || key.trim() === "") throw new UsageError(`set ${keyEnv} to the project's publishable key before running quick; for a legacy anon JWT, pass --anon-key-env SUPABASE_ANON_KEY`);
  const keyInfo = classifyKey(key, Date.now());
  if (keyInfo === null || keyInfo.class !== "publishable" || (keyInfo.format !== "sb_publishable" && keyInfo.format !== "jwt")) {
    throw new UsageError("the supplied key is not a publishable Supabase key. Secret keys and authenticated-user tokens are refused.");
  }
  if (keyInfo.expired === true) throw new UsageError("the supplied publishable JWT is expired");
  if (keyInfo.ref !== undefined && keyInfo.ref !== ref) throw new UsageError("the publishable JWT ref does not match the project URL");

  const now = Date.now();
  const scopeFile = resolve(scopePath);
  const guard = createGuard(scope, { killFile: join(dirname(scopeFile), "STOP") });
  const ledger = createLedger(scope);
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
  const fingerprint = fingerprint12(key);
  const format = keyInfo.format as "sb_publishable" | "jwt";

  // These fields are derived only from the supplied scope, target URL and key. The inventory is
  // intentionally incomplete because quick mode does not crawl the application's frontend.
  const inventory: Inventory = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    target: { url: origin, host: new URL(origin).hostname },
    startedAt: new Date(now).toISOString(),
    finishedAt: new Date(now).toISOString(),
    complete: false,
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
      "Quick mode tests the supplied Supabase project only. It does not crawl an application frontend or browser traffic.",
      "The common table names below are guesses, not proof that these tables exist. Guess results stay labelled as guesses.",
      "No deployed schema inventory, SQL migration, live catalog snapshot, Storage bucket list, Edge Function list or application API route list was supplied.",
      "Cross-account authorization, login/session, AI/MCP, dependency, GitHub, third-party egress, payment and DNS checks are not part of quick mode.",
    ],
  };
  const handoff: Handoff = {
    supabase: [{ ref, url: origin, keys: [{ value: key, format, fingerprint }], scope: "in_scope" }],
    firebase: [],
    apiBases: [],
  };

  const report = await runAnon({
    guard, recorder, redactor, inventory, handoff, ledger,
    maxRequests: 70, guessTables: true,
    guessTableNames: QUICK_TABLE_NAMES,
  });
  writeAnonReportFile(outPath, report);
  say(summarizeAnon(report));
  say(`report       ${outPath}`);
  say(`scope        ${scopeFile}`);
  say(`evidence     ${ledger.dir}`);
  say("coverage     incomplete: quick mode did not crawl the application frontend or deployed schema");
  if (report.aborted !== undefined) return ExitCode[report.aborted.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  return ExitCode.OK;
}
